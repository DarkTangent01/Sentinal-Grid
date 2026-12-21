#!/usr/bin/env bash
# Backs up PostgreSQL (pg_dump) and ClickHouse (native BACKUP to a local File disk path) into ./backups/<timestamp>.
# The secrets (./secrets, in particular token_encryption_key) are NOT included; back them up separately (a vault).
set -euo pipefail
umask 077  # dumps hold password hashes and encrypted API tokens: owner-only
cd "$(dirname "$0")/.."
# shellcheck source=lib-env.sh
source scripts/lib-env.sh
POSTGRES_USER=$(envval POSTGRES_USER); POSTGRES_DB=$(envval POSTGRES_DB); CLICKHOUSE_DB=$(envval CLICKHOUSE_DB)
TS=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p backups/clickhouse

# retention first: keep BACKUP_KEEP_DAYS (default 14) days of local backups. Pruning before writing means an expired
# archive never sits next to the new one (two full archives filled the disk once). Copies elsewhere are not touched.
KEEP=$(envval BACKUP_KEEP_DAYS); KEEP=${KEEP:-14}
[[ "$KEEP" =~ ^[0-9]+$ ]] && [ "$KEEP" -ge 1 ] || { echo "[backup] BACKUP_KEEP_DAYS must be a positive number" >&2; exit 1; }
find backups -mindepth 1 -maxdepth 1 -type d -name '20*Z' -mtime +"$KEEP" -exec rm -rf {} +
find backups/clickhouse -maxdepth 1 -type f -name '20*Z.zip*' -mtime +"$KEEP" -delete 2>/dev/null || true

# ClickHouse tables left out of the archive (comma-separated; default: the raw event store, the bulk of the database,
# which retention expires anyway and FortiGates can re-send only for a short window). Set BACKUP_CLICKHOUSE_EXCLUDE=""
# (empty, explicitly) in .env to back up everything. Rollups, flows, NMS history and configuration stay included.
EXCL_SET=$(grep -c -E '^BACKUP_CLICKHOUSE_EXCLUDE=' .env 2>/dev/null || true)
EXCL=$(envval BACKUP_CLICKHOUSE_EXCLUDE); [ "$EXCL_SET" -gt 0 ] || EXCL="events"
EXCL=$(printf '%s' "$EXCL" | tr -d ' ')
[[ -z "$EXCL" || "$EXCL" =~ ^[A-Za-z_][A-Za-z0-9_]*(,[A-Za-z_][A-Za-z0-9_]*)*$ ]] \
  || { echo "[backup] BACKUP_CLICKHOUSE_EXCLUDE must be table names separated by commas" >&2; exit 1; }
EXCEPT=""; NOTIN="''"
if [ -n "$EXCL" ]; then
  EXCEPT=" EXCEPT TABLES $(printf '%s' "$EXCL" | sed "s/[^,]*/$CLICKHOUSE_DB.&/g")"
  NOTIN=$(printf '%s' "$EXCL" | sed "s/[^,]*/'&'/g")
fi

# refuse to start when the archive cannot fit: a backup that fills the disk takes the whole platform down
NEED=$(chq "SELECT sum(bytes_on_disk) FROM system.parts WHERE active AND database = '$CLICKHOUSE_DB' AND table NOT IN ($NOTIN)" | tr -dc '0-9')
NEED=${NEED:-0}
FREE=$(( $(df -Pk backups | awk 'NR==2 {print $4}') * 1024 ))
MARGIN=$(( 10 * 1024 * 1024 * 1024 ))   # keep 10 GiB free after the archive
if [ $(( NEED + MARGIN )) -gt "$FREE" ]; then
  echo "[backup] not enough space: the ClickHouse archive needs about $(( NEED / 1073741824 )) GiB plus a 10 GiB margin," \
       "backups/ has $(( FREE / 1073741824 )) GiB free. Lower BACKUP_KEEP_DAYS, exclude more tables" \
       "(BACKUP_CLICKHOUSE_EXCLUDE) or move backups to larger storage." >&2
  exit 1
fi

OUT="backups/$TS"; mkdir -p "$OUT"
echo "[backup] postgres -> $OUT/postgres.dump"
docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc > "$OUT/postgres.dump"
echo "[backup] clickhouse -> backups/clickhouse/$TS.zip"
# the ClickHouse server writes the archive as its own user (uid 101), not as the host user owning ./backups;
# group = this host user so the archives stay readable here, and nobody else gets access
docker compose exec -T clickhouse sh -c "chown clickhouse:$(id -g) /backups && chmod 2770 /backups"
ch() { chq "$1"; }   # password stays inside the clickhouse container (lib-env.sh)
# ASYNC: a synchronous BACKUP of a large database outlives clickhouse-client's 300 s receive timeout
echo "[backup] clickhouse: about $(( NEED / 1073741824 )) GiB${EXCL:+, excluding $EXCL}"
ID=$(ch "BACKUP DATABASE $CLICKHOUSE_DB$EXCEPT TO File('/backups/$TS.zip') ASYNC" | cut -f1)
while :; do
  ST=$(ch "SELECT status FROM system.backups WHERE id = '$ID'" | tr -dc 'A-Z_')
  case "$ST" in
    BACKUP_CREATED) break ;;
    CREATING_BACKUP) echo "[backup] clickhouse still running: $(du -h "backups/clickhouse/$TS.zip" 2>/dev/null | cut -f1) written"; sleep 30 ;;
    *) echo "[backup] clickhouse backup failed ($ST): $(ch "SELECT substring(error, 1, 300) FROM system.backups WHERE id = '$ID'")" >&2
       exit 1 ;;
  esac
done
echo "$TS" > "$OUT/clickhouse_backup_name"
printf '%s\n' "$EXCL" > "$OUT/clickhouse_excluded"   # restore.sh keeps these tables as they are
chmod 700 backups "$OUT"

# Optional encryption to a public key (security/PRODUCTION_DEPLOYMENT.md, "Backups"): with BACKUP_GPG_RECIPIENT set in
# .env (a key imported with `gpg --import`), both files are encrypted and the plaintext removed. The server holds only
# the public key, so a copied backup is unreadable without the private key, which is kept offline.
RCPT=$(envval BACKUP_GPG_RECIPIENT)
if [ -n "$RCPT" ]; then
  for f in "$OUT/postgres.dump" "backups/clickhouse/$TS.zip"; do
    gpg --batch --yes --trust-model always --recipient "$RCPT" --output "$f.gpg" --encrypt "$f"
    rm -f "$f"
  done
  echo "[backup] encrypted for $RCPT"
else
  echo "[backup] WARNING: not encrypted (set BACKUP_GPG_RECIPIENT in .env); copy it only to storage you would trust with the database" >&2
fi

echo "[backup] done: $OUT (+ backups/clickhouse/$TS.zip${RCPT:+.gpg}); kept the last $KEEP days"
