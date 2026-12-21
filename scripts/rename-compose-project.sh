#!/usr/bin/env bash
# One-off: move the running stack from the Compose project "fortisiem" to "sentinel" (container and network names).
# Run on the server from the deployment directory AFTER docker-compose.yml.sentinel (the new compose file) has been
# copied next to docker-compose.yml. Volumes are not touched: the new file pins their existing fortisiem_* names.
# Downtime: every container is stopped and recreated (a few minutes); UDP syslog / flows / traps sent meanwhile are lost.
# Rollback (same volumes):  docker compose down && mv docker-compose.yml.fortisiem docker-compose.yml && docker compose up -d
set -euo pipefail
cd "$(dirname "$0")/.."
NEW=docker-compose.yml.sentinel
[ -f "$NEW" ] || { echo "missing $NEW" >&2; exit 1; }
grep -q '^name: sentinel$' "$NEW" || { echo "$NEW is not the sentinel project file" >&2; exit 1; }
for v in pgdata chdata ingress_spool tacacs_config tacacs_logs deadletter ui; do
  grep -q "name: fortisiem_$v }" "$NEW" || { echo "$NEW does not pin volume fortisiem_$v: refusing" >&2; exit 1; }
done
[ "$(docker compose ls -q | grep -cx fortisiem)" = 1 ] || { echo "no running fortisiem project: nothing to move" >&2; exit 1; }

echo "[rename] counts before"
pg() { docker compose exec -T postgres sh -c 'psql -X -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "select (select count(*) from users), (select count(*) from switches)"'; }
before=$(pg); echo "  users, switches: $before"

echo "[rename] stopping project fortisiem (containers and networks only; volumes kept)"
docker compose -p fortisiem down --remove-orphans
cp docker-compose.yml docker-compose.yml.fortisiem
mv "$NEW" docker-compose.yml

# healthy = migrate exited 0 and every other container running, and healthy where it has a health check
healthy() {
  local deadline=$(( $(date +%s) + 300 )) bad
  while [ "$(date +%s)" -lt "$deadline" ]; do
    bad=$(docker compose ps -a --format '{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}' | awk -F'|' '
      $1 == "migrate" { if ($2 != "exited" || $4 != "0") print; next }
      $2 != "running" || ($3 != "" && $3 != "healthy") { print }')
    [ -z "$bad" ] && return 0
    sleep 5
  done
  echo "not healthy after 300 s:" >&2; echo "$bad" >&2; return 1
}

echo "[rename] starting project sentinel"
if ! { docker compose up -d && healthy; }; then
  echo "[rename] start failed: rolling back to project fortisiem" >&2
  docker compose down --remove-orphans || true
  mv docker-compose.yml.fortisiem docker-compose.yml
  docker compose up -d
  exit 1
fi
./scripts/fix-syslog-conntrack.sh || true
./scripts/fix-udp-conntrack.sh flows 6343 2055 4739 || true
./scripts/fix-udp-conntrack.sh traps 162 || true

after=$(pg); echo "  users, switches after: $after"
[ "$before" = "$after" ] || { echo "[rename] WARNING: counts differ ($before → $after): check the volumes before using the system" >&2; exit 2; }
docker compose ps --format '{{.Name}}  {{.Status}}'
echo "[rename] done: project sentinel; rollback file kept as docker-compose.yml.fortisiem"
