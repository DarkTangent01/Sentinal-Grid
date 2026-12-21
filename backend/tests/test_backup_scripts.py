"""scripts/backup.sh and restore.sh against a stub `docker` (no containers): which ClickHouse statements they send,
the free-space guard, pruning before writing, and restore keeping tables the backup left out."""
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

# Records every `docker` call; answers the queries the scripts send. Q is passed as `-e Q=...` (lib-env.sh chq).
STUB = r"""#!/usr/bin/env bash
q=""; prev=""
for a in "$@"; do [ "$prev" = "-e" ] && case "$a" in Q=*) q="${a#Q=}";; esac; prev="$a"; done
printf '%s\n' "${q:-$*}" >> "$STUB_LOG"
case "$q" in
  *"sum(bytes_on_disk)"*) echo "${STUB_NEED:-1048576}" ;;
  "BACKUP DATABASE"*) printf 'bk-1\tCREATING_BACKUP\n' ;;
  *"FROM system.backups"*) echo "BACKUP_CREATED" ;;
  *"FROM system.tables"*) printf 'events_1m_mv\nflows\nswitch_if_5m\n' ;;
  "") case "$*" in *pg_dump*) echo "PGDUMP" ;; esac ;;
esac
exit 0
"""


@pytest.fixture
def site(tmp_path):
    if not shutil.which("bash"):
        pytest.skip("bash not available")
    d = tmp_path / "site"
    (d / "scripts").mkdir(parents=True)
    for f in ("backup.sh", "restore.sh", "lib-env.sh"):
        shutil.copy(ROOT / "scripts" / f, d / "scripts" / f)
    (d / ".env").write_text("POSTGRES_USER=siem\nPOSTGRES_DB=siem\nCLICKHOUSE_DB=siem\n")
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "docker").write_text(STUB)
    (bin_ / "docker").chmod(0o755)
    log = tmp_path / "docker.log"
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "STUB_LOG": str(log)}
    return d, env, log


def run(d, env, script, *args, stdin=None):
    return subprocess.run(["bash", f"scripts/{script}", *args], cwd=d, env=env, input=stdin, capture_output=True, text=True, timeout=60)


def test_backup_excludes_raw_events_by_default_and_records_it(site):
    d, env, log = site
    r = run(d, env, "backup.sh")
    assert r.returncode == 0, r.stderr
    sent = log.read_text()
    assert "BACKUP DATABASE siem EXCEPT TABLES siem.events TO File('/backups/" in sent
    assert "table NOT IN ('events')" in sent          # the size estimate leaves out what is not backed up
    out = next(p for p in (d / "backups").iterdir() if p.name.startswith("20"))
    assert (out / "clickhouse_excluded").read_text() == "events\n"
    assert (out / "postgres.dump").read_text() == "PGDUMP\n"


def test_backup_exclusions_are_configurable_and_validated(site):
    d, env, log = site
    (d / ".env").write_text((d / ".env").read_text() + "BACKUP_CLICKHOUSE_EXCLUDE=\n")
    assert run(d, env, "backup.sh").returncode == 0
    assert "BACKUP DATABASE siem TO File(" in log.read_text()          # explicitly empty: everything
    log.write_text("")
    (d / ".env").write_text("CLICKHOUSE_DB=siem\nBACKUP_CLICKHOUSE_EXCLUDE=events, flows\n")
    assert run(d, env, "backup.sh").returncode == 0
    assert "EXCEPT TABLES siem.events,siem.flows TO" in log.read_text()
    (d / ".env").write_text("CLICKHOUSE_DB=siem\nBACKUP_CLICKHOUSE_EXCLUDE=events; DROP DATABASE siem\n")
    r = run(d, env, "backup.sh")
    assert r.returncode == 1 and "table names separated by commas" in r.stderr


def test_backup_refuses_when_the_archive_would_not_fit(site):
    d, env, log = site
    r = run(d, env | {"STUB_NEED": str(10**18)}, "backup.sh")
    assert r.returncode == 1 and "not enough space" in r.stderr
    assert "BACKUP DATABASE" not in log.read_text()
    assert not [p for p in (d / "backups").iterdir() if p.name.startswith("20")]   # nothing half-written


def test_backup_prunes_expired_archives_before_writing(site):
    d, env, log = site
    old = d / "backups" / "clickhouse" / "20200101T000000Z.zip"
    old.parent.mkdir(parents=True)
    old.write_text("x")
    week = time.time() - 30 * 86400
    os.utime(old, (week, week))
    r = run(d, env | {"STUB_NEED": str(10**18)}, "backup.sh")   # even a refused backup has already pruned
    assert r.returncode == 1 and not old.exists()


def test_restore_keeps_tables_the_backup_left_out(site):
    d, env, log = site
    ts = "20261217T000000Z"
    (d / "backups" / ts).mkdir(parents=True)
    (d / "backups" / "clickhouse").mkdir()
    (d / "backups" / ts / "postgres.dump").write_text("x")
    (d / "backups" / "clickhouse" / f"{ts}.zip").write_text("x")
    (d / "backups" / ts / "clickhouse_excluded").write_text("events\n")
    r = run(d, env, "restore.sh", ts, stdin="restore\n")
    assert r.returncode == 0, r.stderr
    sent = log.read_text()
    assert "DROP DATABASE" not in sent and "DROP TABLE IF EXISTS siem.`events`" not in sent
    assert "name NOT IN ('events')" in sent and "DROP TABLE IF EXISTS siem.`flows` SYNC" in sent
    assert sent.index("DROP TABLE IF EXISTS siem.`flows`") < sent.index("RESTORE DATABASE siem FROM File('/backups/20261217T000000Z.zip')")
    # an older backup without the list holds every table: the whole database is replaced, as before
    (d / "backups" / ts / "clickhouse_excluded").unlink()
    log.write_text("")
    assert run(d, env, "restore.sh", ts, stdin="restore\n").returncode == 0
    assert "DROP DATABASE IF EXISTS siem SYNC" in log.read_text()
