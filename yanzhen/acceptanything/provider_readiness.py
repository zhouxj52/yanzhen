"""Observe the actual test database, not a process or a temporary local socket."""

from __future__ import annotations

import time

from ..verifyagent.source_runner import docker


class ServiceUnavailable(ValueError):
    def __init__(self, service, record):
        self.service = {
            k: v
            for k, v in service.items()
            if k in ("provider", "image", "requested", "name", "container")
        }
        self.service["probe"] = record
        cause = {
            "exited": "启动后已退出",
            "oom": "启动时内存不足",
            "timeout": "未取得可用响应",
            "detached": "实例已不存在",
        }[record["state"]]
        super().__init__(service["name"] + " " + cause + "，未通过就绪检查")


# Fixed commands for images we started. Use the disposable runtime's credentials
# in the guest only. No credentials in CLI arguments, output or archived records.
QUERIES = {
    "mysql": (
        'MYSQL_PWD="$MYSQL_PASSWORD" exec mysql --no-defaults '
        '--protocol=TCP --connect-timeout=3 -h127.0.0.1 -u"$MYSQL_USER" '
        '--database="$MYSQL_DATABASE" --skip-column-names --batch -e "SELECT 1"'
    ),
    "mariadb": (
        'MYSQL_PWD="$MARIADB_PASSWORD" exec mariadb --no-defaults '
        '--protocol=TCP --connect-timeout=3 -h127.0.0.1 -u"$MARIADB_USER" '
        '--database="$MARIADB_DATABASE" --skip-column-names --batch -e "SELECT 1"'
    ),
    "postgres": (
        'PGPASSWORD="$POSTGRES_PASSWORD" PGCONNECT_TIMEOUT=3 exec psql -X -w -tA '
        '-v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "SELECT 1"'
    ),
}


def wait_for_provider(service, kind, *, timeout=150):
    if kind in QUERIES:
        cmd = ("sh", "-ec", QUERIES[kind])
        test, expected = "database-query", b"1"
    elif kind == "redis":
        cmd, test, expected = ("redis-cli", "--raw", "PING"), "ping", b"PONG"
    else:
        return
    ident = service["container"]
    start = time.monotonic()
    record = service["probe"] = dict(
        method=test, state="waiting", attempts=0, timeouts=0
    )
    while True:
        record["attempts"] += 1
        ready = False
        try:
            p = docker("exec", ident, *cmd, check=False, capture=True, timeout=7)
            ready = p.returncode == 0 and p.stdout.strip() == expected
            if not ready:
                state = docker(
                    "inspect",
                    "--format",
                    "{{.State.Status}} {{.State.OOMKilled}}",
                    ident,
                    check=False,
                    capture=True,
                    timeout=6,
                )
                if state.returncode:
                    record.update(state="detached")
                elif state.stdout.strip() in {b"exited true", b"dead true"}:
                    record.update(state="oom")
                elif state.stdout.strip() in {b"exited false", b"dead false"}:
                    record.update(state="exited")
        except ValueError:
            record["timeouts"] += 1
        elapsed = time.monotonic() - start
        record["duration_ms"] = round(elapsed * 1000)
        if ready:
            record.update(state="ready")
            return
        if record["state"] != "waiting" or elapsed >= timeout:
            if record["state"] == "waiting":
                record.update(state="timeout")
            raise ServiceUnavailable(service, record)
        time.sleep(min(0.25 * record["attempts"], 2, timeout - elapsed))
