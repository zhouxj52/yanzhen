"""Count subtest events and activity without exporting inputs or captured output."""

import json
import sys
from collections import Counter
from hashlib import sha256
from pathlib import Path

# Fix the concrete guest platform before tests emulate another OS.
GuestPath = type(Path("/tmp"))

counts = Counter()
outcomes = Counter()
finished = 0
migrations = 0
current = None
stage = None
seen = set()
worst = None
monitor = None
PRIORITY = {None: 0, "passed": 1, "skipped": 2, "failed": 3, "error": 4}


def publish(name, value):
    """A lost progress signal can cost a lease. It must not alter the tests."""
    try:
        temp = GuestPath("/tmp/" + name + ".next")
        temp.write_text(value)
        temp.replace("/tmp/" + name)
    except Exception:
        pass


def checkpoint():
    publish(
        "yz-milestones.json",
        json.dumps(
            dict(
                completed=finished,
                events=dict(outcomes),
                active=current,
                phase=stage,
                migrations=migrations,
            )
        ),
    )


def migration_return(code, offset, result):
    """Count distinct, completed framework operations within this test item.

    CPython local return events neither replace a function nor run SQL. Do
    not inspect application frames, keep models or export table names.
    """
    global migrations
    try:
        if current is None or result is None:
            return
        frame = sys._getframe(1)
        if frame.f_code is not code:
            return
        migration = frame.f_locals.get("migration")
        app = getattr(migration, "app_label", None)
        name = getattr(migration, "name", None)
        if type(app) is not str or type(name) is not str:
            return
        key = (code.co_name, app, name)
        if key not in seen:
            seen.add(key)
            migrations += 1
            publish("yz-migrations", str(migrations))
            checkpoint()
    except Exception:
        # Optional instrumentation never vetoes framework return.
        return


def observe_migrations():
    # Attach only if Django has already loaded the executor itself. Do not
    # enable global tracing or displace a profiler, debugger or coverage tool.
    global monitor
    module = sys.modules.get("django.db.migrations.executor")
    api = getattr(sys, "monitoring", None)
    if monitor is not None or module is None or api is None:
        return
    try:
        cls = vars(module)["MigrationExecutor"]
        methods = [
            vars(cls)[k].__code__ for k in ("apply_migration", "unapply_migration")
        ]
        for n in (3, 4):
            if api.get_tool(n) is None:
                api.use_tool_id(n, "acceptance-migration-events")
                monitor = (n, methods)
                api.register_callback(n, api.events.PY_RETURN, migration_return)
                for code in methods:
                    api.set_local_events(n, code, api.events.PY_RETURN)
                break
    except Exception:
        detach_monitor()


def detach_monitor():
    global monitor
    if monitor is None:
        return
    n, methods = monitor
    monitor = None
    try:
        api = sys.monitoring
        if api.get_tool(n) != "acceptance-migration-events":
            return
        for code in methods:
            api.set_local_events(n, code, 0)
        api.register_callback(n, api.events.PY_RETURN, None)
        api.free_tool_id(n)
    except Exception:
        return


def pytest_runtest_logstart(nodeid, location):
    global current, stage, worst
    current = sha256(nodeid.encode("utf-8", errors="replace")).hexdigest()
    seen.clear()
    stage = "setup"
    worst = None
    observe_migrations()
    checkpoint()


def pytest_runtest_logreport(report):
    global stage, worst
    if type(report).__name__ == "SubtestReport":
        counts[report.outcome] += 1
        return
    when = getattr(report, "when", None)
    outcome = getattr(report, "outcome", None)
    if when not in ("setup", "call", "teardown") or outcome not in (
        "passed",
        "failed",
        "skipped",
    ):
        return
    stage = "call" if when == "setup" else "teardown"
    if outcome == "failed" and when != "call":
        outcome = "error"
    if when == "call" or outcome != "passed":
        if PRIORITY[outcome] > PRIORITY[worst]:
            worst = outcome
    checkpoint()


def pytest_sessionfinish(session, exitstatus):
    detach_monitor()
    if expected_ids is not None and expected_ids == finished_ids:
        publish("yz-interval.json",json.dumps(expected_ids))
    GuestPath("/tmp/subtest-events.json").write_text(json.dumps(counts))


def pytest_runtest_logfinish(nodeid, location):
    global finished, current, stage
    if expected_ids is not None:
        finished_ids.append(sha256(nodeid.encode("utf-8",errors="replace")).hexdigest())
    finished += 1
    outcomes[worst or "unknown"] += 1
    current = stage = None
    checkpoint()
    publish("yz-progress", str(finished))


# Only a digest of each collected id crosses the isolation boundary.
# A shard is enabled solely by the platform after a resource interruption.
expected_ids = None
finished_ids = []


def pytest_configure(config):
    # Nested test runners do not receive their parent's -p arguments.
    # Pytest has already read its own environment at this point.
    import os

    modules = os.environ.pop("YZ_PYTEST_CHILD_MODULES", "")
    if modules:
        os.environ["PYTEST_PLUGINS"] = modules


def pytest_collection_finish(session):
    import os
    global expected_ids
    collected = [sha256(item.nodeid.encode("utf-8", errors="replace")).hexdigest()
                 for item in session.items]
    fingerprint = sha256("".join(collected).encode()).hexdigest()
    publish("yz-collection.json", json.dumps({"total":len(collected),"digest":fingerprint}))
    bounds = os.environ.pop("YZ_PYTEST_INTERVAL", None)
    if bounds:
        start, stop, source = bounds.split(",")
        start, stop = int(start),int(stop)
        if source != fingerprint or not 0 <= start < stop <= len(collected):
            raise RuntimeError("Collected suite differs from original")
        expected_ids = collected[start:stop]
        session.items[:] = session.items[start:stop]
        session.testscollected = len(session.items)
