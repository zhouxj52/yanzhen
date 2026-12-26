"""pytest event counts without case inputs or printed output. Runs inside the offline test container."""

from collections import Counter
import json
from pathlib import Path

counts = Counter()


def pytest_runtest_logreport(report):
    if type(report).__name__ == "SubtestReport":
        counts[report.outcome] += 1


def pytest_sessionfinish(session, exitstatus):
    Path("/tmp/subtest-events.json").write_text(json.dumps(counts))


finished = 0


def pytest_runtest_logfinish(nodeid, location):
    global finished
    finished += 1
    try:
        temp = Path("/tmp/yz-progress.next")
        temp.write_text(str(finished))
        temp.replace("/tmp/yz-progress")
    except OSError:
        # Heartbeat loss may expire the lease but must not abort collection.
        pass
