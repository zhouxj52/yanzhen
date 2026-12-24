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
