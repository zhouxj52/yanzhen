"""Django DiscoverRunner with JUnit receipts, without raw tracebacks or fixture values."""

import time
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET
from django.test.runner import DiscoverRunner


class JUnitResult(unittest.TextTestResult):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.suite = ET.Element("testsuite", name="django")
        self.pending = {}
        self.started = {}

    def startTest(self, test):
        super().startTest(test)
        self.started[test] = time.monotonic()
        self.pending[test] = None

    def outcome(self, test, status, reason):
        # setUpClass / setUpModule may report a skip or error without a
        # startTest/stopTest pair. Each such event needs its own receipt.
        if test not in self.started:
            self.record(test, status, reason, 0)
            return
        # Several subtests and cleanup can all report on one parent.
        # A later skip must never erase an earlier failure or execution error.
        priority = {None: 0, "skipped": 1, "failure": 2, "error": 3}
        previous = self.pending[test]
        if previous is None or priority[status] > priority[previous[0]]:
            self.pending[test] = (status, reason)

    def addSuccess(self, test):
        super().addSuccess(test)
        self.outcome(test, None, None)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        parent = test if test in self.started else getattr(test, "test_case", test)
        self.outcome(parent, "skipped", "SkipTest")

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.outcome(test, "skipped", "ExpectedFailure")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.outcome(test, "error", "UnexpectedSuccess")

    def addError(self, test, err):
        super().addError(test, err)
        self.outcome(test, "error", err[0].__name__)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.outcome(test, "failure", err[0].__name__)

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err:
            self.outcome(
                test,
                "failure" if issubclass(err[0], test.failureException) else "error",
                err[0].__name__,
            )

    def stopTest(self, test):
        result = self.pending.pop(test) or ("error", "NoResultError")
        self.record(test, *result, time.monotonic() - self.started.pop(test))
        super().stopTest(test)
        try:
            temp = Path("/tmp/yz-progress.next")
            temp.write_text(str(len(self.suite)))
            temp.replace("/tmp/yz-progress")
        except OSError:
            # Optional heartbeat only. Final report writes remain mandatory.
            pass

    def record(self, test, status, reason, duration):
        row = ET.SubElement(self.suite, "testcase", name=test.id(), time=str(duration))
        if status:
            ET.SubElement(row, status, message=reason + ":")

    def stopTestRun(self):
        super().stopTestRun()
        self.suite.set("tests", str(len(self.suite)))
        ET.ElementTree(self.suite).write("/tmp/result.xml", encoding="utf-8")


class Runner(DiscoverRunner):
    def get_resultclass(self):
        return JUnitResult
