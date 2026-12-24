"""Django DiscoverRunner with JUnit receipts, without raw tracebacks or fixture values."""

import time
import unittest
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
        self.pending[test] = ("error", "NoResultError")

    def addSuccess(self, test):
        super().addSuccess(test)
        self.pending.setdefault(test, (None, None))
        if self.pending[test][1] == "NoResultError":
            self.pending[test] = (None, None)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.pending[getattr(test, "test_case", test)] = ("skipped", "SkipTest")

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.pending[test] = ("skipped", "ExpectedFailure")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.pending[test] = ("error", "UnexpectedSuccess")

    def addError(self, test, err):
        super().addError(test, err)
        if test not in self.started:
            self.record(test, "error", err[0].__name__, 0)
        else:
            self.pending[test] = ("error", err[0].__name__)

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.pending[test] = ("failure", err[0].__name__)

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err:
            self.pending[test] = (
                "failure" if issubclass(err[0], test.failureException) else "error",
                err[0].__name__,
            )

    def stopTest(self, test):
        self.record(
            test, *self.pending.pop(test), time.monotonic() - self.started.pop(test)
        )
        super().stopTest(test)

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
