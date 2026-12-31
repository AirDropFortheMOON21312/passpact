"""Run one unittest or pytest suite and record exact node IDs. Started by passpact.py as:

  PYTHON -B passpact_adapter.py unittest|pytest [runner arguments...]

Exit 0 means that every problem is in the record; passpact.py then compares it with the baseline.
"""
import json
import os
import sys

# Mildest first: with subtests or several phases the most severe outcome of a test counts.
OUTCOMES = ("passed", "deselected", "xpassed", "xfailed", "skipped", "failed", "error")


def note(seen, node_id, outcome):
    seen[node_id] = max(seen.get(node_id, "passed"), outcome, key=OUTCOMES.index)


def enter_target(result):
    """Make the target importable. Call this only once the runner is imported, so the target cannot replace it."""
    # Bytecode is looked up below this path, which is never a directory, instead of in the target's __pycache__.
    sys.pycache_prefix = result
    sys.path.insert(0, os.getcwd())


def run_unittest(args, result):
    import unittest
    enter_target(result)
    collected, seen = set(), {}

    def record(test, outcome):
        if isinstance(test, unittest.case._SubTest):  # a subtest counts for its test
            test = test.test_case
        note(seen, test.id(), outcome)

    def flatten(test):
        if isinstance(test, unittest.TestSuite):
            for child in test:
                yield from flatten(child)
        else:
            yield test.id()

    class Result(unittest.TextTestResult):
        def addSuccess(self, test):
            super().addSuccess(test)
            record(test, "passed")

        def addFailure(self, test, err):
            super().addFailure(test, err)
            record(test, "failed")

        def addError(self, test, err):
            super().addError(test, err)
            record(test, "error")

        def addSkip(self, test, reason):
            super().addSkip(test, reason)
            record(test, "skipped")

        def addExpectedFailure(self, test, err):
            super().addExpectedFailure(test, err)
            record(test, "xfailed")

        def addUnexpectedSuccess(self, test):
            super().addUnexpectedSuccess(test)
            record(test, "xpassed")

        def addSubTest(self, test, subtest, err):
            super().addSubTest(test, subtest, err)
            if err is not None:
                record(test, "failed" if issubclass(err[0], test.failureException) else "error")

    class Runner(unittest.TextTestRunner):
        resultclass = Result

        def run(self, test):
            collected.update(flatten(test))
            return super().run(test)

    unittest.main(module=None, argv=["python -m unittest", *args], testRunner=Runner, exit=False)
    return 0, collected, seen


def run_pytest(args, result):
    import pytest
    enter_target(result)
    collected, seen, finished = set(), {}, set()

    class Recorder:
        def pytest_itemcollected(self, item):
            collected.add(item.nodeid)

        def pytest_deselected(self, items):
            for item in items:
                note(seen, item.nodeid, "deselected")

        def pytest_collectreport(self, report):
            if not report.passed:
                collected.add(report.nodeid)
                note(seen, report.nodeid, "skipped" if report.skipped else "error")

        def pytest_runtest_logreport(self, report):
            expected = hasattr(report, "wasxfail")
            if report.when == "teardown":
                finished.add(report.nodeid)
            if report.passed:
                if report.when == "call":
                    note(seen, report.nodeid, "xpassed" if expected else "passed")
            elif report.skipped:
                note(seen, report.nodeid, "xfailed" if expected else "skipped")
            else:
                note(seen, report.nodeid, "failed" if report.when == "call" else "error")

    # Without the cache plugin nothing is written to the target.
    status = int(pytest.main(["-p", "no:cacheprovider", *args], plugins=[Recorder()]))
    # A passed subtest is reported before its test ends, so a pass counts only after teardown.
    seen = {n: outcome for n, outcome in seen.items() if outcome != "passed" or n in finished}
    clean = all(seen.get(n) == "passed" for n in collected)
    # 5: nothing collected. 1 and 2: failures or an interrupted session, complete only if the record shows a problem.
    if status == 5 or (status in (1, 2) and not clean):
        status = 0
    return status, collected, seen


def main():
    runner, args = sys.argv[1], sys.argv[2:]
    del sys.argv[1]
    result = os.environ["PASSPACT_RESULT"]
    identity = {"job_id": os.environ["PASSPACT_JOB_ID"], "seed": int(os.environ["PASSPACT_SEED"])}
    # Python puts the script's directory first, where it would shadow other modules. Drop only that entry: for an
    # installed PassPact the same directory is also listed later, as the site-packages that holds pytest.
    if os.path.realpath(sys.path[0]) == os.path.dirname(os.path.realpath(__file__)):
        del sys.path[0]
    status, collected, seen = {"unittest": run_unittest, "pytest": run_pytest}[runner](args, result)
    unknown = sorted(set(seen) - collected)
    if unknown:  # for example an error in tearDownClass, which belongs to no single test
        print("PassPact: problems outside a collected test:", *map(ascii, unknown), sep="\n  ", file=sys.stderr)
        status = status or 1
    outcomes = {k: sorted(n for n, outcome in seen.items() if outcome == k) for k in OUTCOMES}
    record = {"runner": runner, "collected_node_ids": sorted(collected), "outcomes": outcomes,
              "executed_node_ids": sorted(n for n, outcome in seen.items() if outcome not in ("skipped", "deselected"))}
    with open(result, "x", encoding="ascii") as f:
        json.dump({**identity, "metrics": {k: len(v) for k, v in outcomes.items()}, "tests": record}, f, separators=(",", ":"))
    return status


if __name__ == "__main__":
    sys.exit(main())
