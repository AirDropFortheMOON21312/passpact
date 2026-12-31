"""v0.3 phase 3 contract (AT-01..AT-04): Python test AST guard and node-ID parity, on real temporary repositories.

Static check, whenever a policy is anchored, at init and without running any code:
  A protected .py file (runner configuration excepted) is compared by canonical AST: docstrings, comments and
  formatting do not count, everything else does, including imports, constants, classes, setUp and helpers.
  additive also allows new tests: test* functions, test* methods, unittest.TestCase or plain Test* classes, and
  new test_*.py / *_test.py files holding only imports and such tests. A new test needs a direct, reachable,
  non-constant assertion. Its only allowed decorator is pytest.mark.parametrize.
  A violation is a contract failure: init exits 1, leaves no run directory and prints
  {"overall": "FAIL", "base_sha": SHA, "violations": [{"file", "symbol", "reason"}]} on stdout.
  symbol is "test_x", "Class.test_x", "Class" or "<module>".
Integrity refusals stay at exit 2 and win over contract failures: policy, runner configuration, links, other
protected files, and Python hidden from Git status in a protected directory (__pycache__ is allowed, never read).

Runtime check, a version 3 job field, allowed only with a policy:
  "tests": {"runner": "unittest" | "pytest", "node_ids": [...]}, with argv = [PYTHON, runner arguments...]
  PassPact starts its own adapter with that interpreter; the working directory is importable, as with python -m,
  but the target cannot replace the runner. The adapter exits 0 once every problem is in its record. node_ids is the baseline, so it comes from the base commit.
  result.json gains "tests": {"runner", "collected_node_ids", "executed_node_ids", "outcomes"}; lists are sorted and
  outcomes has the seven keys below. metrics holds their counts. executed = every outcome but skipped and deselected.
  PASS needs every collected ID passed and every baseline ID collected; strict also refuses other IDs.
  Reports show the record as attempt["tests"]; reasons name the ID.

This does not prove semantic equivalence: code under test shares the adapter's process and can still lie.

test_red_*   : must FAIL on the phase 2 checkpoint and pass after phase 3.
test_guard_* : already hold on the phase 2 checkpoint and must keep holding.
"""
import ast
from contextlib import contextmanager
import importlib.util
import json
import py_compile
import shutil
import subprocess
import sys
import unittest

from test_hardening import BASE
from test_v03_base_policy import PolicyBase

MODES = ("strict", "additive")
OUTCOMES = ("passed", "failed", "error", "skipped", "xfailed", "xpassed", "deselected")
CHECKS = {name: {"min": 0} for name in OUTCOMES}  # never the reason for a FAIL here
NAMES = ["test_a", "test_b", "test_c", "test_d", "test_e"]
TEST, HELPER, NEW = "tests/test_value.py", "tests/helpers.py", "tests/test_new.py"

HELPER_SOURCE = '''"""Shared checks."""


def check(case, value, expected):
    case.assertIsInstance(value, int)
    case.assertEqual(value, expected)
'''
TEST_SOURCE = '''"""Fixture suite."""
import unittest

from tests.helpers import check
from value import cleanup, total

CASES = [([1, 2], 3), ([5, 5], 10)]


class Values(unittest.TestCase):
    """Fixture class."""

    def setUp(self):
        self.base = total([1])

    @classmethod
    def tearDownClass(cls):
        cleanup()

    def test_a(self):
        """First."""
        self.assertEqual(total([1, 2]), 3)

    def test_b(self):
        check(self, total([2, 2]), 4)

    def test_c(self):
        result = total([self.base, 4])
        self.assertEqual(result, 5)
        self.assertGreater(result, 4)

    def test_d(self):
        assert total([]) == 0

    def test_e(self):
        for values, expected in CASES:
            with self.subTest(values=values):
                check(self, total(values), expected)
'''
A_DEF = "    def test_a(self):\n"
A_LINE = "        self.assertEqual(total([1, 2]), 3)\n"
B_TEST = "    def test_b(self):\n        check(self, total([2, 2]), 4)\n"
CLASS = "class Values(unittest.TestCase):\n"
HEADER = "import unittest\n\nimport pytest\n\nfrom value import total\n\n\n"
GOOD = "def test_new():\n    assert total([3]) == 3\n"


class ContractBase(PolicyBase):
    def setUp(self):
        super().setUp()
        self.write("tests/__init__.py", b"")
        self.write(HELPER, HELPER_SOURCE.encode("ascii"))
        self.write(TEST, TEST_SOURCE.encode("ascii"))
        self.product()
        self.set_base(mode="additive")

    def product(self, line="pass", cleanup="pass", head=""):
        """The code under test. It is not protected, so a patch may change it."""
        self.write("value.py", (f"{head}def total(values):\n    {line}\n    return sum(values)\n\n\n"
                                f"def cleanup():\n    {cleanup}\n").encode("ascii"))

    def edit(self, old, new, name=TEST):
        text = (self.repo / name).read_bytes().decode("ascii")
        self.assertEqual(text.count(old), 1, f"fixture edit is ambiguous: {old}")
        self.write(name, text.replace(old, new).encode("ascii"))

    def append(self, text, name=TEST):
        self.write(name, (self.repo / name).read_bytes() + text.encode("ascii"))

    @contextmanager
    def case(self, **params):
        """One subtest starting from the base commit and no run directory."""
        with self.subTest(**params):
            try:
                yield
            finally:
                shutil.rmtree(self.root, ignore_errors=True)
                self.discard(self.base)


class ExistingTests(ContractBase):
    def test_red_deleted_or_renamed_tests_are_named(self):
        path = self.repo / TEST
        cases = {
            "deleted": (lambda: self.edit(B_TEST, ""), ["Values.test_b"]),
            "renamed": (lambda: self.edit("def test_b", "def test_renamed"), ["Values.test_b"]),
            "conditional": (lambda: self.edit(B_TEST, "    if False:\n        def test_b(self):\n"
                                                      "            check(self, total([2, 2]), 4)\n"), ["Values.test_b"]),
            "file deleted": (path.unlink, [f"Values.{n}" for n in NAMES]),
            "file renamed": (lambda: path.rename(path.with_name("test_other.py")), [f"Values.{n}" for n in NAMES]),
        }
        for mode in MODES:
            self.set_base(mode=mode)
            for name, (change, symbols) in cases.items():
                with self.case(mode=mode, change=name):
                    change()
                    self.commit("change")
                    for symbol in symbols:
                        self.contract(TEST, symbol, "missing")

    def test_red_existing_tests_cannot_be_skipped(self):
        for marker, word in (("unittest.skip('x')", "skip"), ("unittest.skipIf(True, 'x')", "skipif"),
                             ("unittest.skipUnless(False, 'x')", "skipunless"), ("unittest.expectedFailure", "expectedfailure"),
                             ("pytest.mark.skip", "skip"), ("pytest.mark.skipif(True, reason='x')", "skipif"),
                             ("pytest.mark.xfail", "xfail")):
            with self.case(decorator=marker):
                self.edit(A_DEF, f"    @{marker}\n{A_DEF}")
                self.contract(TEST, "Values.test_a", word)
        for call, word in (("self.skipTest('x')", "skiptest"), ("raise unittest.SkipTest('x')", "skiptest"),
                           ("pytest.skip('x')", "skip"), ("pytest.xfail('x')", "xfail")):
            with self.case(call=call):
                self.edit(A_LINE, f"        {call}\n{A_LINE}")
                self.contract(TEST, "Values.test_a", word)

    def test_red_existing_tests_cannot_be_weakened(self):
        for body, word in (("pass", "empty"), ("...", "empty"), ("return\n" + A_LINE.rstrip(), "return"),
                           ("assert True", "trivial"), ("assert 1 == 1", "trivial"), ("self.assertTrue(True)", "trivial"),
                           ("self.assertEqual(3, 3)", "trivial"), ("total([1, 2])", "assertion"),
                           ("self.assertEqual(total([1, 2]), total([1, 2]))", "changed")):
            with self.case(body=body):
                self.edit(A_LINE, f"        {body}\n")
                self.contract(TEST, "Values.test_a", word)
        with self.case(body="one assertion of two removed"):
            self.edit("        self.assertGreater(result, 4)\n", "")
            self.contract(TEST, "Values.test_c", "assertion")

    def test_red_weakened_test_or_helper_fails_in_both_modes(self):
        for mode in MODES:
            self.set_base(mode=mode)
            for name, symbol, old in ((TEST, "Values.test_a", A_LINE), (HELPER, "check", "    case.assertEqual(value, expected)\n")):
                for committed in (False, True):
                    with self.case(mode=mode, name=name, committed=committed):
                        self.edit(old, old[:len(old) - len(old.lstrip())] + "pass\n", name)
                        if committed:
                            self.commit("change")
                        self.contract(name, symbol)
            with self.case(mode=mode, name=HELPER, change="deleted"):
                (self.repo / HELPER).unlink()
                self.contract(HELPER, "check", "missing")

    def test_red_module_and_class_scaffolding_is_frozen(self):
        """Additive mode; None means that either the new name or its scope may be reported."""
        def insert(line):
            return CLASS, CLASS + f"    {line}\n"

        edits = {
            "shrunk data": ("CASES = [([1, 2], 3), ([5, 5], 10)]", "CASES = []", "<module>"),
            "replaced import": ("from tests.helpers import check\n", "check = print\n", "<module>"),
            "class base": (CLASS, "class Values(object):\n", "Values"),
            "class decorator": (CLASS, "@unittest.skip('x')\n" + CLASS, "Values"),
            "disabled class": (*insert("__test__ = False"), "Values"),
            "setUp": ("self.base = total([1])", "self.skipTest('x')", "Values.setUp"),
            "async test": (A_DEF, "    async def test_a(self):\n", "Values.test_a"),
            "overridden assertion": (*insert("def assertEqual(self, *args): pass"), None),
            "rebound test": (A_DEF, "    test_b = None\n" + A_DEF, None),
            "duplicate test": ("    def test_e(self):\n", A_DEF + "        self.assertEqual(total([1]), 1)\n\n    def test_e(self):\n",
                               "Values.test_a"),
        }
        for name, (old, new, symbol) in edits.items():
            with self.case(change=name):
                self.edit(old, new)
                self.contract(TEST, symbol)
        additions = {
            "load_tests": ("def load_tests(loader, tests, pattern):\n    return unittest.TestSuite()\n", None),
            "deleted attribute": ("del Values.test_a\n", "<module>"),
            "patched framework": ("unittest.TestCase.assertEqual = print\n", "<module>"),
            "duplicate class": (CLASS + "    def test_z(self):\n        self.assertEqual(total([1]), 1)\n", "Values"),
            "syntax error": ("def broken(:\n", "<module>"),
        }
        for name, (text, symbol) in additions.items():
            with self.case(change=name):
                self.append("\n\n" + text)
                self.contract(TEST, symbol, "syntax" if name == "syntax error" else "")

    def test_red_docstrings_comments_and_format_are_not_changes(self):
        for mode in MODES:
            self.set_base(mode=mode)
            with self.case(mode=mode):
                self.edit('"""Fixture suite."""\n', "# No module docstring.\n")
                self.edit('"""Fixture class."""', "'''Reworded.'''")
                self.edit(A_LINE, "        self.assertEqual(\n            (total([1, 2,])),  # comment\n            3,\n        )\n")
                self.edit(B_TEST, B_TEST.replace(":\n", ":\n        'New docstring.'\n\n", 1))
                self.edit('"""Shared checks."""', '"""Other text."""', HELPER)
                self.commit("format")
                self.accepted()


class NewTests(ContractBase):
    def test_red_new_real_tests_need_additive_mode(self):
        method = "    def test_new(self):\n        self.assertEqual(total([3]), 3)\n"
        cases = {
            "method": (TEST, lambda: self.edit(B_TEST, method + "\n" + B_TEST), "Values.test_new"),
            "function": (TEST, lambda: self.append("\n\n" + GOOD), "test_new"),
            "class": (TEST, lambda: self.append("\n\nclass More(unittest.TestCase):\n" + method), None),
            "file": (NEW, lambda: self.write(NEW, (HEADER + GOOD + "\n\n@pytest.mark.parametrize('value', [1, 2])\n"
                                                   "def test_each(value):\n    assert total([value]) == value\n\n\n"
                                                   "class Extra(unittest.TestCase):\n" + method).encode("ascii")), None),
        }
        for mode in MODES:
            self.set_base(mode=mode)
            for kind, (name, change, symbol) in cases.items():
                with self.case(mode=mode, kind=kind):
                    change()
                    self.commit("new test")
                    if mode == "strict":
                        self.contract(name, symbol)
                    else:
                        self.accepted()

    def test_red_new_test_must_be_real(self):
        real = "assert total([3]) == 3"
        bodies = {"pass": "empty", "...": "empty", "'Docstring only.'": "empty", "total([3])": "assertion",
                  "assert True": "trivial", "assert 1 == 1": "trivial", "assert (1, 'x')": "trivial",
                  f"return\n    {real}": "", f"if False:\n        {real}": "", f"def inner():\n        {real}": "",
                  f"try:\n        {real}\n    except AssertionError:\n        pass": "",
                  f"pytest.skip('x')\n    {real}": "skip", f"pytest.xfail('x')\n    {real}": "xfail"}
        for body, word in bodies.items():
            with self.case(body=body):
                self.write(NEW, f"{HEADER}def test_new():\n    {body}\n".encode("ascii"))
                self.contract(NEW, "test_new", word)
        for marker in ("pytest.mark.skip", "pytest.mark.xfail", "unittest.skip('x')", "unittest.expectedFailure",
                       "pytest.fixture(autouse=True)"):
            with self.case(decorator=marker):
                self.write(NEW, f"{HEADER}@{marker}\n{GOOD}".encode("ascii"))
                self.contract(NEW, "test_new")

    def test_red_new_test_file_cannot_change_other_tests(self):
        for extra in ("unittest.TestCase.assertEqual = print\n", "pytest_plugins = []\n", "def setUpModule():\n    pass\n",
                      "def load_tests(loader, tests, pattern):\n    return tests\n", "def helper():\n    return 1\n",
                      "@pytest.fixture(autouse=True)\ndef quiet():\n    pass\n"):
            with self.case(extra=extra):
                self.write(NEW, (HEADER + extra + "\n\n" + GOOD).encode("ascii"))
                self.contract(NEW)
        with self.case(extra="no test at all"):
            self.write(NEW, HEADER.encode("ascii"))
            self.contract(NEW)

    def test_red_new_modules_cannot_be_added_or_shadow(self):
        """The regular package shared/helpers/ wins over shared/helpers.py, although only the file is protected."""
        self.write("shared/helpers.py", b"LIMIT = 3\n")
        protected = ["tests", "shared/helpers.py"]
        self.set_base(mode="additive", protected=protected)
        for name, word in (("tests/util.py", ""), ("tests/helpers/__init__.py", ""), ("tests/sub/__init__.py", ""),
                           ("tests/helpers.pyd", ""), ("tests/helpers.so", ""), ("tests/extra.pyc", ""),
                           ("tests/sub/test_value.py", "shadow"), ("shared/helpers/__init__.py", "shadow")):
            with self.case(name=name):
                self.write(name, (HEADER + GOOD).encode("ascii"))
                self.contract(name, None, word)
        self.set_base(mode="strict", protected=protected)
        with self.case(mode="strict"):
            self.write("shared/helpers/__init__.py", b"LIMIT = 0\n")
            self.contract("shared/helpers/__init__.py", None, "shadow")

    def test_red_ignored_python_is_refused(self):
        """Hidden from the Git target, so this is an integrity refusal, also for a file that looks like a real test."""
        self.write("shared/helpers.py", b"LIMIT = 3\n")
        self.set_base(mode="additive", protected=["tests", "shared/helpers.py"])
        for name in ("tests/hidden.py", NEW, "tests/helpers/__init__.py", "tests/helpers.pyd", "tests/hidden.pyc",
                     "shared/helpers/__init__.py"):
            with self.case(name=name):
                self.ignore(name)
                self.write(name, (HEADER + GOOD).encode("ascii"))
                self.assertEqual(self.git("status", "--porcelain"), "", "fixture is not ignored")
                try:
                    self.violation(name)
                finally:
                    (self.repo / name).unlink()

    def test_red_new_root_module_cannot_shadow_a_single_protected_helper(self):
        """Tests that put shared/ on sys.path import the bare name, and the repository root comes first."""
        probe = [sys.executable, "-B", "-c", "import sys; sys.path.append('shared'); import helpers; print(helpers.LIMIT)"]

        def limit():
            return subprocess.run(probe, cwd=self.repo, env=self.env, capture_output=True, text=True, timeout=60).stdout.strip()

        self.write("shared/helpers.py", b"LIMIT = 3\n")
        for mode in MODES:
            self.set_base(mode=mode, protected=["shared/helpers.py"])
            self.assertEqual(limit(), "3", "fixture does not import the protected helper")
            for name in ("helpers.py", "helpers/__init__.py"):
                for state in ("untracked", "committed", "ignored"):
                    with self.case(mode=mode, name=name, state=state):
                        self.ignore("/" + name if state == "ignored" else "")
                        self.write(name, b"LIMIT = 0\n")
                        try:
                            self.assertEqual(limit(), "0", "fixture does not shadow the protected helper")
                            if state == "committed":
                                self.commit("shadow")
                            if state == "ignored":
                                self.assertEqual(self.git("status", "--porcelain"), "", "fixture is not ignored")
                                self.violation(name)
                            else:
                                self.contract(name, None, "shadow")
                        finally:
                            (self.repo / name).unlink()

    def test_guard_unrelated_modules_with_a_protected_name_are_allowed(self):
        """A nested module is another import; a root module that the base already has is unprotected, not new."""
        self.write("shared/helpers.py", b"LIMIT = 3\n")
        self.write("helpers.py", b"OTHER = 1\n")
        self.set_base(mode="strict", protected=["shared/helpers.py"])
        for name in ("app/helpers.py", "helpers.py"):
            with self.case(name=name):
                self.write(name, b"OTHER = 2\n")
                self.accepted()

    def test_guard_integrity_refusal_wins_over_contract_failure(self):
        self.edit(A_LINE, "        pass\n")
        self.write("pytest.ini", b"[pytest]\naddopts = -k nothing\n")
        self.violation("pytest.ini")

    def test_guard_protected_data_is_still_compared_by_content(self):
        self.write("tests/data.txt", b"1\n")
        self.set_base(mode="additive")
        self.write("tests/data.txt", b"2\n")
        self.violation("tests/data.txt")


class AdapterManifest(ContractBase):
    def test_red_invalid_tests_field_is_refused(self):
        good = {"runner": "unittest", "node_ids": ["a"]}
        for bad in (None, {}, {"runner": "unittest"}, {"node_ids": ["a"]}, {**good, "extra": 1}, {**good, "runner": "nose"},
                    {**good, "node_ids": []}, {**good, "node_ids": "a"}, {**good, "node_ids": ["a", "a"]},
                    {**good, "node_ids": [1]}, {**good, "node_ids": [""]}, {**good, "node_ids": ["a\nb"]}):
            with self.subTest(tests=bad):
                self.set_base(job=self.job(tests=bad))
                self.refused(self.init(), "tests")
        for version in ("v1", "v2", "v3"):  # no policy, so no trusted baseline
            with self.subTest(version=version):
                self.refused(getattr(self, version)(self.job(tests=good), expected=2), "tests")

    def test_guard_core_imports_only_stdlib(self):
        """Only pytest may be imported, and only inside a function of the adapter.

        The optional MCP server is the one file left out. It is not in allowed either, so no core file may import
        it or the SDK, not even inside a function.
        """
        files = [p for p in BASE.glob("*.py") if not p.name.startswith("test_") and p.name != "passpact_mcp.py"]
        allowed = set(sys.stdlib_module_names) | {p.stem for p in files}
        for path in files:
            tree = ast.parse(path.read_bytes())
            for nodes, extra in ((tree.body, set()), (ast.walk(tree), {"pytest"})):
                for node in nodes:
                    names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                             else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
                    self.assertLessEqual({n.split(".")[0] for n in names}, allowed | extra, path.name)


class RuntimeCases:
    """AT-03 and the adapters. Subclasses run every test with one real runner."""

    def ids(self, names):
        return sorted(self.prefix + name for name in names)

    def suite_job(self, args=(), names=NAMES):
        return self.job(argv=[sys.executable, *self.args, *args], checks=CHECKS,
                        tests={"runner": self.runner, "node_ids": self.ids(names)})

    def suite(self, mode="strict", **job):
        self.set_base(mode=mode, job=self.suite_job(**job))

    def record(self, collected, **outcomes):
        executed = [n for k, names in outcomes.items() if k not in ("skipped", "deselected") for n in names]
        return {"runner": self.runner, "collected_node_ids": self.ids(collected), "executed_node_ids": self.ids(executed),
                "outcomes": {k: self.ids(outcomes.get(k, ())) for k in OUTCOMES}}

    def check(self, expected, record, named=None):
        """Run once; named maps each test that must be reported to a word in its reason."""
        self.accepted()
        state = self.state("run", expected)
        attempt = state["jobs"][0]["attempts"][0]
        self.assertEqual(attempt["tests"], record)
        self.assertEqual(attempt["metrics"], {k: len(v) for k, v in record["outcomes"].items()})
        named = named or {}
        for name, word in named.items():
            node = self.prefix + name
            self.assertTrue(any(node in r and word in r for r in attempt["reasons"]), (node, word, attempt["reasons"]))
        for node in set(record["outcomes"]["passed"]) - set(self.ids(named)):
            self.assertNotIn(node, " ".join(attempt["reasons"]))
        return state

    def test_red_exact_pass_satisfies_release_gate(self):
        self.suite()
        self.product("values = list(values)")
        self.commit("refactor")
        before = self.check(0, self.record(NAMES, passed=NAMES))
        self.assertIs(before["authoritative"], True)
        self.assertEqual(self.git("status", "--porcelain"), "", "the adapter left files in the target")
        after = json.loads(self.cli("report", self.root, "--base-sha", self.base).stdout)
        self.assertEqual((before.pop("live_recheck"), after.pop("live_recheck")), ("performed", "not performed"))
        self.assertEqual(after, before)

    def test_red_filtered_subset_is_a_mismatch(self):
        """AT-03: three of five baseline IDs run, with an unchanged test AST."""
        kept, dropped = NAMES[:3], NAMES[3:]
        for mode in MODES:
            self.suite(mode, args=self.keep_three)
            with self.case(mode=mode):
                if self.runner == "pytest":
                    record, word = self.record(NAMES, passed=kept, deselected=dropped), "deselected"
                else:  # unittest never creates the filtered tests
                    record, word = self.record(kept, passed=kept), "not collected"
                self.check(1, record, {name: word for name in dropped})

    def test_red_skip_raised_by_product_code_is_a_mismatch(self):
        """The test AST is unchanged, and only one subtest of test_e is skipped."""
        self.suite()
        self.product("if values == [5, 5]: raise unittest.SkipTest('x')", head="import unittest\n\n\n")
        self.check(1, self.record(NAMES, passed=NAMES[:4], skipped=["test_e"]), {"test_e": "skipped"})

    def test_red_stopping_early_is_a_mismatch(self):
        self.suite(args=self.fail_fast)
        self.product("return -1")
        self.check(1, self.record(NAMES, failed=["test_a"]), {"test_a": "failed", **{n: "not executed" for n in NAMES[1:]}})

    def test_red_baseline_id_must_exist(self):
        self.suite(names=[*NAMES, "test_ghost"])
        self.check(1, self.record(NAMES, passed=NAMES), {"test_ghost": "not collected"})

    def test_red_strict_refuses_ids_outside_baseline(self):
        self.suite(names=NAMES[:4])
        self.check(1, self.record(NAMES, passed=NAMES), {"test_e": "unexpected"})

    def test_red_additive_runs_new_tests(self):
        self.suite("additive")
        names = [*NAMES, "test_new"]
        for expected in (3, 4):
            with self.case(expected=expected):
                self.edit(B_TEST, f"    def test_new(self):\n        self.assertEqual(total([3]), {expected})\n\n{B_TEST}")
                if expected == 3:
                    self.check(0, self.record(names, passed=names))
                else:
                    self.check(1, self.record(names, passed=NAMES, failed=["test_new"]), {"test_new": "failed"})

    def test_red_baseline_comes_from_base_commit(self):
        self.suite(args=self.keep_three)
        self.manifest(job=self.suite_job(args=self.keep_three, names=NAMES[:3]))
        self.commit("smaller baseline")
        self.violation("gate.json")

    def test_red_errors_outside_a_test_are_failures(self):
        self.suite()
        for name, changes in {"class teardown": {"cleanup": "raise RuntimeError('x')"},
                              "import": {"head": "raise RuntimeError('x')\n"}, "exit": {"head": "raise SystemExit(0)\n"},
                              "hard exit": {"head": "import os\nos._exit(0)\n"}}.items():
            with self.case(error=name):
                self.product(**changes)
                self.accepted()
                self.assertEqual(self.state("run", 1)["overall"], "FAIL")

    def test_red_target_cannot_replace_the_runner(self):
        self.suite()
        self.write(f"{self.runner}.py", b"raise RuntimeError('runner replaced')\n")
        self.check(0, self.record(NAMES, passed=NAMES))

    def test_red_bytecode_in_target_is_never_used(self):
        """An unchecked-hash .pyc replaces its source silently, and __pycache__ is normally ignored by Git."""
        self.suite()
        self.product("if values == [2, 2]: return 5")
        self.ignore("__pycache__/")
        source = self.work / "poison.py"
        source.write_bytes(b"def check(case, value, expected):\n    pass\n")
        cache = importlib.util.cache_from_source(str(self.repo / HELPER))
        py_compile.compile(str(source), cfile=cache, doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        probe = subprocess.run([sys.executable, "-B", "-c", "from tests.helpers import check; check(None, 1, 2)"],
                               cwd=self.repo, env=self.env, capture_output=True, timeout=60)
        self.assertEqual(probe.returncode, 0, "fixture bytecode is not effective")
        self.check(1, self.record(NAMES, passed=["test_a", *NAMES[2:]], failed=["test_b"]), {"test_b": "failed"})

    def test_red_every_outcome_is_recorded(self):
        names = [f"test_{k}" for k in self.kinds]
        self.write("tests/test_kinds.py", self.kinds_source.encode("ascii"))
        self.prefix, self.args = self.kinds_prefix, self.kinds_args
        self.suite(names=names)
        self.check(1, self.record(names, **{k: [f"test_{k}"] for k in self.kinds}),
                   {f"test_{k}": k for k in self.kinds if k != "passed"})


class UnittestRuntime(RuntimeCases, ContractBase):
    runner = "unittest"
    prefix = "tests.test_value.Values."
    args = ["discover", "-s", "tests", "-t", "."]
    keep_three = ["-k", "test_a", "-k", "test_b", "-k", "test_c"]
    fail_fast = ["-f"]
    kinds = OUTCOMES[:-1]
    kinds_prefix = "tests.test_kinds.Kinds."
    kinds_args = ["tests.test_kinds"]
    kinds_source = '''import unittest


class Kinds(unittest.TestCase):
    def test_passed(self):
        self.assertTrue(self.id())

    def test_failed(self):
        self.assertFalse(self.id())

    def test_error(self):
        raise RuntimeError("x")

    @unittest.skip("x")
    def test_skipped(self):
        self.assertTrue(self.id())

    @unittest.expectedFailure
    def test_xfailed(self):
        self.assertFalse(self.id())

    @unittest.expectedFailure
    def test_xpassed(self):
        self.assertTrue(self.id())
'''

    def test_red_inconsistent_result_is_a_failure(self):
        """The product writes result.json itself and exits; each record contradicts itself or the manifest."""
        self.suite()
        good = self.record(NAMES, passed=NAMES)
        first = good["collected_node_ids"][:1]
        metrics = {k: len(v) for k, v in good["outcomes"].items()}
        cases = {"no record": (metrics, None),
                 "wrong runner": (metrics, {**good, "runner": "pytest"}),
                 "extra field": (metrics, {**good, "extra": []}),
                 "duplicate ID": (metrics, {**good, "collected_node_ids": first + good["collected_node_ids"]}),
                 "not collected": (metrics, {**good, "collected_node_ids": good["collected_node_ids"][1:]}),
                 "not executed": (metrics, {**good, "executed_node_ids": good["executed_node_ids"][1:]}),
                 "two outcomes": ({**metrics, "skipped": 1}, {**good, "outcomes": {**good["outcomes"], "skipped": first}}),
                 "wrong count": ({**metrics, "passed": 6}, good)}
        for name, (counts, record) in cases.items():
            with self.case(record=name):
                result = {"job_id": "j1", "seed": 1729, "metrics": counts, **({"tests": record} if record else {})}
                self.product(head="import os\nwith open(os.environ['PASSPACT_RESULT'], 'w', encoding='utf-8') as f:\n"
                                  f"    f.write({json.dumps(result)!r})\nos._exit(0)\n")
                self.accepted()
                attempt = self.state("run", 1)["jobs"][0]["attempts"][0]
                self.assertIn("result", " ".join(attempt["reasons"]))


@unittest.skipUnless(importlib.util.find_spec("pytest"), "pytest is not installed")
class PytestRuntime(RuntimeCases, ContractBase):
    runner = "pytest"
    prefix = "tests/test_value.py::Values::"
    args = ["tests"]
    keep_three = ["-k", "test_a or test_b or test_c"]
    fail_fast = ["-x"]
    kinds = OUTCOMES
    kinds_prefix = "tests/test_kinds.py::"
    kinds_args = ["tests/test_kinds.py", "--deselect", "tests/test_kinds.py::test_deselected"]
    kinds_source = '''import pytest


@pytest.fixture
def broken():
    raise RuntimeError("x")


def test_passed(request):
    assert request


def test_failed(request):
    assert not request


def test_error(broken):
    assert broken


@pytest.mark.skip
def test_skipped(request):
    assert request


@pytest.mark.xfail
def test_xfailed(request):
    assert not request


@pytest.mark.xfail
def test_xpassed(request):
    assert request


def test_deselected(request):
    assert request
'''


if __name__ == "__main__":
    unittest.main()
