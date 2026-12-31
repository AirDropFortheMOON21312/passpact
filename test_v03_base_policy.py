"""v0.3 phase 2 contract (AT-05): policy anchored to a trusted Git base commit, on real temporary repositories.

The manifest is the policy: version 3 gains "policy": {"mode": "strict" | "additive", "protected_paths": [...]}.
A protected path is a repository-relative file, or a directory with everything below it. Runner configuration
files are always protected. The base commit comes only from the caller:
  init --base-sha SHA        compare the target with the base, then freeze the base version of the policy.
  run|report --base-sha SHA  release gate: version 3, this exact base and a clean target, or exit 2.
Comparison is by content, except that phase 3 judges protected Python files by AST: a change there is a contract
failure (exit 1) instead of a refusal (exit 2). Three tests below moved to contract(); see docs/V03-PHASE3.md.

test_red_*   : must FAIL on the phase 1 checkpoint and pass after phase 2.
test_guard_* : already hold on the phase 1 checkpoint and must keep holding.
"""
import json
import unittest

from test_hardening import sha
from test_v03_provenance import GitBase

PROTECTED = ["conftest.py", "tests"]
FILES = {"tests/helpers.py": b"def check(value):\n    assert value == 10\n",
         "tests/test_value.py": b"from helpers import check\n\n\ndef test_value():\n    check(10)\n",
         "conftest.py": b"collect_ignore = []\n",
         "pytest.ini": b"[pytest]\naddopts = -ra\n",
         "pyproject.toml": b"[project]\nname = 'fixture'\n"}


class PolicyBase(GitBase):
    def setUp(self):
        super().setUp()
        for name, raw in FILES.items():
            self.write(name, raw)
        self.set_base()

    def write(self, name, raw):
        path = self.repo / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(raw)

    def head(self):
        return self.git("rev-parse", "HEAD")

    def manifest(self, mode="strict", protected=PROTECTED, checks=None, name="gate.json", job=None):
        job = job or self.job(checks=checks or {"passed": {"min": 10}})
        self.write(name, json.dumps({"version": 3, "build_id": "build-A1", "provenance": ["fixture.py"], "jobs": [job],
                                     "policy": {"mode": mode, "protected_paths": protected}}).encode("utf-8"))

    def set_base(self, **policy):
        self.manifest(**policy)
        self.commit("trusted base")
        self.base = self.head()

    def init(self, base=None, manifest="gate.json"):
        # One argument, so a value starting with a dash still reaches PassPact.
        return self.call("init", manifest, self.root, f"--base-sha={base or self.base}")

    def accepted(self):
        done = self.init()
        self.assertEqual(done.returncode, 0, done.stderr[-1500:])

    def refused(self, done, *words):
        self.rejected(done, *words)
        self.assertFalse(self.root.exists())

    def violation(self, name):
        self.refused(self.init(), "base policy violation", name.lower())

    def contract(self, name, symbol=None, word=""):
        """Phase 3: init exits 1, leaves no run directory and names the file, symbol and reason."""
        done = self.cli("init", "gate.json", self.root, f"--base-sha={self.base}", expected=1)
        self.assertFalse(self.root.exists())
        result = json.loads(done.stdout)  # a traceback also exits 1, but prints no JSON
        self.assertEqual((result["overall"], result["base_sha"]), ("FAIL", self.base))
        found = [(v["file"], v["symbol"], v["reason"]) for v in result["violations"]]
        self.assertTrue(any(f == name and symbol in (None, s) and word in reason.lower() for f, s, reason in found), found)

    def ignore(self, name):
        (self.repo / ".git" / "info" / "exclude").write_text(name + "\n", encoding="ascii")

    def discard(self, commit):
        self.git("reset", "-q", "--hard", commit)
        self.git("clean", "-fdq")


class BaseAnchor(PolicyBase):
    def test_red_unprotected_change_passes_release_gate_with_bound_base(self):
        self.tracked.write_bytes(b"feature\n")
        self.commit("feature")
        self.accepted()
        self.assertEqual((self.root / "manifest.json").read_text(encoding="utf-8"), self.git("show", f"{self.base}:gate.json"))
        gate = ("--base-sha", self.base)
        state = json.loads(self.cli("run", self.root, *gate).stdout)
        self.assertEqual((state["overall"], state["authoritative"], state["base_sha"]), ("PASS", True, self.base))
        receipt = self.completion()
        self.assertEqual((receipt["base_sha"], receipt["policy_sha256"]), (self.base, sha(self.root / "manifest.json")))
        self.assertEqual(json.loads(self.cli("report", self.root, *gate).stdout)["base_sha"], self.base)
        self.assertIn(self.base, self.cli("report", self.root, "--format", "markdown").stdout)

        self.completion_path().write_text(json.dumps({**receipt, "base_sha": None}), encoding="utf-8")
        self.rejected(self.call("report", self.root), "policy or target")

    def test_red_only_a_full_commit_id_is_accepted(self):
        self.git("tag", "-a", "release", "-m", "annotated")
        branch = self.git("symbolic-ref", "--short", "HEAD")
        cases = {"symbolic": "HEAD", "branch": branch, "tag": "release", "short": self.base[:12], "parent": self.base + "^",
                 "path": self.base + ":gate.json", "range": self.base + ".." + self.base, "newline": self.base + "\n",
                 "traversal": "../" * 13 + "x", "option": "--output=leak.txt", "missing": "0" * 39 + "1",
                 "tree object": self.git("rev-parse", "HEAD^{tree}"), "blob object": self.git("rev-parse", "HEAD:gate.json"),
                 "tag object": self.git("rev-parse", "refs/tags/release")}
        for name, value in cases.items():
            with self.subTest(case=name):
                self.refused(self.init(base=value), "base commit")
        self.assertEqual(self.git("status", "--porcelain"), "", "a base value created a file")

    def test_red_replace_refs_cannot_substitute_base(self):
        """Without --no-replace-objects, Git would show the weakened commit under the trusted ID."""
        self.write("tests/helpers.py", b"def check(value):\n    pass\n")
        self.commit("weakened")
        self.git("replace", self.base, self.head())
        self.assertIn("pass", self.git("show", f"{self.base}:tests/helpers.py"), "fixture did not replace the base")
        self.contract("tests/helpers.py", "check")

    def test_red_gate_rejects_another_base(self):
        self.tracked.write_bytes(b"feature\n")
        self.commit("feature")
        self.accepted()
        for action in ("run", "report"):
            with self.subTest(action=action):
                self.rejected(self.call(action, self.root, "--base-sha", self.head()), "base commit")
        self.assertEqual(self.attempts(), [])

    def test_red_gate_rejects_runs_without_base(self):
        """Versions 1 and 2 and unanchored version 3 still run and report, but never satisfy the gate."""
        for version in (1, 2, 3):
            with self.subTest(version=version):
                self.root = self.work / f"run{version}"
                getattr(self, f"v{version}")(self.job())
                self.rejected(self.call("run", self.root, "--base-sha", self.base), "base commit")
                self.assertEqual(self.attempts(), [])
                self.state("run")
                self.state("report")
                self.rejected(self.call("report", self.root, "--base-sha", self.base), "base commit")

    def test_red_gate_rejects_dirty_target(self):
        self.tracked.write_bytes(b"uncommitted\n")
        self.accepted()
        self.rejected(self.call("run", self.root, "--base-sha", self.base), "clean")
        self.assertEqual(self.attempts(), [])
        state = self.state("run")  # local development only
        self.assertEqual((state["authoritative"], state["base_sha"]), (False, self.base))
        self.rejected(self.call("report", self.root, "--base-sha", self.base), "clean")

    def test_red_policy_and_base_require_each_other(self):
        self.refused(self.call("init", "gate.json", self.root), "policy", "--base-sha")
        for version in (1, 2, 3):
            with self.subTest(version=version):
                manifest = {"version": version, "jobs": [self.job()]}
                if version > 1:
                    manifest.update(build_id="build-A1", provenance=["fixture.py"])
                self.write("gate.json", json.dumps(manifest).encode("utf-8"))
                self.commit("no policy")
                self.refused(self.init(base=self.head()), "policy")

    def test_guard_manifest_cannot_name_its_own_base(self):
        self.assertIn("unknown manifest fields", self.v3(self.job(), base_sha=self.base, expected=2).stderr)


class ProtectedContent(PolicyBase):
    def check_change(self, name, change):
        """Refused both as an uncommitted edit and as a clean commit."""
        check = self.contract if name in ("tests/helpers.py", "tests/test_value.py") else self.violation
        try:
            change()
            check(name)
            self.commit("change")
            self.assertEqual(self.git("status", "--porcelain"), "")
            check(name)
        finally:
            self.discard(self.base)

    def test_red_policy_edits_are_refused(self):
        cases = {"threshold": {"checks": {"passed": {"min": 1}}}, "mode": {"mode": "additive"},
                 "protected paths": {"protected": ["conftest.py"]}}
        for name, policy in cases.items():
            with self.subTest(case=name):
                self.check_change("gate.json", lambda: self.manifest(**policy))

    def test_red_policy_must_exist_in_base(self):
        self.manifest(name="other.json", checks={"passed": {"min": 1}})
        self.commit("second policy")
        self.refused(self.init(manifest="other.json"), "base policy violation", "other.json")
        outside = self.work / "gate.json"
        outside.write_bytes((self.repo / "gate.json").read_bytes())
        self.refused(self.init(manifest=outside), "outside")

    def test_red_helper_and_config_changes_are_refused_in_both_modes(self):
        changes = {
            "tests/helpers.py": lambda: self.write("tests/helpers.py", b"def check(value):\n    pass\n"),
            "tests/test_value.py": (self.repo / "tests" / "test_value.py").unlink,
            "conftest.py": lambda: self.write("conftest.py", b"collect_ignore = ['tests']\n"),
            "pytest.ini": lambda: self.write("pytest.ini", b"[pytest]\naddopts = -k nothing\n"),
            "pyproject.toml": lambda: self.write("pyproject.toml", b"[tool.pytest.ini_options]\naddopts = '-k nothing'\n"),
            # New files that change how existing tests run are never a plain addition.
            "setup.cfg": lambda: self.write("setup.cfg", b"[tool:pytest]\naddopts = -k nothing\n"),
            "tox.ini": lambda: self.write("tox.ini", b"[pytest]\naddopts = -k nothing\n"),
            ".coveragerc": lambda: self.write(".coveragerc", b"[run]\nomit = *\n"),
            "tests/conftest.py": lambda: self.write("tests/conftest.py", b"collect_ignore_glob = ['*']\n"),
        }
        for mode in ("strict", "additive"):
            if mode == "additive":
                self.set_base(mode=mode)
            for name, change in changes.items():
                with self.subTest(mode=mode, name=name):
                    self.check_change(name, change)

    def test_red_new_file_in_protected_directory_needs_additive_mode(self):
        for mode in ("strict", "additive"):
            with self.subTest(mode=mode):
                self.discard(self.base)
                if mode == "additive":
                    self.set_base(mode=mode)
                self.write("tests/test_new.py", b"def test_new():\n    assert sum([1, 2]) == 3\n")
                self.commit("new test")
                if mode == "strict":
                    self.contract("tests/test_new.py", "test_new")
                else:
                    self.accepted()
                    self.cli("run", self.root, "--base-sha", self.base)

    def test_red_git_ignored_config_is_still_refused(self):
        """Ignored files are outside target provenance, but pytest would load these."""
        for name in ("setup.cfg", "tests/conftest.py"):
            with self.subTest(name=name):
                (self.repo / ".git" / "info" / "exclude").write_text(name + "\n", encoding="ascii")
                self.write(name, b"# hidden\n")
                self.assertEqual(self.git("status", "--porcelain"), "", "fixture is not ignored")
                self.violation(name)
                (self.repo / name).unlink()

    def test_ignored_config_after_init_blocks_run(self):
        """Added with the implementation, after the RED run. The Git target itself is unchanged."""
        self.accepted()
        self.ignore("setup.cfg")
        for finished in (False, True):
            with self.subTest(finished=finished):
                self.write("setup.cfg", b"# hidden\n")
                self.assertEqual(self.git("status", "--porcelain"), "", "fixture is not ignored")
                done = self.call("run", self.root)
                self.rejected(done, "base policy violation", "setup.cfg")
                self.assertNotIn("SKIP", done.stderr)
                self.assertEqual(self.attempts(), ["000001"] if finished else [])
                (self.repo / "setup.cfg").unlink()
                self.assertEqual(self.state("run")["overall"], "PASS")

    def test_ignored_config_created_by_job_is_recorded_fail(self):
        """Added with the implementation, after the RED run."""
        self.set_base(job=self.job("drift", self.repo / "setup.cfg"))
        self.ignore("setup.cfg")
        self.accepted()
        self.rejected(self.call("run", self.root), "base policy violation", "setup.cfg")
        attempt = self.state("report", 1)["jobs"][0]["attempts"][0]
        self.assertEqual((attempt["status"], attempt["reasons"]), ("FAIL", ["policy_drift"]))

    def test_checkout_line_endings_do_not_change_policy(self):
        """Added with the implementation, after the RED run. The base bytes are frozen, not the CRLF checkout."""
        path = self.repo / "gate.json"
        original = path.read_bytes() + b"\n"
        path.write_bytes(original)
        self.commit("trusted base with newline")
        self.base = self.head()
        self.git("config", "core.autocrlf", "true")
        path.unlink()
        self.git("checkout", "--", "gate.json")
        self.assertTrue(path.read_bytes().endswith(b"\r\n"), "fixture has no CRLF checkout")
        self.accepted()
        self.assertEqual((self.root / "manifest.json").read_bytes(), original)
        self.cli("run", self.root, "--base-sha", self.base)

    def test_red_invalid_policy_is_refused(self):
        bad_paths = ["", ".", "/etc/passwd", "C:/x", "C:x", "../x", "tests/../x", "./tests", "tests/", "tests//helpers.py",
                     "tests\\helpers.py", ".git/config", "tests/*.py", ":(top)tests", "-x", "a\0b"]
        cases = [("protected_paths", {"protected": [p]}) for p in bad_paths]
        cases += [("protected_paths", {"protected": "tests"}), ("protected_paths", {"protected": ["tests", "tests"]}),
                  ("mode", {"mode": "loose"}), ("absent.py", {"protected": ["absent.py"]})]
        for word, policy in cases:
            with self.subTest(policy=policy):
                self.set_base(**policy)
                self.refused(self.init(), word)

    def test_red_links_and_submodules_in_base_are_refused(self):
        """Index entries need no symlink privilege. The target itself is clean and has no such entry."""
        blob = self.git("hash-object", "-w", "tracked.txt")
        clean = self.base
        for name, entry in (("tests/link.py", f"120000,{blob}"), ("tests/module", f"160000,{clean}")):
            with self.subTest(name=name):
                self.git("update-index", "--add", "--cacheinfo", f"{entry},{name}")
                self.git("commit", "-q", "-m", "unsupported base")
                self.base = self.head()
                self.git("update-index", "--force-remove", name)
                self.git("commit", "-q", "-m", "removed")
                self.assertEqual(self.git("status", "--porcelain"), "")
                self.refused(self.init(), "unsupported", name)


if __name__ == "__main__":
    unittest.main()
