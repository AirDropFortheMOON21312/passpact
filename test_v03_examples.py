"""v0.3 phase 5 contract: two self-checking examples and the dogfood manifest. All tests must FAIL on the phase 4 checkpoint.

  python examples/pr_gate_demo.py   a small library PR: unfixed bug, bad patch, clean fix
  python examples/matrix_demo.py    a seeded simulation matrix: failure, timeout, changed target, resume, archive

Each demo works in its own TemporaryDirectory, calls the real CLI next to the examples directory and needs only Python
and Git. It prints one ASCII JSON object without local paths, and exits 0 only if it verified the whole sequence.

  examples/dogfood.json   version 3 manifest for this repository. It gates a fixed subset of four tests that never skip
                          on any platform, not the full suite, which has optional and platform-specific skips.
"""
import json
import os
import shutil
import subprocess
import sys
import unittest

from test_hardening import BASE
from test_v03_provenance import GitBase

SUBSET = sorted("test_passpact.Acceptance." + name for name in (
    "test_init_no_overwrite", "test_manifest_corruption", "test_evidence_corruption",
    "test_pending_failure_resume_no_overwrite"))
CORE = {"passpact.py", "passpact_adapter.py", "passpact_contract.py"}
PROTECTED = {"test_passpact.py", "examples/toy_harness.py", "pyproject.toml"}


class Examples(GitBase):
    def demo(self, name):
        """Run a copy of the demo from another directory, first with the real CLI, then with one that accepts everything."""
        self.assertTrue((BASE / "examples" / name).is_file(), f"examples/{name} is missing")
        copy, temp = self.work / "copy with space", self.work / "temp"
        (copy / "examples").mkdir(parents=True)
        temp.mkdir()
        for path in BASE.glob("passpact*.py"):
            shutil.copy(path, copy)
        shutil.copy(BASE / "examples" / name, copy / "examples")
        env = {**self.env, "TMPDIR": str(temp), "TEMP": str(temp), "TMP": str(temp)}

        def execute():
            done = subprocess.run([sys.executable, "-B", str(copy / "examples" / name)], cwd=self.work, env=env,
                                  capture_output=True, encoding="utf-8", errors="replace", timeout=180)
            self.assertEqual(list(temp.iterdir()), [], "the demo left temporary files")
            return done

        done = execute()
        self.assertEqual(done.returncode, 0, (done.stdout[-1500:], done.stderr[-1500:]))
        self.assertTrue(done.stdout.isascii())
        self.assertNotIn(self.work.name, done.stdout, "a local path was printed")
        (copy / "passpact.py").write_text("print('{}')\n", encoding="utf-8")
        self.assertNotEqual(execute().returncode, 0, "the demo accepts a gate that checks nothing")
        return json.loads(done.stdout)

    def test_red_pr_gate_refuses_bad_patch_and_accepts_clean_fix(self):
        result = self.demo("pr_gate_demo.py")
        rounding = "tests.test_pricing.Pricing.test_discount_rounds_half_up"
        ids = sorted([rounding, "tests.test_pricing.Pricing.test_no_discount", "tests.test_cart.Cart.test_total_of_two_lines"])
        violations = result["bad_patch"].pop("violations")
        self.assertEqual({(v["file"], v["symbol"]) for v in violations},
                         {("tests/helpers.py", "check_cents"), ("tests/test_pricing.py", "Pricing.test_discount_rounds_half_up")})
        self.assertIn("skip", next(v["reason"] for v in violations if v["file"] == "tests/test_pricing.py"))
        self.assertEqual(result, {
            "example": "pr_gate", "accepted": True,
            "unfixed": {"exit": 1, "overall": "FAIL", "failed_node_ids": [rounding]},
            "bad_patch": {"exit": 1, "run_created": False},
            "clean_fix": {"exit": 0, "overall": "PASS", "authoritative": True, "passed_node_ids": ids}})

    def test_red_matrix_retries_failures_and_refuses_changed_target(self):
        self.assertEqual(self.demo("matrix_demo.py"), {
            "example": "matrix", "accepted": True,
            "first_run": {"exit": 1, "status": {"seed-7": "PASS", "seed-11": "FAIL", "seed-13": "FAIL"},
                          "reasons": {"seed-7": [], "seed-11": ["delivered: 7 below min 10"], "seed-13": ["timeout"]}},
            # The timed-out job starts a child process that would write a file later.
            "timeout_child": {"started": True, "survived": False},
            "changed_target": {"exit": 2, "reason": "target provenance mismatch", "new_attempts": 0},
            "resume": {"exit": 0, "overall": "PASS", "attempts": {"seed-7": 1, "seed-11": 2, "seed-13": 2}},
            # Reported after the run directory was moved and the repository deleted.
            "archive": {"exit": 0, "overall": "PASS", "live_recheck": "not performed", "markdown_ascii": True}})

    def test_red_dogfood_manifest_passes_release_gate_in_a_fresh_repository(self):
        source = BASE / "examples" / "dogfood.json"
        self.assertTrue(source.is_file(), "examples/dogfood.json is missing")
        manifest = json.loads(source.read_text(encoding="ascii"))
        job, = manifest["jobs"]
        self.assertEqual((manifest["version"], job["argv"][0], sorted(job["tests"]["node_ids"])), (3, "python", SUBSET))
        self.assertLessEqual(PROTECTED, set(manifest["policy"]["protected_paths"]))
        self.assertLessEqual(CORE, set(manifest["provenance"]))
        files = {".gitignore", "examples/dogfood.json", *manifest["provenance"], *manifest["policy"]["protected_paths"]}
        for name in files:
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(BASE / name, self.repo / name)
        self.commit("dogfood")
        base = self.git("rev-parse", "HEAD")
        folder = os.path.dirname(sys.executable)
        if os.name != "nt":  # some systems only have python3
            folder = self.work / "bin"
            folder.mkdir()
            (folder / "python").symlink_to(sys.executable)
        env = {"PATH": f"{folder}{os.pathsep}{self.env['PATH']}"}
        self.cli("init", self.repo / "examples" / "dogfood.json", self.root, "--base-sha", base, env=env)
        state = json.loads(self.cli("run", self.root, "--base-sha", base, env=env).stdout)
        self.assertEqual((state["overall"], state["authoritative"]), ("PASS", True))
        tests = state["jobs"][0]["attempts"][0]["tests"]
        self.assertEqual((tests["collected_node_ids"], tests["outcomes"]["passed"]), (SUBSET, SUBSET))


if __name__ == "__main__":
    unittest.main()
