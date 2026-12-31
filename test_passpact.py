"""Black-box CLI acceptance and corruption tests. No external API or engine."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BASE = Path(__file__).parent.resolve()
CLI = BASE / "passpact.py"
HARNESS = BASE / "examples" / "toy_harness.py"

class Acceptance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.manifest = self.work / "source.json"
        self.root = self.work / "run"

    def job(self, mode="pass", jid="j1", **changes):
        job = {"id": jid, "seed": 1729, "argv": [sys.executable, str(HARNESS), mode],
               "checks": {"passed": {"min": 10}}, "timeout_seconds": 30}
        job.update(changes)
        return job

    def cli(self, *args, expected=0, fmt=None):
        cmd = [sys.executable, str(CLI), *map(str, args)]
        if fmt:
            cmd += ["--format", fmt]
        done = subprocess.run(cmd, cwd=BASE, capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, expected, (cmd, done.stdout, done.stderr))
        return done

    def freeze(self, jobs, expected=0):
        self.manifest.write_text(json.dumps({"version": 1, "jobs": jobs}), encoding="utf-8")
        return self.cli("init", self.manifest, self.root, expected=expected)

    def json_call(self, action, expected=0):
        return json.loads(self.cli(action, self.root, expected=expected).stdout)

    def test_pending_failure_resume_no_overwrite(self):
        sha = self.freeze([self.job("pass", "stable"), self.job("retry", "retry")]).stdout.strip()
        pending = self.json_call("report", 1)
        self.assertEqual(pending["counts"], {"PASS": 0, "FAIL": 0, "PENDING": 2})
        first = self.json_call("run", 1)
        self.assertEqual(first["overall"], "FAIL")
        paths = list(self.root.glob("attempts/*/000001/*"))
        before = {p: p.read_bytes() for p in paths}
        second = self.json_call("run")
        self.assertEqual(second["counts"], {"PASS": 2, "FAIL": 0, "PENDING": 0})
        self.assertEqual(second["manifest_sha256"], sha)
        self.assertEqual([len(x["attempts"]) for x in second["jobs"]], [1, 2])
        self.assertEqual(second["jobs"][1]["attempts"][0]["status"], "FAIL")
        self.assertEqual({p: p.read_bytes() for p in paths}, before)
        self.assertEqual(self.json_call("run")["jobs"], second["jobs"])
        md = self.cli("report", self.root, fmt="markdown").stdout
        self.assertIn("**Overall:** PASS", md)
        self.assertIn("Attempt 1: FAIL", md)
        self.assertIn("stdout.log:", md)

    def test_invalid_result_modes(self):
        modes = ["missing", "malformed", "nonfinite", "wrongseed", "extra", "boolean", "duplicate", "exit", "badlog", "splitlog", "customlog"]
        jobs = [self.job(mode, f"job{i}", reject_log_literals=["FAIL:"]) for i, mode in enumerate(modes)]
        self.freeze(jobs)
        result = self.json_call("run", 1)
        self.assertEqual(result["counts"]["FAIL"], len(modes))
        self.assertEqual(result["counts"]["PASS"], 0)
        self.assertTrue(all(j["attempts"][0]["reasons"] for j in result["jobs"]))

    def test_timeout_and_spawn_error(self):
        self.freeze([self.job("sleep", "timeout", timeout_seconds=1), self.job(jid="spawn", argv=["nonexistent-passpact-test-binary-93761"])])
        result = self.json_call("run", 1)
        self.assertEqual([j["attempts"][0]["reasons"] for j in result["jobs"]], [["timeout"], ["spawn_error"]])

    def test_boundaries(self):
        self.freeze([self.job(jid="equal", checks={"passed": {"min": 10, "max": 10}}),
                     self.job(jid="high", checks={"passed": {"max": 9}})])
        state = self.json_call("run", 1)
        self.assertEqual([j["status"] for j in state["jobs"]], ["PASS", "FAIL"])

    def test_manifest_corruption(self):
        self.freeze([self.job()])
        p = self.root / "manifest.json"
        p.write_bytes(p.read_bytes() + b" ")
        self.assertIn("SHA-256 mismatch", self.cli("report", self.root, expected=2).stderr)

    def test_evidence_corruption(self):
        self.freeze([self.job()])
        self.json_call("run")
        p = self.root / "attempts" / "j1" / "000001" / "stdout.log"
        p.write_bytes(p.read_bytes() + b"changed")
        self.assertIn("modified evidence", self.cli("report", self.root, expected=2).stderr)

    def test_tampered_assessment(self):
        self.freeze([self.job("retry")])
        self.json_call("run", 1)
        p = self.root / "attempts" / "j1" / "000001" / "completion.json"
        c = json.loads(p.read_text(encoding="utf-8"))
        c["status"] = "PASS"
        p.write_text(json.dumps(c), encoding="utf-8")
        self.assertIn("differs from evidence", self.cli("report", self.root, expected=2).stderr)

    def test_unexpected_job(self):
        self.freeze([self.job()])
        (self.root / "attempts" / "foreign").mkdir()
        self.assertIn("unexpected job evidence", self.cli("report", self.root, expected=2).stderr)

    def test_interrupted_attempt(self):
        self.freeze([self.job()])
        path = self.root / "attempts" / "j1" / "000001"
        path.mkdir(parents=True)
        (path / "stdout.log").write_bytes(b"partial")
        result = self.json_call("report", 1)
        self.assertEqual(result["jobs"][0]["status"], "PENDING")
        result = self.json_call("run")
        self.assertEqual([a["status"] for a in result["jobs"][0]["attempts"]], ["PENDING", "PASS"])
        self.assertEqual((path / "stdout.log").read_bytes(), b"partial")

    def test_attempt_gap(self):
        self.freeze([self.job()])
        (self.root / "attempts" / "j1" / "000003").mkdir(parents=True)
        self.assertIn("attempt directory", self.cli("report", self.root, expected=2).stderr)

    def test_lock(self):
        self.freeze([self.job()])
        (self.root / ".run.lock").mkdir()
        self.assertIn("locked", self.cli("run", self.root, expected=2).stderr)
        self.assertIn("locked", self.cli("report", self.root, expected=2).stderr)

    def test_invalid_manifests(self):
        cases = [
            [self.job(jid="../escape")], [self.job(jid="NUL")],
            [self.job(jid="Case"), self.job(jid="case")], [self.job(seed=True)],
            [self.job(checks={"passed": {"min": True}})],
            [self.job(checks={"passed": {"min": 11, "max": 10}})],
            [self.job(argv=["something.cmd"])], [self.job(reject_log_literals=[""])],
            [self.job(timeout_seconds=0)],
        ]
        for jobs in cases:
            with self.subTest(jobs=jobs):
                self.freeze(jobs, 2)
                self.assertFalse(self.root.exists())

    def test_duplicate_manifest_keys(self):
        self.manifest.write_text('{"version":1,"version":1,"jobs":[]}', encoding="utf-8")
        self.assertIn("duplicate JSON key", self.cli("init", self.manifest, self.root, expected=2).stderr)

    def test_init_no_overwrite(self):
        self.freeze([self.job()])
        old = (self.root / "manifest.json").read_bytes()
        self.freeze([self.job(jid="replacement")], 2)
        self.assertEqual((self.root / "manifest.json").read_bytes(), old)

if __name__ == "__main__":
    unittest.main()
