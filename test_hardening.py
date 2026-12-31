"""v0.2.0-alpha hardening contract. Synthetic fixtures only; no engine, no network.

test_red_*   : must FAIL on v0.1.0 and pass after the hardening.
test_guard_* : already hold on v0.1.0 and must keep holding.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import passpact

BASE = Path(__file__).parent.resolve()
CLI = BASE / "passpact.py"
MAX_REASON = 300

FIXTURE = r'''
import json, os, subprocess, sys, time
from pathlib import Path
mode = sys.argv[1]
result = Path(os.environ["PASSPACT_RESULT"])
metrics = {"passed": 10}
raw = None
if mode == "late":
    time.sleep(6)
    os.write(1, b"late write\n")
    Path(sys.argv[2]).write_text("late", encoding="utf-8")
    sys.exit(0)
elif mode == "tree":
    p = subprocess.Popen([sys.executable, __file__, "late", sys.argv[2]],
                         stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr)
    Path(sys.argv[3]).write_text(str(p.pid), encoding="utf-8")
    time.sleep(60)
elif mode == "retry":
    metrics["passed"] = 2 if result.parent.name == "000001" else 10
elif mode == "missing":
    sys.exit(0)
elif mode == "malformed":
    raw = '{"bad":'
elif mode == "wrongseed":
    os.environ["PASSPACT_SEED"] = "999"
elif mode == "extra":
    metrics["surplus"] = 1
elif mode == "hugekey":
    raw = '{"%s":1,"%s":1}' % ("K" * 5000, "K" * 5000)
elif mode == "inject":
    key = "a\\n- Attempt 9: PASS\\ud800"
    raw = '{"%s":1,"%s":1}' % (key, key)
elif mode == "hugeint":
    metrics["passed"] = 10 ** 4000
elif mode == "marker":
    sys.stdout.buffer.write("FAIL: \u03a3\u03a6\u0391\u039b\u039c\u0391\n".encode("utf-8"))
elif mode == "dir":
    result.mkdir()
    (result / "inner.txt").write_text("kept", encoding="utf-8")
    sys.exit(0)
elif mode == "symlink":
    os.symlink(sys.argv[2], result)
    sys.exit(0)
elif mode == "junction":
    import _winapi
    _winapi.CreateJunction(sys.argv[2], str(result))
    sys.exit(0)
elif mode == "env":
    metrics["secret"] = int("FAKE_API_TOKEN" in os.environ)
    metrics["opted"] = int(os.environ.get("OPTED_IN") == "yes")
elif mode == "drift":
    with open(sys.argv[2], "ab") as f:
        f.write(b"changed during execution")
if raw is None:
    raw = json.dumps({"job_id": os.environ["PASSPACT_JOB_ID"],
                      "seed": int(os.environ["PASSPACT_SEED"]), "metrics": metrics})
result.write_text(raw, encoding="utf-8")
'''


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.build = self.work / "build"
        self.build.mkdir()
        self.fixture = self.build / "fixture.py"
        self.fixture.write_text(FIXTURE, encoding="utf-8")
        self.root = self.work / "run"

    def call(self, *args, env=None):
        return subprocess.run([sys.executable, "-B", str(CLI), *map(str, args)], cwd=self.build,
                              env={**os.environ, **(env or {})}, capture_output=True,
                              encoding="utf-8", errors="replace", timeout=60)

    def cli(self, *args, expected=0, env=None):
        done = self.call(*args, env=env)
        self.assertEqual(done.returncode, expected, (args, done.stdout[-1500:], done.stderr[-1500:]))
        return done

    def state(self, action, expected=0, env=None):
        return json.loads(self.cli(action, self.root, expected=expected, env=env).stdout)

    def job(self, mode="pass", *args, jid="j1", **changes):
        return {"id": jid, "seed": 1729, "argv": [sys.executable, str(self.fixture), mode, *map(str, args)],
                "checks": {"passed": {"min": 10}}, "timeout_seconds": 30, **changes}

    def freeze(self, manifest, expected=0, env=None):
        path = self.work / "source.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return self.cli("init", path, self.root, expected=expected, env=env)

    def v1(self, *jobs, expected=0):
        return self.freeze({"version": 1, "jobs": list(jobs)}, expected)

    def v2(self, *jobs, expected=0, env=None, **changes):
        manifest = {"version": 2, "build_id": "build-A1", "provenance": ["fixture.py"], "jobs": list(jobs)}
        manifest.update(changes)
        return self.freeze({k: v for k, v in manifest.items() if v is not None}, expected, env)

    def attempts(self, jid="j1"):
        folder = self.root / "attempts" / jid
        return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


class BuildIdentity(Base):
    def test_red_v1_mixed_build_pass_is_labelled_unpinned(self):
        """v0.1.0 combines a PASS from build A with a retry on build B and says nothing."""
        self.v1(self.job(jid="stable"), self.job("retry", jid="retry"))
        self.state("run", 1)
        with self.fixture.open("ab") as f:
            f.write(b"\n# build B\n")
        mixed = self.state("run")
        self.assertEqual(mixed["overall"], "PASS")
        self.assertIn("build", mixed, "mixed-build PASS carries no provenance warning")
        self.assertIsNone(mixed["build"])
        self.assertIn("UNPINNED", self.cli("report", self.root, "--format", "markdown").stdout)

    def test_red_v2_report_exposes_pins(self):
        self.v2(self.job())
        build = self.state("run")["build"]
        self.assertEqual(build["build_id"], "build-A1")
        self.assertEqual(build["provenance"], {"fixture.py": sha(self.fixture)})
        exe = build["executables"]["j1"]
        self.assertTrue(os.path.samefile(exe["path"], sys.executable))
        self.assertEqual(exe["sha256"], sha(Path(sys.executable)))
        self.assertIn("build-A1", self.cli("report", self.root, "--format", "markdown").stdout)

    def test_red_v2_provenance_drift_blocks_reuse_and_retry(self):
        self.v2(self.job(jid="stable"), self.job("retry", jid="retry"))
        self.state("run", 1)
        original = self.fixture.read_bytes()
        archived = self.state("report", 1)
        for change in ("modified", "deleted"):
            with self.subTest(change=change):
                if change == "modified":
                    self.fixture.write_bytes(original + b"\n# build B\n")
                else:
                    self.fixture.unlink()
                self.assertIn("drift", self.cli("run", self.root, expected=2).stderr.lower())
                self.assertEqual((self.attempts("stable"), self.attempts("retry")), (["000001"], ["000001"]))
                self.assertEqual(self.state("report", 1), archived)
        self.fixture.write_bytes(original)
        self.assertEqual(self.state("run")["overall"], "PASS")
        self.assertEqual((self.attempts("stable"), self.attempts("retry")), (["000001"], ["000001", "000002"]))

    def test_red_v2_executable_drift_blocks_run(self):
        tool = self.build / "tool.exe"
        tool.write_bytes(b"MZ synthetic, never executed")
        tool.chmod(0o755)
        self.v2(self.job(argv=[str(tool)]))
        tool.write_bytes(b"MZ synthetic build B")
        self.assertIn("drift", self.cli("run", self.root, expected=2).stderr.lower())
        self.assertEqual(self.attempts(), [])

    def test_red_v2_drift_during_execution_is_recorded_fail(self):
        pack = self.build / "data.pck"
        pack.write_bytes(b"build A")
        self.v2(self.job("drift", pack), self.job(jid="later"), provenance=["fixture.py", "data.pck"])
        self.assertIn("drift", self.cli("run", self.root, expected=2).stderr.lower())
        jobs = self.state("report", 1)["jobs"]
        self.assertEqual([j["status"] for j in jobs], ["FAIL", "PENDING"])
        self.assertIn("drift", " ".join(jobs[0]["attempts"][0]["reasons"]).lower())
        self.assertEqual(self.attempts("later"), [])

    def test_red_v2_edited_pins_are_rejected(self):
        self.v2(self.job())
        self.state("run")
        context = self.root / "context.json"
        text = context.read_text(encoding="utf-8")
        old = sha(self.fixture)
        self.assertIn(old, text)
        context.write_text(text.replace(old, "0" * 64), encoding="utf-8")
        self.cli("report", self.root, expected=2)

    def test_red_v2_invalid_manifests_name_the_field(self):
        (self.build / "folder").mkdir()
        good = self.job()
        cases = [
            ("build_id", good, {"build_id": None}), ("build_id", good, {"build_id": 123}),
            ("build_id", good, {"build_id": ""}), ("build_id", good, {"build_id": "a\nb"}),
            ("provenance", good, {"provenance": None}),
            ("provenance", good, {"provenance": ["absent.pck"]}),
            ("provenance", good, {"provenance": ["folder"]}),
            ("provenance", good, {"provenance": ["fixture.py", "fixture.py"]}),
            ("env_passthrough", good, {"env_passthrough": ["PASSPACT_SEED"]}),
            ("env_passthrough", good, {"env_passthrough": ["A=B"]}),
            ("executable", self.job(argv=["nonexistent-passpact-binary-93761"]), {}),
        ]
        for field, job, changes in cases:
            with self.subTest(field=field, changes=changes):
                self.assertIn(field, self.v2(job, expected=2, **changes).stderr)
                self.assertFalse(self.root.exists())


class ExecutableResolution(Base):
    def test_red_v2_bare_name_ignores_cwd_and_later_path_changes(self):
        exe = Path(sys.executable)
        bare = exe.name[:-4] if exe.name.lower().endswith(".exe") else exe.name
        decoy = self.build / exe.name
        decoy.write_bytes(b"decoy, never executed")
        decoy.chmod(0o755)
        path = os.environ.get("PATH", "")
        self.v2(self.job(argv=[bare, str(self.fixture), "pass"]), env={"PATH": str(exe.parent) + os.pathsep + path})
        state = self.state("run", env={"PATH": str(self.build) + os.pathsep + path})
        self.assertTrue(os.path.samefile(state["build"]["executables"]["j1"]["path"], exe))

    def test_red_v2_bare_name_never_selects_batch_file(self):
        (self.build / "bin").mkdir()
        (self.build / "bin" / "passpacttool.bat").write_text("exit 0\n", encoding="ascii")
        env = {"PATH": str(self.build / "bin") + os.pathsep + os.environ.get("PATH", "")}
        self.assertIn("executable", self.v2(self.job(argv=["passpacttool"]), expected=2, env=env).stderr)

    def test_red_batch_suffix_with_trailing_dot_or_space(self):
        """Windows strips trailing dots/spaces, so these names still launch a batch file."""
        for name in ("tool.cmd ", "tool.bat."):
            with self.subTest(name=name):
                self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
                done = self.call("init", self._source(name), self.root)
                shutil.rmtree(self.root, ignore_errors=True)
                self.assertEqual(done.returncode, 2, "disguised batch launch accepted")

    def _source(self, name):
        path = self.work / "source.json"
        path.write_text(json.dumps({"version": 1, "jobs": [self.job(argv=[name])]}), encoding="utf-8")
        return path


class Environment(Base):
    CHECKS = {"passed": {"min": 10}, "secret": {"max": 0}, "opted": {"min": 1}}
    ENV = {"FAKE_API_TOKEN": "synthetic", "OPTED_IN": "yes"}

    def test_red_v2_env_is_allowlisted_with_opt_in(self):
        self.v2(self.job("env", checks=self.CHECKS), env_passthrough=["OPTED_IN"])
        attempt = self.state("run", env=self.ENV)["jobs"][0]["attempts"][0]
        self.assertEqual((attempt["metrics"]["secret"], attempt["metrics"]["opted"]), (0, 1))

    def test_guard_v1_env_inheritance_unchanged(self):
        self.v1(self.job("env", checks={**self.CHECKS, "secret": {"min": 1}}))
        self.state("run", env=self.ENV)


class Archive(Base):
    def test_red_v1_report_without_workdir(self):
        self.v1(self.job())
        before = self.state("run")
        shutil.rmtree(self.build)
        self.build.mkdir()  # only the CLI's own cwd; the frozen one is renamed below
        context = self.root / "context.json"
        context.write_text(json.dumps({"workdir": str(self.work / "gone")}), encoding="utf-8")
        self.assertEqual(self.state("report"), before)

    def test_red_v2_moved_archive_without_build(self):
        frozen = self.work / "frozen"
        shutil.copytree(self.build, frozen)
        script = frozen / "fixture.py"
        self.build, keep = frozen, self.build
        self.v2(self.job(argv=[sys.executable, str(script), "pass"]))
        before = self.state("run")
        self.build = keep
        shutil.rmtree(frozen)
        moved = self.work / "archive"
        self.root.rename(moved)
        self.root = moved
        after = self.state("report")
        # Corrected after RED: the later live_recheck requirement makes run and report differ in this one field.
        self.assertEqual((before.pop("live_recheck"), after.pop("live_recheck")), ("performed", "not performed"))
        self.assertEqual(after, before)

    def test_guard_run_still_requires_workdir(self):
        self.v1(self.job())
        (self.root / "context.json").write_text(json.dumps({"workdir": str(self.work / "gone")}), encoding="utf-8")
        self.cli("run", self.root, expected=2)
        self.assertEqual(self.attempts(), [])

    def test_guard_v010_failure_reasons_still_verify(self):
        """Archives written by v0.1.0 keep its generic reason strings."""
        self.v1(self.job(jid="log"), self.job(jid="missing"))
        manifest_sha = sha(self.root / "manifest.json")
        reasons = {"log": "rejected log literal detected",
                   "missing": "missing, malformed or mismatched structured result"}
        for jid, reason in reasons.items():
            folder = self.root / "attempts" / jid / "000001"
            folder.mkdir(parents=True)
            (folder / "stdout.log").write_bytes(b"")
            (folder / "stderr.log").write_bytes(b"SCRIPT ERROR: old\n" if jid == "log" else b"")
            (folder / "completion.json").write_text(json.dumps({
                "manifest_sha256": manifest_sha, "job_id": jid, "seed": 1729, "returncode": 0,
                "termination": "exited", "elapsed_seconds": 0.1, "status": "FAIL", "metrics": {},
                "reasons": [reason],
                "hashes": {n: sha(folder / n) for n in ("stdout.log", "stderr.log")}}), encoding="utf-8")
        jobs = self.state("report", 1)["jobs"]
        self.assertEqual({j["id"]: j["attempts"][0]["reasons"][0] for j in jobs}, reasons)


class Output(Base):
    def test_red_markdown_is_ascii_safe(self):
        self.v1(self.job("marker", reject_log_literals=["\u03a3\u03a6\u0391\u039b\u039c\u0391"]))
        self.state("run", 1)
        done = self.cli("report", self.root, "--format", "markdown", expected=1, env={"PYTHONIOENCODING": "ascii"})
        self.assertIn("Attempt 1: FAIL", done.stdout)
        self.assertTrue(done.stdout.isascii())

    def test_red_example_report_is_clean_ascii(self):
        self.assertTrue((BASE / "docs" / "EXAMPLE-REPORT.md").read_bytes().isascii(), "mojibake in example")


class Diagnostics(Base):
    def reason(self, mode, **changes):
        shutil.rmtree(self.root, ignore_errors=True)
        self.v1(self.job(mode, **changes))
        attempt = self.state("run", 1)["jobs"][0]["attempts"][0]
        self.assertEqual(attempt["status"], "FAIL")
        text = " ".join(attempt["reasons"])
        self.assertLessEqual(len(text), MAX_REASON)
        self.assertTrue(text.isprintable(), "control characters in reason")
        return text

    def test_red_result_errors_are_specific(self):
        for mode, word in (("missing", "missing"), ("malformed", "JSON"), ("wrongseed", "seed"), ("extra", "surplus")):
            with self.subTest(mode=mode):
                text = self.reason(mode)
                self.assertNotEqual(text, "missing, malformed or mismatched structured result")
                self.assertIn(word, text)

    def test_red_log_match_names_file_and_literal(self):
        text = self.reason("marker", reject_log_literals=["NOT-PRESENT", "FAIL:"])
        self.assertIn("stdout.log", text)
        self.assertIn("FAIL:", text)
        self.assertNotIn("NOT-PRESENT", text)

    def test_red_child_controlled_text_is_bounded(self):
        for mode in ("hugekey", "inject"):
            with self.subTest(mode=mode):
                self.assertIn("duplicate", self.reason(mode))
                md = self.cli("report", self.root, "--format", "markdown", expected=1).stdout
                self.assertNotIn("\n- Attempt 9: PASS", md)
        with self.subTest(mode="hugeint"):
            self.assertIn("above max", self.reason("hugeint", checks={"passed": {"max": 10}}))


class NonRegularResult(Base):
    def check(self, mode, *args):
        self.v1(self.job(mode, *args))
        state = self.state("run", 1)
        attempt = state["jobs"][0]["attempts"][0]
        self.assertEqual(attempt["status"], "FAIL")
        self.assertIn("non-regular", " ".join(attempt["reasons"]))
        self.assertEqual(self.state("report", 1), state)
        return self.root / "attempts" / "j1" / "000001" / "result.json"

    def test_red_directory_result_is_retained_fail(self):
        result = self.check("dir")
        self.assertEqual((result / "inner.txt").read_text(encoding="utf-8"), "kept")
        self.state("run", 1)
        self.assertEqual(self.attempts(), ["000001", "000002"])
        shutil.rmtree(result)
        result.write_text(json.dumps({"job_id": "j1", "seed": 1729, "metrics": {"passed": 10}}), encoding="utf-8")
        self.cli("report", self.root, expected=2)

    def test_red_symlink_result_is_not_followed(self):
        target = self.work / "outside.json"
        target.write_text(json.dumps({"job_id": "j1", "seed": 1729, "metrics": {"passed": 10}}), encoding="utf-8")
        try:
            os.symlink(target, self.work / "probe")
        except OSError as err:
            self.skipTest(f"symlink creation unavailable: {err}")
        before = sha(target)
        self.assertTrue(self.check("symlink", target).is_symlink())
        completion = self.root / "attempts" / "j1" / "000001" / "completion.json"
        self.assertNotIn(before, completion.read_text(encoding="utf-8"), "link target was hashed")

    @unittest.skipUnless(os.name == "nt", "Windows junction")
    def test_red_junction_result_is_not_followed(self):
        target = self.work / "outside"
        target.mkdir()
        (target / "private.txt").write_text("untouched", encoding="utf-8")
        link = self.root / "attempts" / "j1" / "000001" / "result.json"
        self.addCleanup(lambda: os.path.lexists(link) and os.rmdir(link))
        self.check("junction", target)
        self.assertEqual((target / "private.txt").read_text(encoding="utf-8"), "untouched")


class Timeout(Base):
    def test_red_timeout_stops_descendants_only(self):
        """The grandchild writes at about 6 s, well after the 3 s job timeout."""
        marker, pid = self.work / "late.txt", self.work / "pid.txt"
        bystander = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        self.addCleanup(bystander.wait)
        self.addCleanup(bystander.kill)
        self.v1(self.job("tree", marker, pid, timeout_seconds=3))
        start = time.monotonic()
        done = self.call("run", self.root)
        while not marker.exists() and time.monotonic() < start + 11:
            time.sleep(0.1)
        time.sleep(0.5)  # let a surviving grandchild exit and release its log handle
        self.assertTrue(pid.exists(), "fixture never spawned its grandchild; test is inconclusive")
        self.assertIsNone(bystander.poll(), "unrelated process was stopped")
        report = self.call("report", self.root)
        self.assertEqual((done.returncode, marker.exists(), report.returncode), (1, False, 1),
                         "(run exit, grandchild survived, report exit): " + report.stderr)
        self.assertEqual(json.loads(report.stdout)["jobs"][0]["attempts"][0]["reasons"], ["timeout"])


@unittest.skipUnless(os.name == "nt", "Windows reparse points")
class Reparse(Base):
    def test_red_junction_detected_without_pathlib_support(self):
        """Python 3.10/3.11 have no Path.is_junction; a blind one simulates them here."""
        import _winapi
        target, link = self.work / "target", self.work / "link"
        target.mkdir()
        _winapi.CreateJunction(str(target), str(link))
        self.addCleanup(os.rmdir, link)
        passpact.safe_dir(target)
        with mock.patch.object(type(link), "is_junction", lambda self: False, create=True):
            with self.assertRaises(passpact.GateError):
                passpact.safe_dir(link)


class Invariants(Base):
    def test_guard_seed_boundaries(self):
        self.v1(self.job(jid="low", seed=-(2**63)), self.job(jid="high", seed=2**63 - 1))
        self.assertEqual(self.state("run")["counts"]["PASS"], 2)
        shutil.rmtree(self.root)
        for seed in (2**63, -(2**63) - 1):
            with self.subTest(seed=seed):
                self.v1(self.job(seed=seed), expected=2)

    def test_guard_thresholds_have_no_tolerance(self):
        self.v1(self.job(checks={"passed": {"min": 10.000000000000002}}))
        self.assertEqual(self.state("run", 1)["overall"], "FAIL")

    def test_guard_completion_partial(self):
        self.v1(self.job())
        folder = self.root / "attempts" / "j1" / "000001"
        folder.mkdir(parents=True)
        (folder / "completion.partial").write_text("{", encoding="utf-8")
        self.assertEqual(self.state("report", 1)["jobs"][0]["status"], "PENDING")
        self.state("run")
        (self.root / "attempts" / "j1" / "000002" / "completion.partial").write_text("{", encoding="utf-8")
        self.cli("report", self.root, expected=2)


if __name__ == "__main__":
    unittest.main()
