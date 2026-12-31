"""v0.3 phase 1 contract (AT-06): Git target provenance and paired receipts, on real temporary Git repositories.

A version 3 manifest has the version 2 fields; init also freezes the Git state of the working directory.
AT-07 stays covered by the unchanged test_hardening.py; one test here repeats offline reporting for version 3.

test_red_*   : must FAIL on v0.2.0-alpha and pass after phase 1.
test_guard_* : already hold on v0.2.0-alpha and must keep holding.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

from test_hardening import CLI, Base, sha

COMPLETION_V2 = {"completion_version", "context_sha256", "manifest_sha256", "job_id", "seed", "returncode",
                 "termination", "elapsed_seconds", "hashes", "status", "metrics", "reasons"}
REPORT_V2 = {"tool_version", "manifest_sha256", "expected_jobs", "provenance_status", "authoritative",
             "live_recheck", "build", "overall", "counts", "jobs"}


def canonical_sha(value):
    """Canonical JSON: sorted keys, no whitespace, ASCII escapes."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


class GitBase(Base):
    def setUp(self):
        super().setUp()
        self.repo = self.build
        home = self.work / "home"
        home.mkdir()
        # Isolate from the caller's Git settings, hooks and CI flag.
        self.env = {k: v for k, v in os.environ.items()
                    if not k.upper().startswith("GIT_") and k.upper() not in {"CI", "HOME", "XDG_CONFIG_HOME"}}
        self.env.update(HOME=str(home), GIT_CONFIG_NOSYSTEM="1")
        self.tracked = self.repo / "tracked.txt"
        self.tracked.write_bytes(b"original\n")
        (self.repo / ".gitignore").write_bytes(b"ignored/\n")
        self.create_repo(self.repo)

    def git(self, *args, cwd=None):
        done = subprocess.run(["git", *args], cwd=cwd or self.repo, env=self.env, capture_output=True,
                              encoding="utf-8", errors="replace", timeout=60)
        self.assertEqual(done.returncode, 0, (args, done.stderr))
        return done.stdout.strip()

    def create_repo(self, folder):
        self.git("init", "-q", cwd=folder)
        for key, value in (("user.name", "Fixture"), ("user.email", "fixture@example.invalid"),
                           ("commit.gpgsign", "false"), ("core.autocrlf", "false")):
            self.git("config", key, value, cwd=folder)
        self.commit("base", cwd=folder)

    def commit(self, message, cwd=None):
        self.git("add", "-A", cwd=cwd)
        self.git("commit", "-q", "--allow-empty", "-m", message, cwd=cwd)

    def call(self, *args, env=None):
        return subprocess.run([sys.executable, "-B", str(CLI), *map(str, args)], cwd=self.build,
                              env={**self.env, **(env or {})}, capture_output=True,
                              encoding="utf-8", errors="replace", timeout=60)

    def v3(self, *jobs, **changes):
        return self.v2(*jobs, version=3, **changes)

    def rejected(self, done, *words):
        """Exit 2 from PassPact itself; argparse also exits 2, for an unknown option."""
        self.assertEqual(done.returncode, 2, (done.stdout[-1500:], done.stderr[-1500:]))
        self.assertIn("PassPact:", done.stderr)
        for word in words:
            self.assertIn(word, done.stderr.lower())

    def completion_path(self, jid="j1", attempt="000001"):
        return self.root / "attempts" / jid / attempt / "completion.json"

    def completion(self):
        return json.loads(self.completion_path().read_text(encoding="utf-8"))


class TargetState(GitBase):
    def check_receipt(self, state, target):
        self.assertEqual(state["target_provenance"], target)
        receipt = self.completion()
        self.assertEqual(set(receipt), COMPLETION_V2 | {"policy_sha256", "base_sha", "target_provenance_sha256"})
        self.assertEqual(receipt["completion_version"], 3)
        self.assertEqual(receipt["target_provenance_sha256"], target["target_provenance_sha256"])
        # Phase 1: the frozen manifest is the policy and there is no base anchor yet.
        self.assertEqual(receipt["policy_sha256"], sha(self.root / "manifest.json"))
        self.assertIsNone(receipt["base_sha"])

    def test_red_clean_receipt_binds_exact_git_state(self):
        self.v3(self.job())
        state = self.state("run")
        identity = {"head_sha": self.git("rev-parse", "HEAD"), "tree_sha": self.git("rev-parse", "HEAD^{tree}"),
                    "dirty": False}
        digest = canonical_sha({**identity, "artifacts": {"fixture.py": sha(self.fixture)}})
        self.check_receipt(state, {"mode": "git_clean", **identity, "target_provenance_sha256": digest})
        self.assertIs(state["authoritative"], True)

    def test_red_dirty_receipt_binds_exact_workspace_and_is_nonauthoritative(self):
        """Run from a subdirectory: the whole repository counts, with paths relative to its root."""
        for name in ("gone.txt", "old.txt"):
            (self.repo / name).write_bytes(name.encode("ascii"))
        self.commit("more files")
        self.tracked.write_bytes(b"modified\n")
        (self.repo / "gone.txt").unlink()
        self.git("mv", "old.txt", "renamed.txt")
        untracked = self.repo / "new dir" / "\u03c3.txt"
        untracked.parent.mkdir()
        untracked.write_bytes(b"untracked\n")
        (self.repo / "ignored").mkdir()
        (self.repo / "ignored" / "cache.txt").write_bytes(b"ignored\n")
        self.build = self.repo / "sub"
        self.build.mkdir()

        self.v3(self.job(), provenance=["../fixture.py"])
        done = self.cli("run", self.root)
        state = json.loads(done.stdout)
        workspace = sorted([["tracked.txt", sha(self.tracked)], ["gone.txt", "deleted"], ["old.txt", "deleted"],
                            ["renamed.txt", sha(self.repo / "renamed.txt")], ["new dir/\u03c3.txt", sha(untracked)]])
        identity = {"head_sha": self.git("rev-parse", "HEAD"), "dirty": True,
                    "workspace_digest": canonical_sha(workspace)}
        digest = canonical_sha({**identity, "artifacts": {"../fixture.py": sha(self.fixture)}})
        self.check_receipt(state, {"mode": "git_dirty", **identity, "target_provenance_sha256": digest})

        self.assertEqual(state["overall"], "PASS")
        self.assertIs(state["authoritative"], False)
        self.assertIs(self.state("report")["authoritative"], False)
        self.assertIn("non-authoritative", done.stderr)
        self.assertNotIn("version 1", done.stderr)
        text = self.cli("report", self.root, "--format", "markdown").stdout
        self.assertIn("git_dirty", text)
        self.assertIn("non-authoritative", text)

    def test_red_hidden_index_flags_are_rejected(self):
        """git status reports nothing for these edits, so the tree would look clean."""
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("update-index", "--" + flag, "tracked.txt")
                self.tracked.write_bytes(b"hidden edit\n")
                self.assertEqual(self.git("status", "--porcelain"), "", "fixture did not hide the edit")
                self.assertIn("tracked.txt", self.v3(self.job(), expected=2).stderr)
                self.assertFalse(self.root.exists())
                self.tracked.write_bytes(b"original\n")
                self.git("update-index", "--no-" + flag, "tracked.txt")

    def test_unsupported_entries_are_rejected(self):
        """Added with the implementation, after the RED run. Index entries need no symlink privilege."""
        blob = self.git("hash-object", "-w", "tracked.txt")
        for name, entry in (("link", f"120000,{blob}"), ("module", f"160000,{self.git('rev-parse', 'HEAD')}")):
            with self.subTest(name=name):
                self.git("update-index", "--add", "--cacheinfo", f"{entry},{name}")
                self.rejected(self.v3(self.job(), expected=2), "unsupported", name)
                self.git("update-index", "--force-remove", name)
        with self.subTest(name="nested"):
            nested = self.repo / "nested"
            nested.mkdir()
            self.create_repo(nested)
            self.rejected(self.v3(self.job(), expected=2), "unsupported", "nested")
        self.assertFalse(self.root.exists())

    def test_red_untracked_files_count_despite_repo_config(self):
        self.git("config", "status.showUntrackedFiles", "no")
        (self.repo / "new.txt").write_bytes(b"untracked\n")
        self.v3(self.job())
        self.assertEqual(self.state("run")["target_provenance"]["mode"], "git_dirty")

    def test_red_git_environment_cannot_redirect_target(self):
        decoy = self.work / "decoy"
        decoy.mkdir()
        (decoy / "decoy.txt").write_bytes(b"clean decoy\n")
        self.create_repo(decoy)
        self.tracked.write_bytes(b"modified\n")
        env = {"GIT_DIR": str(decoy / ".git"), "GIT_WORK_TREE": str(decoy)}
        self.v3(self.job(), env=env)
        target = self.state("run", env=env)["target_provenance"]
        self.assertEqual((target["mode"], target["head_sha"]), ("git_dirty", self.git("rev-parse", "HEAD")))

    def test_red_target_without_commit_is_rejected(self):
        for name in ("plain", "unborn"):
            with self.subTest(name=name):
                self.build = self.work / name
                self.build.mkdir()
                shutil.copy(self.fixture, self.build / "fixture.py")
                if name == "unborn":
                    self.git("init", "-q", cwd=self.build)
                self.rejected(self.v3(self.job(), expected=2), "git")
                self.assertFalse(self.root.exists())


class PairedResume(GitBase):
    def start(self):
        """One verified PASS and one FAIL that passes when retried."""
        self.v3(self.job(jid="stable"), self.job("retry", jid="retry"))
        self.state("run", 1)

    def check_attempts(self, stable, retry):
        self.assertEqual((len(self.attempts("stable")), len(self.attempts("retry"))), (stable, retry))

    def check_blocked(self):
        archived = self.state("report", 1)
        self.rejected(self.call("run", self.root), "target provenance mismatch")
        self.check_attempts(1, 1)
        self.assertEqual(self.state("report", 1), archived)

    def check_resumes(self):
        done = self.cli("run", self.root)
        self.assertIn("stable: SKIP (verified PASS)", done.stderr)
        self.assertEqual(json.loads(done.stdout)["overall"], "PASS")
        self.check_attempts(1, 2)

    def test_red_identical_target_skips_pass_and_retries_fail(self):
        for mode in ("git_clean", "git_dirty"):
            with self.subTest(mode=mode):
                self.root = self.work / mode
                if mode == "git_dirty":
                    self.tracked.write_bytes(b"modified\n")
                self.start()
                self.assertEqual(self.state("report", 1)["target_provenance"]["mode"], mode)
                self.check_resumes()

    def test_red_ignored_files_do_not_change_target(self):
        self.start()
        (self.repo / "ignored").mkdir()
        (self.repo / "ignored" / "cache.txt").write_bytes(b"cache\n")
        self.check_resumes()

    def test_red_changed_clean_target_blocks_resume_until_restored(self):
        self.start()
        new = self.repo / "new.txt"
        changes = {
            "modified": (lambda: self.tracked.write_bytes(b"modified\n"), lambda: self.tracked.write_bytes(b"original\n")),
            "deleted": (self.tracked.unlink, lambda: self.tracked.write_bytes(b"original\n")),
            "untracked": (lambda: new.write_bytes(b"new\n"), new.unlink),
            "same tree, new commit": (lambda: self.commit("empty"), lambda: self.git("reset", "-q", "--soft", "HEAD~1")),
        }
        for name, (change, restore) in changes.items():
            with self.subTest(change=name):
                change()
                self.check_blocked()
                restore()
        self.check_resumes()

    def test_red_changed_dirty_target_blocks_resume_until_restored(self):
        """A second edit leaves git status output identical; only the content differs."""
        self.tracked.write_bytes(b"first edit\n")
        self.start()
        status = self.git("status", "--porcelain")
        self.tracked.write_bytes(b"second edit\n")
        self.assertEqual(self.git("status", "--porcelain"), status)
        self.check_blocked()
        self.tracked.write_bytes(b"original\n")  # now clean
        self.check_blocked()
        self.tracked.write_bytes(b"first edit\n")
        self.check_resumes()

    def test_red_target_change_blocks_first_run_and_finished_run(self):
        self.v3(self.job())
        self.tracked.write_bytes(b"modified\n")
        self.rejected(self.call("run", self.root), "target provenance mismatch")
        self.assertEqual(self.attempts(), [])
        self.tracked.write_bytes(b"original\n")
        self.assertEqual(self.state("run")["overall"], "PASS")
        self.tracked.write_bytes(b"modified\n")
        self.rejected(self.call("run", self.root), "target provenance mismatch")

    def test_red_target_change_during_execution_is_recorded_fail(self):
        self.v3(self.job("drift", self.tracked), self.job(jid="later"))
        self.rejected(self.call("run", self.root), "target")
        jobs = self.state("report", 1)["jobs"]
        self.assertEqual([j["status"] for j in jobs], ["FAIL", "PENDING"])
        self.assertIn("target", " ".join(jobs[0]["attempts"][0]["reasons"]))
        self.assertEqual(self.attempts("later"), [])

    def test_red_edited_or_downgraded_receipt_is_rejected(self):
        self.v3(self.job())
        self.state("run")
        good = self.completion()
        added = ("policy_sha256", "base_sha", "target_provenance_sha256")
        cases = {name: {**good, name: "0" * (40 if name == "base_sha" else 64)} for name in added}
        cases["downgrade"] = {**{k: v for k, v in good.items() if k not in added}, "completion_version": 2}
        for name, receipt in cases.items():
            with self.subTest(case=name):
                self.completion_path().write_text(json.dumps(receipt), encoding="utf-8")
                for action in ("report", "run"):
                    self.rejected(self.call(action, self.root))
        self.completion_path().write_text(json.dumps(good), encoding="utf-8")
        self.state("report")
        self.assertEqual(self.attempts(), ["000001"])

    def test_guard_no_reset_stale_option(self):
        self.v2(self.job())
        self.assertIn("unrecognized arguments", self.cli("run", self.root, "--reset-stale", expected=2).stderr)
        self.assertEqual(self.attempts(), [])


class RequireClean(GitBase):
    CI = {"CI": "true"}

    def test_red_dirty_target_is_rejected_before_jobs(self):
        self.tracked.write_bytes(b"modified\n")
        self.v3(self.job())
        for finished in (False, True):
            with self.subTest(finished=finished):
                self.rejected(self.call("run", self.root, "--require-clean-target"), "clean")
                self.rejected(self.call("run", self.root, env=self.CI), "clean")
                self.assertEqual(self.attempts(), ["000001"] if finished else [])
            if not finished:
                self.state("run")  # allowed locally

    def test_red_clean_target_is_accepted(self):
        self.v3(self.job())
        self.assertIs(json.loads(self.cli("run", self.root, "--require-clean-target", env=self.CI).stdout)["authoritative"], True)

    def test_red_manifest_without_git_target_cannot_satisfy_flag(self):
        for version in (1, 2):
            with self.subTest(version=version):
                self.root = self.work / f"run{version}"
                getattr(self, f"v{version}")(self.job())
                self.rejected(self.call("run", self.root, "--require-clean-target"), "clean")
                self.assertEqual(self.attempts(), [])


class Compatibility(GitBase):
    def test_guard_v1_v2_ignore_git_state(self):
        """Same receipt and report fields as v0.2.0-alpha, even on a dirty tree in CI."""
        self.tracked.write_bytes(b"modified\n")
        for version in (1, 2):
            with self.subTest(version=version):
                self.root = self.work / f"run{version}"
                getattr(self, f"v{version}")(self.job())
                state = self.state("run", env={"CI": "true"})
                self.assertEqual(set(state), REPORT_V2)
                self.assertIs(state["authoritative"], version == 2)
                self.assertEqual(set(self.completion()), COMPLETION_V2)
                self.assertEqual(self.completion()["completion_version"], 2)

    def test_red_v3_archive_reports_without_repository_in_ascii(self):
        self.v3(self.job())
        before = self.state("run")
        self.repo.rename(self.work / "elsewhere")
        self.build = self.work  # any existing directory outside a repository
        after = self.state("report")
        self.assertEqual((before.pop("live_recheck"), after.pop("live_recheck")), ("performed", "not performed"))
        self.assertEqual(after, before)
        text = self.cli("report", self.root, "--format", "markdown", env={"PYTHONIOENCODING": "ascii"}).stdout
        self.assertTrue(text.isascii())
        self.assertIn("git_clean", text)
        self.assertIn(before["target_provenance"]["head_sha"], text)
