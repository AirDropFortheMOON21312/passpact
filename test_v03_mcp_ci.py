"""v0.3 phase 4 contract (AT-08, AT-09): narrow read-only MCP server and secret-free CI.

Server, started by the operator and spoken to only through the official SDK client over stdio:
  PYTHON passpact_mcp.py --repo REPOSITORY --run RUN_DIRECTORY --base-sha SHA
Clients cannot name a path, repository, run or base. Every tool first requires an unlocked run, a frozen working
directory inside REPOSITORY and the release gate of `report --base-sha`, then verifies all stored evidence.
A FAIL or PENDING verdict is a normal result; refused or tampered evidence is a tool error with PassPact's reason.
  run_verify()            never runs a job. Verifies the receipts, then rechecks the live build, target and base policy.
                          Returns exactly the VERDICT keys below.
  get_report()            {"report": the CLI's JSON report, "markdown": the CLI's Markdown report}; no live recheck.
  get_contract_diff()     {"base_sha", "violations": as printed by init, "node_ids": {job: {"missing", "added"} or null}}.
                          Violations are live. Node IDs compare the latest attempt's record with the baseline.
                          A policy or runner configuration change is a tool error naming the file.
  get_attempt_evidence(job_id, attempt)
                          {"job_id", and the attempt's row in the JSON report without "tests"}; never log content.
                          An ID that is not in the report is "unknown job" or "unknown attempt".

These tests need the official SDK 2.x (Python 3.11+) and are skipped without it. The CI tests only read files in this
repository: they do not show that a remote workflow has run.

test_red_*   : must FAIL on the phase 3 checkpoint and pass after phase 4.
test_guard_* : already hold on the phase 3 checkpoint and must keep holding.
"""
import asyncio
from importlib.metadata import PackageNotFoundError, version
import os
import re
import shutil
import subprocess
import sys
import unittest

from test_hardening import BASE, CLI, sha
from test_v03_test_contract import A_LINE, CHECKS, NAMES, TEST, ContractBase

try:
    SDK = version("mcp").partition(".")[0] == "2"
except PackageNotFoundError:
    SDK = False

SERVER = BASE / "passpact_mcp.py"
MARKER = "PRIVATE-LOG-MARKER"
PREFIX = "tests.test_value.Values."
VERDICT = {"overall", "authoritative", "live_recheck", "counts", "base_sha", "manifest_sha256", "target_provenance_sha256"}
VERIFY, REPORT, DIFF = ("run_verify", {}), ("get_report", {}), ("get_contract_diff", {})
EVIDENCE = ("get_attempt_evidence", {"job_id": "j1", "attempt": 1})
ALL = (VERIFY, REPORT, DIFF, EVIDENCE)


@unittest.skipUnless(SDK, "official MCP SDK 2.x is not installed")
class McpServer(ContractBase):
    def setUp(self):
        super().setUp()
        self.product(line=f"print('{MARKER}')")
        self.anchor(NAMES)

    def anchor(self, names):
        tests = {"runner": "unittest", "node_ids": [PREFIX + n for n in names]}
        self.set_base(mode="additive", job=self.job(argv=[sys.executable, "tests.test_value"], checks=CHECKS, tests=tests))

    def execute(self, expected=0):
        self.accepted()
        self.cli("run", self.root, "--base-sha", self.base, expected=expected)

    def snapshot(self):
        return {str(p): p.read_bytes() if p.is_file() else None for top in (self.repo, self.root) for p in top.rglob("*")}

    def connect(self, use, repo=None, run=None, base=None):
        """Await use(client) in one real stdio session. No call may change the repository or the run."""
        self.assertTrue(SERVER.is_file(), "passpact_mcp.py is missing")
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        args = ["-B", str(SERVER), "--repo", str(repo or self.repo), "--run", str(run or self.root), "--base-sha", base or self.base]
        server = StdioServerParameters(command=sys.executable, args=args, env=self.env, cwd=str(self.work))

        async def session():
            async with stdio_client(server) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=60) as client:
                    await client.initialize()
                    return await use(client)

        before = self.snapshot()
        result = asyncio.run(session())
        self.assertEqual(self.snapshot(), before, "an MCP call changed the repository or the run")
        return result

    def ask(self, *calls, **config):
        async def use(client):
            return [await client.call_tool(*call) for call in calls]
        return self.connect(use, **config)

    def good(self, *calls):
        results = self.ask(*calls)
        for call, result in zip(calls, results):
            self.assertFalse(result.is_error, (call, result.content))
            self.assertNotIn(MARKER, result.model_dump_json(), "log content was returned")
        return [r.structured_content for r in results]

    def errors(self, word, *calls, **config):
        for call, result in zip(calls, self.ask(*calls, **config)):
            with self.subTest(call=call, **config):
                self.assertTrue(result.is_error, result.structured_content)
                self.assertIn(word, result.content[0].text.lower())

    def link(self, path, target):
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(target), str(path))
            self.addCleanup(os.rmdir, path)
        else:
            os.symlink(target, path, target_is_directory=True)

    def test_red_server_offers_only_four_read_only_tools(self):
        self.accepted()

        async def use(client):
            return (await client.list_tools(), (await client.list_resources()).resources,
                    (await client.list_resource_templates()).resource_templates, (await client.list_prompts()).prompts)

        listed, *others = self.connect(use)
        self.assertEqual({t.name: set(t.input_schema.get("properties", {})) for t in listed.tools},
                         {"run_verify": set(), "get_report": set(), "get_contract_diff": set(),
                          "get_attempt_evidence": {"job_id", "attempt"}})
        self.assertTrue(all(t.annotations and t.annotations.read_only_hint for t in listed.tools))
        self.assertEqual(others, [[], [], []])

    def test_red_run_verify_returns_verdict_and_never_runs_a_job(self):
        self.accepted()
        pending, = self.good(VERIFY)
        self.assertEqual((pending["overall"], pending["counts"]), ("PENDING", {"PASS": 0, "FAIL": 0, "PENDING": 1}))
        self.assertEqual(self.attempts(), [])
        self.cli("run", self.root, "--base-sha", self.base)
        verdict, = self.good(VERIFY)
        self.assertEqual(set(verdict), VERDICT)
        self.assertEqual((verdict["overall"], verdict["authoritative"], verdict["live_recheck"]), ("PASS", True, "performed"))
        self.assertEqual((verdict["base_sha"], verdict["manifest_sha256"], verdict["target_provenance_sha256"]),
                         (self.base, sha(self.root / "manifest.json"), self.completion()["target_provenance_sha256"]))

    def test_red_report_and_evidence_match_the_cli(self):
        self.execute()
        self.assertIn(MARKER, (self.completion_path().parent / "stdout.log").read_text(encoding="utf-8"), "fixture printed nothing")
        state = self.state("report")
        report, evidence = self.good(REPORT, EVIDENCE)
        self.assertEqual(set(report), {"report", "markdown"})
        self.assertEqual(report["report"], state)
        self.assertEqual(report["markdown"].strip(), self.cli("report", self.root, "--format", "markdown").stdout.strip())
        row = state["jobs"][0]["attempts"][0]
        self.assertEqual(evidence, {"job_id": "j1", **{k: v for k, v in row.items() if k != "tests"}})

    def test_red_contract_diff_names_nodes_symbols_and_config(self):
        self.anchor(["test_a", "test_gone"])
        self.execute(expected=1)
        diff, verdict = self.good(DIFF, VERIFY)
        nodes = {"j1": {"missing": [PREFIX + "test_gone"], "added": [PREFIX + n for n in NAMES[1:]]}}
        self.assertEqual(diff, {"base_sha": self.base, "violations": [], "node_ids": nodes})
        self.assertEqual(verdict["overall"], "FAIL")
        self.edit(A_LINE, "        pass\n")
        diff, = self.good(DIFF)
        self.assertEqual({(v["file"], v["symbol"]) for v in diff["violations"]}, {(TEST, "Values.test_a")})
        self.assertTrue(all(v["reason"] for v in diff["violations"]))
        self.write("pytest.ini", b"[pytest]\naddopts = -k nothing\n")
        self.errors("pytest.ini", DIFF)

    def test_red_tampered_evidence_and_live_drift_are_errors(self):
        self.execute()
        log = self.completion_path().parent / "stdout.log"
        original = log.read_bytes()
        log.write_bytes(original + b"tampered\n")
        self.errors("modified evidence", *ALL)
        log.write_bytes(original)
        self.tracked.write_bytes(b"changed after the run\n")
        self.errors("target provenance mismatch", VERIFY)
        report, = self.good(REPORT)  # archived evidence is still intact
        self.assertEqual((report["report"]["overall"], report["report"]["live_recheck"]), ("PASS", "not performed"))

    def test_red_traversal_and_links_are_refused(self):
        self.execute()
        folder = self.root / "attempts" / "j1"
        names = ["", "..", "../j1", "..\\j1", "j1/000001", "J1", "nope", str(folder)]
        self.errors("unknown job", *(("get_attempt_evidence", {"job_id": n, "attempt": 1}) for n in names))
        self.errors("unknown attempt", *(("get_attempt_evidence", {"job_id": "j1", "attempt": n}) for n in (-1, 0, 2)))
        alias = self.work / "alias"
        self.link(alias, self.root)
        self.errors("linked", *ALL, run=alias)
        moved = self.work / "moved"
        shutil.move(folder, moved)
        self.link(folder, moved)
        self.errors("linked", *ALL)

    def test_red_only_the_configured_repository_base_and_unlocked_run_are_served(self):
        self.execute()
        other = self.work / "other"
        other.mkdir()
        self.create_repo(other)
        self.errors("configured repository", *ALL, repo=other)
        self.errors("base commit", *ALL, base="0" * 40)
        (self.root / ".run.lock").mkdir()
        self.errors("locked", *ALL)  # connect() also checks that the lock is still there


class PackageAndCI(unittest.TestCase):
    def test_guard_core_runs_without_site_packages(self):
        done = subprocess.run([sys.executable, "-S", "-B", str(CLI), "--version"], capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_red_package_keeps_mcp_optional(self):
        path = BASE / "pyproject.toml"
        self.assertTrue(path.is_file(), "pyproject.toml is missing")
        text = path.read_text(encoding="utf-8")  # Python 3.10 has no tomllib
        for line in ('requires-python = ">=3.10"', "dependencies = []", 'mcp = ["mcp>=2.4.1,<3"]'):
            self.assertIn(line, text.splitlines())
        modules = re.search(r"(?m)^py-modules = \[(.*)\]$", text)
        self.assertTrue(modules, "py-modules is missing")
        self.assertEqual(set(re.findall(r'"(\w+)"', modules[1])), {p.stem for p in BASE.glob("passpact*.py")} | {"passpact_mcp"})

    def test_red_ci_matrix_is_complete_and_secret_free(self):
        """pull_request, never pull_request_target: untrusted code gets a read-only token and no secrets.

        Checkout stays at the event's own commit. Nothing here checks out or trusts a base commit; a later job that
        runs the gate itself must take the base SHA from the event and fetch its history.
        """
        raw = (BASE / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
        text = re.sub(r"(?m)(^|\s+)#.*$", "", raw)
        parts = re.split(r"(?m)^  ([\w-]+):\n", text.partition("\njobs:\n")[2])
        jobs = dict(zip(parts[1::2], parts[2::2]))
        self.assertEqual(set(jobs), {"core", "mcp"})
        core, mcp = jobs["core"], jobs["mcp"]
        self.assertEqual(sorted(re.findall(r"- \{os: ([\w-]+), python: '([\d.]+)'\}", core)),
                         [("ubuntu-latest", "3.10"), ("ubuntu-latest", "3.12"), ("windows-latest", "3.12")])
        self.assertIn("runs-on: ${{ matrix.os }}\n", core)
        self.assertIn("python-version: ${{ matrix.python }}\n", core)
        self.assertNotIn("pip", core)
        self.assertIn("python-version: '3.12'\n", mcp)
        # pytest runs the phase 3 tests that the stdlib-only job skips.
        self.assertIn("- run: python -m pip install .[mcp] pytest==9.2.0\n", mcp)
        for name, job in jobs.items():
            with self.subTest(job=name):
                self.assertRegex(job, r"(?m)^ +- run: python -m unittest -v$")
                self.assertEqual(re.findall(r"uses: (\S+)", job), ["actions/checkout@v4", "actions/setup-python@v5"])
                self.assertIn("persist-credentials: false\n", job)
        self.assertRegex(text, r"(?m)^on:\n  push:\n  pull_request:\n(?=\S)")
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n(?=\S)")
        self.assertEqual(text.count("permissions:"), 1)
        self.assertLessEqual(set(re.findall(r"\$\{\{\s*(.*?)\s*\}\}", text)), {"matrix.os", "matrix.python"})
        self.assertNotRegex(text, r"(?i)secrets|github\.|continue-on-error|(?m:^\s*(- )?(if|ref|repository|token):)")


if __name__ == "__main__":
    unittest.main()
