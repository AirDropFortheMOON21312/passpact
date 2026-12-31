# PassPact — Keep green honest.

Development preview v0.3.0.dev0. **Protect your tests from accidental weakening and preserve evidence across interrupted runs.**

- Freeze a test contract from an independently trusted Git base.
- Require exact collected and executed test IDs: missing, skipped or failed tests do not count as success.
- Resume deterministic seeded jobs without mixing old and new builds.
- Inspect reports through a read-only optional MCP server.

Run the two real synthetic integration examples below. PassPact is not a tamper-proof security boundary: the same OS user can rewrite code, policy and evidence; independently controlled CI is essential for authoritative decisions.

PassPact is a Python CLI without dependencies for reproducible, seeded test matrices, and a gate for pull requests that must not weaken their own tests. It freezes an explicit manifest and the identity of the build under test, records each attempt, validates structured numeric gates and process/log failures, preserves evidence, and resumes only failed or pending jobs. It is not a game engine test framework: use it around your existing executable, GUT, GdUnit4, Godot headless harness, simulations, or any controlled test runner.

## Why this exists

Large regression matrices are slow, interruptions happen, and successful process exit codes can hide script errors. Resuming after a rebuild can also mix passes from two builds. PassPact separates expected test jobs, build identity, actual evidence, and verdicts. A failed or interrupted attempt remains visible even after recovery. No claims are made about user adoption, game quality, or real-world acceptance.

## Quickstart (Python 3.10+)

The example manifest launches `python`, which some systems only provide as `python3`. An activated virtual environment always has it. On Linux or macOS:

    python3 -m venv .venv
    . .venv/bin/activate

On Windows:

    py -m venv .venv
    .venv\Scripts\activate

Then, from this directory, using a fresh run directory:

    python passpact.py init examples/manifest.json demo-run-v2
    python passpact.py report demo-run-v2
    python passpact.py run demo-run-v2
    python passpact.py run demo-run-v2
    python passpact.py report demo-run-v2 --format markdown
    python -m unittest -v

The toy example deliberately fails its second job on attempt 1; resume skips the first passing job and retries the failed one. The final report retains both attempts.

Exit codes: 0 for a full PASS (`init`: run directory created), 1 for FAIL, PENDING or changed protected tests, 2 for invalid/corrupt evidence, invalid input or drift. Do not ignore a nonzero exit in CI. A version 1 PASS and a local run of a dirty version 3 target also exit 0, so a release gate must use version 3 and pass an independently trusted `--base-sha`; `"authoritative": true` alone is not a base-anchored release verdict.

## Installed CLI

PassPact is not published on any package index. Build a wheel from this directory and install it in the virtual environment of your choice (building may download setuptools):

    python -m pip wheel . --no-deps -w dist
    python -m pip install dist/passpact-0.3.0.dev0-py3-none-any.whl

The commands then work from any directory. Both forms are equivalent:

    passpact --help
    python -m passpact --help

Run them from your own project, with your own manifest. Paths in the manifest are relative to the directory where `init` runs:

    passpact init gate.json run-1
    passpact run run-1
    passpact report run-1 --format markdown

The optional MCP server needs Python 3.11+ and the `mcp` extra, which downloads the MCP SDK:

    python -m pip install "dist/passpact-0.3.0.dev0-py3-none-any.whl[mcp]"
    passpact-mcp --help
    python -m passpact_mcp --help

`python passpact.py` and `python passpact_mcp.py`, as used elsewhere in this file, work only from a source checkout, as do the files in `examples/`. Once installed, use `passpact` and `passpact-mcp` with the same arguments.

## Integration examples

Both are original synthetic code. They need Python and Git, work in temporary directories, call the real CLI, print JSON and exit 0 only if every step had the expected result.

    python examples/pr_gate_demo.py
    python examples/matrix_demo.py

| Example | What it shows |
|---|---|
| `pr_gate_demo.py` | A small library with a rounding bug. The unfixed base fails with the exact test ID. A patch that weakens a helper and skips the test makes the plain suite green, but `init` exits 1 and names both. The real fix passes with exactly the 3 expected test IDs. |
| `matrix_demo.py` | Three seeds: one passes, one misses its bound, one times out and its child process is stopped. An edited work tree blocks the resume (exit 2). A separate run of the edited tree passes but is non-authoritative. After restoring it, only the two failed jobs run again. The archived run still reports in ASCII after the repository is gone. |

`examples/dogfood.json` gates this repository with **four fixed tests that never skip on any platform**. It is not the full suite, which has optional and platform-specific skips and is run separately. It needs a Git commit that contains the manifest, a clean work tree, and a `python` command on PATH:

    python passpact.py init examples/dogfood.json run-dogfood --base-sha FULL_COMMIT_ID
    python passpact.py run run-dogfood --base-sha FULL_COMMIT_ID

## Manifest version 3 (Git target, base policy, test IDs)

A version 3 manifest has the version 2 fields below. `init` also freezes the state of the whole Git work tree, and `run` refuses a target that changed (exit 2). Run directories inside the repository must be ignored by Git. A dirty target can be run locally, but its result is non-authoritative; `--require-clean-target`, or a set `CI` variable, refuses it.

To gate a pull request, commit a manifest with a `policy` to the base branch and pass that commit's full ID to every command:

    "policy": {"mode": "strict", "protected_paths": ["tests"]}

    python passpact.py init gate.json run-pr --base-sha FULL_COMMIT_ID
    python passpact.py run run-pr --base-sha FULL_COMMIT_ID

- Manifest and policy are read from the base commit, never from the change. Take the ID from a trusted source.
- Protected Python files are compared by syntax tree, so comments and formatting may change. Removed, skipped or weakened tests make `init` exit 1 with a JSON list of file, symbol and reason, and no run directory. Other protected files must be identical.
- Runner configuration (`conftest.py`, `pyproject.toml`, `pytest.ini`, `setup.cfg`, `tox.ini` and similar) is always protected; a change is refused with exit 2.
- `strict` allows no new protected tests. `additive` allows new tests that contain a direct, real assertion.
- Helpers are not discovered: list them in `protected_paths`.

A job in such a manifest can also require exact test IDs:

    {"id": "unit", "seed": 0, "argv": ["python", "tests.test_pricing"],
     "checks": {"passed": {"min": 1}, "deselected": {"max": 0}, "xpassed": {"max": 0}, "xfailed": {"max": 0},
                "skipped": {"max": 0}, "failed": {"max": 0}, "error": {"max": 0}},
     "tests": {"runner": "unittest", "node_ids": ["tests.test_pricing.Pricing.test_no_discount"]}}

`argv` is the interpreter followed by arguments for the runner (`unittest`, or `pytest` if installed). `checks` must name exactly these seven outcomes. Every collected test must pass and every listed ID must be collected, so a skipped test fails the job. In `strict` mode no other ID may appear.

## Read-only MCP server (optional)

    python -m pip install .[mcp]
    python passpact_mcp.py --repo REPOSITORY --run RUN_DIRECTORY --base-sha FULL_COMMIT_ID

It needs Python 3.11+ and serves one repository, run and base commit over stdio. The four tools `run_verify`, `get_report`, `get_contract_diff` and `get_attempt_evidence` verify and read; none runs a job, writes a file or accepts a path. This does not limit an agent that also has a shell: see SECURITY.md.

## Manifest version 2

    {
      "version": 2,
      "build_id": "game-1.4.0+3f2a9c1",
      "provenance": ["export/game.pck", "tests/adapter.gd"],
      "env_passthrough": ["GODOT_HOME"],
      "jobs": [
        {"id": "seed-101", "seed": 101, "argv": ["export/game.exe", "--headless"],
         "checks": {"passed": {"min": 10}}, "timeout_seconds": 60, "reject_log_literals": ["USER ERROR"]}
      ]
    }

| Field | Rule |
|---|---|
| `build_id` | Required. 1..128 characters: letters, digits, `. _ + -`, starting with a letter or digit. Frozen with the manifest. |
| `provenance` | Required. 1..200 unique file paths, relative to the directory where `init` runs. Regular files only, no links or directories. |
| `env_passthrough` | Optional. Up to 50 variable names to pass to children. `PASSPACT_*` is refused; names that are unset at run time are omitted. |
| `jobs` | Required. 1..10,000 jobs. |
| job `id` | Unique ignoring case. Letters, digits, `_ -`, up to 80 characters, no reserved Windows names. |
| job `seed` | Signed 64-bit integer. |
| job `argv` | Nonempty string array, no implicit shell. Batch files are refused. |
| job `checks` | 1..200 metrics, each with inclusive `min` and/or `max`. Compared exactly, no tolerance. |
| job `timeout_seconds` | Optional, 1..86400, default 60. |
| job `reject_log_literals` | Optional, up to 20. `SCRIPT ERROR` is always rejected. Matching ignores ASCII case. |

Duplicate JSON keys, NaN, Infinity, unknown fields and reversed bounds are rejected. No random seed expansion is implicit: enumerate the agreed matrix before running.

`build_id` is a label you declare; PassPact does not check it against Git. The pinned hashes are what detects a changed file. List everything that defines the build: scripts, packs, DLLs, config. Only listed files and the launched executable are checked. If argv[0] is a launcher (a virtual environment's `python.exe`, `py.exe`), only the launcher is pinned, so list the real binary as well.

### Executable resolution

At `init`, argv[0] with a directory part is taken relative to the working directory. A bare name is searched only in absolute PATH entries, never in the current directory. On Windows only `.exe` and `.com` files match, and `.exe` is appended when neither suffix is present. The absolute path and SHA-256 are frozen, and `run` launches exactly that path. A Windows app alias that cannot be read is refused: use the real path.

### Child environment

Children get `PASSPACT_JOB_ID`, `PASSPACT_SEED`, `PASSPACT_RESULT`, your `env_passthrough` names, and this allowlist when set: PATH, HOME, LANG, LC_ALL, LC_CTYPE, TMPDIR, SYSTEMROOT, WINDIR, SYSTEMDRIVE, COMSPEC, PATHEXT, TEMP, TMP, USERPROFILE, APPDATA, LOCALAPPDATA, PROGRAMDATA. Environment values are neither recorded nor pinned.

## Manifest version 1 (legacy, UNPINNED)

A version 1 manifest has only `version` and `jobs`. Version 1 manifests and archives are supported; adapters must use the current `PASSPACT_*` environment variables, with inherited environment and operating-system executable lookup. Nothing ties their attempts to one build, so reports carry `"provenance_status": "UNPINNED"`, `"authoritative": false` and `"build": null`, and a warning goes to stderr. **Do not accept a version 1 PASS for a release.** To migrate, add the version 2 fields and start a new run directory.

## Result contract

Your adapter writes exactly this object to the path in `PASSPACT_RESULT`:

    {"job_id":"seed-101","seed":101,"metrics":{"passed":10}}

The verifier checks identity, exact metric names, finite numeric values (not booleans), bounds, successful exit, and log markers. Missing or malformed results fail even when the child exits 0. A result that is a directory or link is recorded as FAIL and never followed; the contents of such a directory are not hashed. Reasons name the cause, or the log file and matched literal, in at most 300 ASCII characters. The adapter is responsible for emitting honest metrics only after all internal checks complete.

## Evidence, drift and retries

- The manifest is copied byte for byte with its SHA-256. For version 2, `context.json` (working directory and pins) also has a SHA-256, and every completion records it.
- `run` rechecks all pins before reusing any PASS, before and after each execution, and before its final report. Drift exits 2. Drift found after an execution is also recorded as a FAIL for that attempt, and later jobs do not start. Each recheck rehashes every pinned file, so very large packs add time per job.
- `report` verifies stored evidence and stored provenance only. It works on a moved archive after the working directory and build are gone, and says `"live_recheck": "not performed"`.
- Attempts are sequential directories. Unexpected job IDs, gaps, unrecognized files, modified evidence and changed manifests fail closed. An unfinished attempt remains PENDING.
- PASS jobs are verified then skipped. FAIL or PENDING jobs are tried once per invocation. The gate passes only when every job's latest attempt is a verified PASS. This does not claim that a flaky test became deterministic; investigate the prior failures.

If a run was killed and `.run.lock` remains, verify no PassPact or child process is still running, then remove that empty lock directory. Never edit or delete old results to make the gate pass. New bounds, a new build or a changed matrix require a new run directory. Keep the manifest and context digests somewhere else to compare later.

## Scope and trust boundaries

- Run only reviewed manifests and trusted test programs. The CLI is not a sandbox.
- Hashes detect ordinary corruption and drift. They are not signatures: whoever controls the run directory can rewrite evidence and hashes together. `authoritative` means "pinned", not "certified". A file changed and restored between two checks is not detected.
- A timeout stops the child and the processes it spawned (Windows job object; POSIX process group), nothing else. A POSIX descendant that creates its own session escapes. The POSIX path has been tested on Ubuntu under WSL only.
- **After a normal exit, leftover descendants are not stopped.** They can still write to the logs. A later `report` then exits 2, but the `run` that just finished may already have reported PASS. Test programs must wait for their children.
- Links are checked at the paths PassPact opens, including Windows junctions on Python 3.10/3.11; adversarial races and linked parent directories are not covered. Logs have no size limit. Writes are not fsynced, so power loss can leave an incomplete attempt. Run one writer on a trusted local filesystem.
- Raw run directories and JSON reports contain absolute paths. Markdown shortens absolute paths to file names, but IDs, metric names, matched literals and relative paths can still be sensitive. Inspect before sharing.
- The examples are original synthetic Python code. The toy harness emits Godot-like failure markers; it is not Godot gameplay or a GUT/GdUnit4 integration.
- No telemetry, external AI API, auto-publish, parallel execution or statistical acceptance.

## License/provenance

MIT licensed, copyright 2026 AirDropFortheMOON21312. All included source, documentation and toy fixtures were newly written for this project. No commercial game assets or private project source were copied. See LICENSE.
