"""Seeded simulation matrix: a failure, a timeout, a changed target, a resume and an archive read without its repository.

  python examples/matrix_demo.py

Works in temporary directories with the passpact.py next to this directory. Needs Git and Python only; takes about 20 s.
The simulation is original and synthetic. Its faults are injected on purpose, only in the first attempt of two seeds.
Prints JSON; exits 0 only if every step had the expected result.
"""
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time

CLI = Path(__file__).resolve().parents[1] / "passpact.py"
PARCELS = 10
LATE = 6  # seconds until the child of the timed-out job would write its file; longer than that job's timeout

SIMULATION = f'''\
"""Deliver {PARCELS} parcels; the seed decides how many ticks each one takes."""
import json, os, random, subprocess, sys, time
from pathlib import Path

markers = Path(sys.argv[1])
if sys.argv[2:] == ["child"]:
    (markers / "started").touch()
    time.sleep({LATE})
    (markers / "survived").touch()
    sys.exit()
seed = int(os.environ["PASSPACT_SEED"])
result = Path(os.environ["PASSPACT_RESULT"])
first = result.parent.name == "000001"
if first and seed == 13:  # injected fault: hang with a running child process
    subprocess.Popen([sys.executable, __file__, str(markers), "child"])
    time.sleep(60)
delivered = 7 if first and seed == 11 else {PARCELS}  # injected fault: lost parcels
rng = random.Random(seed)
ticks = sum(rng.randint(1, 6) for _ in range(delivered))
result.write_text(json.dumps({{"job_id": os.environ["PASSPACT_JOB_ID"], "seed": seed,
                              "metrics": {{"delivered": delivered, "ticks": ticks}}}}), encoding="ascii")
'''

EXPECTED = {
    "example": "matrix", "accepted": True,
    "first_run": {"exit": 1, "status": {"seed-7": "PASS", "seed-11": "FAIL", "seed-13": "FAIL"},
                  "reasons": {"seed-7": [], "seed-11": ["delivered: 7 below min 10"], "seed-13": ["timeout"]}},
    "timeout_child": {"started": True, "survived": False},
    "changed_target": {"exit": 2, "reason": "target provenance mismatch", "new_attempts": 0},
    "resume": {"exit": 0, "overall": "PASS", "attempts": {"seed-7": 1, "seed-11": 2, "seed-13": 2}},
    "archive": {"exit": 0, "overall": "PASS", "live_recheck": "not performed", "markdown_ascii": True}}


def need(ok, message):
    if not ok:
        raise SystemExit(f"matrix_demo: {message}")


def expected_ticks(seed):
    rng = random.Random(seed)
    return sum(rng.randint(1, 6) for _ in range(PARCELS))


def demo(work):
    home, markers, root = work / "home", work / "markers", work / "run"
    home.mkdir()
    markers.mkdir()
    # The caller's Git settings must not change the result. CI is removed because one step is a local dirty run.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") and k.upper() not in {"CI", "HOME", "XDG_CONFIG_HOME"}}
    env.update(HOME=str(home), GIT_CONFIG_NOSYSTEM="1")

    def call(cwd, *args):
        return subprocess.run([str(a) for a in args], cwd=cwd, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=120)

    def gate(cwd, expected, *args):
        done = call(cwd, sys.executable, "-B", CLI, *args)
        need(done.returncode == expected, f"passpact {args[0]}: exit {done.returncode}, expected {expected}: {done.stderr}")
        return done

    def attempts():
        return sorted(root.glob("attempts/*/*"))

    result = {"example": "matrix", "accepted": True}
    with tempfile.TemporaryDirectory(dir=work) as folder:
        repo = Path(folder)
        jobs = [{"id": f"seed-{seed}", "seed": seed, "argv": [sys.executable, "simulation.py", str(markers)],
                 "checks": {"delivered": {"min": PARCELS}, "ticks": {"max": 6 * PARCELS}},
                 "timeout_seconds": 5 if seed == 13 else 30} for seed in (7, 11, 13)]
        manifest = {"version": 3, "build_id": "parcels-1", "provenance": ["simulation.py"], "jobs": jobs}
        notes = repo / "notes.txt"  # tracked but not listed as provenance: the whole work tree counts
        notes.write_bytes(b"original\n")
        (repo / "simulation.py").write_bytes(SIMULATION.encode("ascii"))
        (repo / "matrix.json").write_text(json.dumps(manifest, indent=2), encoding="ascii")
        for args in (("init", "-q"), ("config", "user.name", "Example"), ("config", "user.email", "example@example.invalid"),
                     ("config", "commit.gpgsign", "false"), ("config", "core.autocrlf", "false"),
                     ("add", "-A"), ("commit", "-q", "-m", "simulation")):
            done = call(repo, "git", *args)
            need(done.returncode == 0, f"git {args[0]} failed: {done.stderr}")

        gate(repo, 0, "init", "matrix.json", root)
        done = gate(repo, 1, "run", root)
        state = json.loads(done.stdout)
        result["first_run"] = {"exit": done.returncode, "status": {j["id"]: j["status"] for j in state["jobs"]},
                               "reasons": {j["id"]: j["attempts"][-1]["reasons"] for j in state["jobs"]}}
        time.sleep(LATE + 2)  # a surviving child would have written its file by now
        result["timeout_child"] = {name: (markers / name).exists() for name in ("started", "survived")}

        before = attempts()
        notes.write_bytes(b"edited after the first run\n")
        done = gate(repo, 2, "run", root)
        reason = "target provenance mismatch"
        result["changed_target"] = {"exit": done.returncode, "reason": reason if reason in done.stderr else done.stderr,
                                    "new_attempts": len(attempts()) - len(before)}

        # A new run of the edited work tree is possible, but only as a local, non-authoritative result.
        local, dirty = work / "local.json", work / "dirty"
        local.write_text(json.dumps({**manifest, "jobs": jobs[:1]}), encoding="ascii")
        gate(repo, 0, "init", local, dirty)
        gate(repo, 2, "run", dirty, "--require-clean-target")
        state = json.loads(gate(repo, 0, "run", dirty).stdout)
        need((state["overall"], state["authoritative"]) == ("PASS", False), "a dirty run must pass without being authoritative")

        notes.write_bytes(b"original\n")
        done = gate(repo, 0, "run", root)
        state = json.loads(done.stdout)
        result["resume"] = {"exit": done.returncode, "overall": state["overall"],
                            "attempts": {j["id"]: len(j["attempts"]) for j in state["jobs"]}}
        need(state["authoritative"], "a clean run must be authoritative")
        need(all(j["attempts"][-1]["metrics"] == {"delivered": PARCELS, "ticks": expected_ticks(j["seed"])} for j in state["jobs"]),
             "the simulation is not deterministic")

    archive = work / "archive"
    root.rename(archive)
    done = gate(work, 0, "report", archive)
    state = json.loads(done.stdout)
    text = gate(work, 0, "report", archive, "--format", "markdown").stdout
    need("Attempt 1: FAIL" in text and "Attempt 2: PASS" in text, "the archive lost its history")
    result["archive"] = {"exit": done.returncode, "overall": state["overall"], "live_recheck": state["live_recheck"],
                         "markdown_ascii": text.isascii()}
    need(result == EXPECTED, f"unexpected result: {json.dumps(result)}")
    return result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        accepted = demo(Path(temp).resolve())
    print(json.dumps(accepted, indent=2))
