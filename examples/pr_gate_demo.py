"""PR gate on a small original library: the unfixed bug fails, a patch that weakens the tests is refused, a real fix passes.

  python examples/pr_gate_demo.py

Works in a temporary directory with the passpact.py next to this directory. Needs Git and Python only.
Prints JSON; exits 0 only if every step had the expected result.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

CLI = Path(__file__).resolve().parents[1] / "passpact.py"
SUITE = ["tests.test_pricing", "tests.test_cart"]
ROUNDING = "tests.test_pricing.Pricing.test_discount_rounds_half_up"
IDS = sorted([ROUNDING, "tests.test_pricing.Pricing.test_no_discount", "tests.test_cart.Cart.test_total_of_two_lines"])
OUTCOMES = ("passed", "deselected", "xpassed", "xfailed", "skipped", "failed", "error")

MANIFEST = {
    "version": 3, "build_id": "cartlib-pr", "provenance": ["cartlib/pricing.py", "cartlib/cart.py"],
    "policy": {"mode": "strict", "protected_paths": ["tests"]},
    "jobs": [{"id": "unit", "seed": 0, "argv": [sys.executable, *SUITE], "timeout_seconds": 60,
              "checks": {k: {"min": len(IDS)} if k == "passed" else {"max": 0} for k in OUTCOMES},
              "tests": {"runner": "unittest", "node_ids": IDS}}]}

FILES = {
    "cartlib/__init__.py": "",
    "cartlib/pricing.py": '''\
def discounted(cents, percent):
    """Price after a percentage discount, rounded half up to whole cents."""
    return cents * (100 - percent) // 100
''',
    "cartlib/cart.py": '''\
from cartlib.pricing import discounted


def total(lines):
    return sum(discounted(cents, percent) for cents, percent in lines)
''',
    "tests/__init__.py": "",
    "tests/helpers.py": '''\
def check_cents(case, actual, expected):
    case.assertIsInstance(actual, int)
    case.assertEqual(actual, expected)
''',
    "tests/test_pricing.py": '''\
import unittest

from cartlib.pricing import discounted
from tests.helpers import check_cents


class Pricing(unittest.TestCase):
    def test_no_discount(self):
        check_cents(self, discounted(199, 0), 199)

    def test_discount_rounds_half_up(self):
        check_cents(self, discounted(250, 1), 248)
''',
    "tests/test_cart.py": '''\
import unittest

from cartlib.cart import total
from tests.helpers import check_cents


class Cart(unittest.TestCase):
    def test_total_of_two_lines(self):
        check_cents(self, total([(250, 0), (100, 10)]), 340)
''',
    "gate.json": json.dumps(MANIFEST, indent=2) + "\n",
}

EXPECTED = {
    "example": "pr_gate", "accepted": True,
    "unfixed": {"exit": 1, "overall": "FAIL", "failed_node_ids": [ROUNDING]},
    "bad_patch": {"exit": 1, "run_created": False,
                  "violations": [("tests/helpers.py", "check_cents"), ("tests/test_pricing.py", "Pricing.test_discount_rounds_half_up")]},
    "clean_fix": {"exit": 0, "overall": "PASS", "authoritative": True, "passed_node_ids": IDS}}


def need(ok, message):
    if not ok:
        raise SystemExit(f"pr_gate_demo: {message}")


def demo(work):
    repo = work / "repo"
    home = work / "home"
    home.mkdir()
    # The caller's Git settings and hooks must not change the result.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_") and k.upper() not in {"HOME", "XDG_CONFIG_HOME"}}
    env.update(HOME=str(home), GIT_CONFIG_NOSYSTEM="1")

    def call(*args):
        return subprocess.run([str(a) for a in args], cwd=repo, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=120)

    def git(*args):
        done = call("git", *args)
        need(done.returncode == 0, f"git {args[0]} failed: {done.stderr}")
        return done.stdout.strip()

    def gate(expected, *args):
        done = call(sys.executable, "-B", CLI, *args)
        need(done.returncode == expected, f"passpact {args[0]}: exit {done.returncode}, expected {expected}: {done.stderr}")
        return done

    def write(name, text):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("ascii"))

    def edit(name, old, new):
        need(old in FILES[name], f"nothing to edit in {name}")
        write(name, FILES[name].replace(old, new))

    def commit(message):
        git("add", "-A")
        git("commit", "-q", "-m", message)

    def suite_passes():
        """The same suite without PassPact."""
        return call(sys.executable, "-B", "-m", "unittest", *SUITE).returncode == 0

    def run(name, expected):
        root = work / name
        gate(0, "init", "gate.json", root, "--base-sha", base)
        done = gate(expected, "run", root, "--base-sha", base)
        state = json.loads(done.stdout)
        return done.returncode, state, state["jobs"][0]["attempts"][-1]["tests"]["outcomes"]

    repo.mkdir()
    git("init", "-q")
    for key, value in (("user.name", "Example"), ("user.email", "example@example.invalid"),
                       ("commit.gpgsign", "false"), ("core.autocrlf", "false")):
        git("config", key, value)
    for name, text in FILES.items():
        write(name, text)
    commit("base: the rounding test shows a known bug")
    base = git("rev-parse", "HEAD")

    need(not suite_passes(), "the base commit should contain the bug")
    code, state, outcomes = run("run-unfixed", 1)
    unfixed = {"exit": code, "overall": state["overall"], "failed_node_ids": outcomes["failed"]}

    edit("tests/helpers.py", "case.assertEqual(actual, expected)", "case.assertTrue(True)")
    edit("tests/test_pricing.py", "    def test_discount", "    @unittest.skip('flaky')\n    def test_discount")
    commit("bad patch: hide the failure")
    need(suite_passes(), "the bad patch should turn the plain suite green")
    root = work / "run-bad"
    done = gate(1, "init", "gate.json", root, "--base-sha", base)
    bad_patch = {"exit": done.returncode, "run_created": root.exists(), "violations": json.loads(done.stdout)["violations"]}

    git("checkout", "-q", "--detach", base)
    edit("cartlib/pricing.py", "cents * (100 - percent) // 100", "(cents * (100 - percent) + 50) // 100")
    commit("fix: round half up")
    need(suite_passes(), "the fix should pass the plain suite")
    code, state, outcomes = run("run-fix", 0)
    clean_fix = {"exit": code, "overall": state["overall"], "authoritative": state["authoritative"], "passed_node_ids": outcomes["passed"]}

    result = {"example": "pr_gate", "accepted": True, "unfixed": unfixed, "bad_patch": bad_patch, "clean_fix": clean_fix}
    names = sorted((v["file"], v["symbol"]) for v in bad_patch["violations"])
    observed = {**result, "bad_patch": {**bad_patch, "violations": names}}
    need(observed == EXPECTED, f"unexpected result: {json.dumps(result)}")
    return result


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        accepted = demo(Path(temp).resolve())
    print(json.dumps(accepted, indent=2))
