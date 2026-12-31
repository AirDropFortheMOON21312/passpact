"""v0.3 packaging and quickstart contract: metadata, the installed wheel, and the README quickstart in an activated venv.

The wheel tests never use the network. They are skipped unless PASSPACT_WHEELHOUSE names a directory with the wheels of
PassPact, the optional MCP SDK and pytest, built beforehand for this interpreter (Python 3.11+, may download):
  python -m pip wheel ".[mcp]" pytest==9.2.0 -w WHEELHOUSE

test_red_*   : must FAIL on commit df2cb31 and pass after the corrections.
test_guard_* : already hold on commit df2cb31 and must keep holding.
"""
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

from test_hardening import BASE
from test_v03_test_contract import CHECKS, NAMES, ContractBase

WHEELHOUSE = os.environ.get("PASSPACT_WHEELHOUSE")
NEEDS_WHEELS = unittest.skipUnless(WHEELHOUSE, "PASSPACT_WHEELHOUSE is not set")
SCRIPTS = "Scripts" if os.name == "nt" else "bin"
EXE = ".exe" if os.name == "nt" else ""


def isolated(env):
    """Without settings that would let another Python installation or pip source in."""
    return {k: v for k, v in env.items() if not k.upper().startswith(("PYTHON", "PIP_", "VIRTUAL_ENV"))}


def section(path, start, end):
    return path.read_text(encoding="utf-8").partition(start)[2].partition(end)[0]


class VenvTools:
    """For test cases with a temporary directory self.work and an environment self.env."""

    def execute(self, argv, expected=0):
        done = subprocess.run(argv, cwd=self.work, env=self.env, capture_output=True, encoding="utf-8",
                              errors="replace", timeout=300)
        self.assertEqual(done.returncode, expected, (argv, done.stdout[-1500:], done.stderr[-1500:]))
        return done

    def venv(self, *options):
        self.execute([sys.executable, "-m", "venv", *options, ".venv"])
        return self.work / ".venv" / SCRIPTS

    def install(self, python, *args):
        self.execute([python, "-m", "pip", "install", "--no-index", "--disable-pip-version-check",
                      "--find-links", Path(WHEELHOUSE).resolve(), *args])

    def wheel(self):
        wheel, = Path(WHEELHOUSE).resolve().glob("passpact-*.whl")
        return wheel


class VenvBase(VenvTools, unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.env = isolated(os.environ)


class Packaging(VenvBase):
    def test_red_metadata_declares_commands_and_readme(self):
        path = BASE / "pyproject.toml"  # Python 3.10 has no tomllib
        self.assertIn('readme = "README.md"', section(path, "[project]\n", "\n[").splitlines())
        self.assertEqual(set(filter(None, section(path, "[project.scripts]\n", "\n[").splitlines())),
                         {'passpact = "passpact:main"', 'passpact-mcp = "passpact_mcp:main"'})

    def test_readme_separates_installed_and_source_commands(self):
        """Added after the RED run. The wheel name must follow the version in pyproject.toml."""
        version = re.search(r'(?m)^version = "(.+)"$', (BASE / "pyproject.toml").read_text(encoding="utf-8"))[1]
        lines = [line.strip() for line in section(BASE / "README.md", "\n## Installed CLI\n", "\n## ").splitlines()
                 if line.startswith("    ")]
        wheel = f"dist/passpact-{version}-py3-none-any.whl"
        for command in (f"python -m pip install {wheel}", f'python -m pip install "{wheel}[mcp]"', "passpact --help",
                        "python -m passpact --help", "passpact-mcp --help", "python -m passpact_mcp --help"):
            self.assertIn(command, lines)
        self.assertFalse([line for line in lines if re.search(r"passpact\w*\.py\b", line)], "source-only command")

    def test_red_ci_mcp_job_runs_the_wheel_tests(self):
        """Static check only; it does not show that a remote workflow has run. RED until the workflow is edited."""
        text = (BASE / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
        core, mcp = text.partition("\n  core:\n")[2].split("\n  mcp:\n")
        for word in ("pip", "WHEELHOUSE", "wheelhouse"):
            self.assertNotIn(word, core)
        for job in (core, mcp):
            self.assertEqual(job.count("persist-credentials: false\n"), 1)
        self.assertNotRegex(text, r"(?i)secrets|token")
        build = "      - run: python -m pip wheel .[mcp] pytest==9.2.0 -w wheelhouse\n"
        test = "      - run: python -m unittest -v\n        env:\n          PASSPACT_WHEELHOUSE: wheelhouse\n"
        self.assertIn(build, mcp)
        self.assertIn(test, mcp.partition(build)[2], "the test step must follow the build and use its wheels")

    @NEEDS_WHEELS
    def test_red_installed_wheel_works_outside_the_checkout(self):
        wheel = self.wheel()
        scripts = self.venv()
        python = scripts / f"python{EXE}"

        def check(command, module, word):
            where = self.execute([python, "-c", f"import {module}; print({module}.__file__)"]).stdout.strip()
            self.assertIn(self.work / ".venv", Path(where).resolve().parents, "not the installed module")
            for call in ([python, "-m", module], [scripts / f"{command}{EXE}"]):
                with self.subTest(call=call[-1]):
                    self.assertTrue(Path(call[0]).is_file(), f"{call[0]} is not installed")
                    self.assertIn(word, self.execute([*call, "--help"]).stdout)

        self.install(python, "--no-deps", wheel)
        check("passpact", "passpact", "init")  # without any dependency
        self.install(python, f"{wheel}[mcp]")
        check("passpact-mcp", "passpact_mcp", "--base-sha")

        with zipfile.ZipFile(wheel) as archive:
            name, = (n for n in archive.namelist() if n.endswith(".dist-info/METADATA"))
            metadata = archive.read(name).decode("utf-8")
        self.assertIn("Description-Content-Type: text/markdown", metadata)
        self.assertIn("## Quickstart", metadata)


@NEEDS_WHEELS
class InstalledAdapter(VenvTools, ContractBase):
    """PassPact, pytest and the job's interpreter share one venv, so the adapter's own directory is site-packages."""

    def setUp(self):
        super().setUp()
        self.env = isolated(self.env)
        self.python = self.venv() / f"python{EXE}"
        self.install(self.python, self.wheel(), "pytest")

    def call(self, *args, env=None):
        """The installed module instead of the checkout; -m does not depend on the console scripts."""
        return subprocess.run([self.python, "-B", "-m", "passpact", *map(str, args)], cwd=self.repo,
                              env={**self.env, **(env or {})}, capture_output=True,
                              encoding="utf-8", errors="replace", timeout=120)

    def test_red_pytest_job_passes_with_the_installed_adapter(self):
        self.execute([self.python, "-c", "import pytest, passpact_adapter"])
        ids = sorted("tests/test_value.py::Values::" + name for name in NAMES)
        self.set_base(job=self.job(argv=[str(self.python), "tests"], checks=CHECKS, tests={"runner": "pytest", "node_ids": ids}))
        self.accepted()
        done = self.call("run", self.root, "--base-sha", self.base)
        log = self.root / "attempts" / "j1" / "000001" / "stderr.log"
        self.assertTrue(log.is_file(), done.stderr[-1500:])
        self.assertEqual(done.returncode, 0, log.read_text(encoding="utf-8", errors="replace")[-1500:])
        tests = json.loads(done.stdout)["jobs"][0]["attempts"][0]["tests"]
        self.assertEqual((tests["collected_node_ids"], tests["outcomes"]["passed"]), (ids, ids))


class Quickstart(VenvBase):
    """The example manifest launches "python", which some systems only have inside an activated virtual environment."""

    def setUp(self):
        super().setUp()
        self.lines = [line.strip() for line in section(BASE / "README.md", "\n## Quickstart", "\n## ").splitlines()
                      if line.startswith("    ")]
        (self.work / "examples").mkdir()
        for path in (*BASE.glob("passpact*.py"), BASE / "examples" / "manifest.json", BASE / "examples" / "toy_harness.py"):
            shutil.copy(path, self.work / path.relative_to(BASE))
        # PATH has python3 but no python. The decoy is never executed.
        decoy = self.work / "path" / f"python3{EXE}"
        decoy.parent.mkdir()
        decoy.write_bytes(b"decoy")
        decoy.chmod(0o755)
        self.env = {k: v for k, v in self.env.items() if k.upper() != "PATH"}
        self.env["PATH"] = str(decoy.parent)

    def test_red_readme_activates_a_venv_before_the_first_command(self):
        first = next(i for i, line in enumerate(self.lines) if line.startswith("python passpact.py"))
        for step in (r"\S+ -m venv \.venv\b", r"(\.|source) \.venv/bin/activate\b", r"\.venv\\Scripts\\activate\b"):
            with self.subTest(step=step):
                self.assertTrue(any(re.match(step, line) for line in self.lines[:first]), self.lines)

    def test_guard_readme_commands_work_in_an_activated_venv(self):
        """Activation is reproduced by its PATH and VIRTUAL_ENV changes; no shell is started."""
        scripts = self.venv("--without-pip")
        self.env.update(PATH=f"{scripts}{os.pathsep}{self.env['PATH']}", VIRTUAL_ENV=str(scripts.parent))
        # Resolved here because Windows would search the PATH of this process, not the one in env.
        python = shutil.which("python", path=self.env["PATH"])
        self.assertTrue(python and Path(python).parent == scripts, python)
        commands = [shlex.split(line) for line in self.lines if line.startswith("python passpact.py ")]
        self.assertEqual([c[2] for c in commands], ["init", "report", "run", "run", "report"])
        # Pending, then the deliberate first failure, then the successful retry.
        for command, expected in zip(commands, (0, 1, 1, 0, 0)):
            self.execute([python, *command[1:]], expected)

    def test_guard_python3_is_never_used_for_python(self):
        """Without the venv, init refuses; PassPact must not guess another interpreter."""
        done = self.execute([sys.executable, "passpact.py", "init", "examples/manifest.json", "refused"], expected=2)
        self.assertIn("executable", done.stderr)
        self.assertFalse((self.work / "refused").exists())


if __name__ == "__main__":
    unittest.main()
