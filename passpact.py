"""PassPact: frozen, resumable, evidence-backed deterministic test matrices."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import signal
import stat
import struct
import subprocess
import sys
import time
from contextlib import contextmanager, suppress

from passpact_adapter import OUTCOMES
from passpact_contract import check_file, module_key

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

VERSION = "0.3.0-dev"
MAX_JSON = 1024 * 1024
MAX_REASON = 300
MAX_MISMATCHES = 1000  # keeps completion.json below MAX_JSON
ADAPTER = Path(__file__).resolve().with_name("passpact_adapter.py")
BUILD_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")
GIT_SHA = re.compile(r"[0-9a-f]{40}\Z")
# Files that change how existing tests run; protected anywhere in the repository, in both policy modes.
RUNNER_CONFIG = {"conftest.py", "pyproject.toml", "pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml",
                 "setup.cfg", "tox.ini", ".coveragerc"}
# Version 2+ children receive only these, the PASSPACT_* values and env_passthrough.
ENV_ALLOW = {"PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE",
             "COMSPEC", "PATHEXT", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA"}
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\Z")
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
ARTIFACTS = ("stdout.log", "stderr.log", "result.json")
REQUIRED_LOG_REJECT = "SCRIPT ERROR"


class GateError(Exception):
    """Invalid or inconsistent input/evidence; execution fails closed."""


class ContractFailure(GateError):
    """Protected tests were changed; init reports this as a FAIL instead of a refusal."""

    def __init__(self, base_sha, violations):
        first = violations[0]
        super().__init__(f"base policy violation: {len(violations)} test contract violation(s), first: "
                         + bounded(f"{first['file']}: {first['symbol']}: {first['reason']}"))
        self.result = {"overall": "FAIL", "base_sha": base_sha, "violations": violations}


def need(ok, message):
    if not ok:
        raise GateError(message)


def strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_constant(value):
    raise GateError(f"non-finite JSON constant: {value}")


def parse_bytes(raw):
    need(len(raw) <= MAX_JSON, "JSON file exceeds 1 MiB")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=strict_pairs,
                          parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError) as err:
        raise GateError("invalid UTF-8 JSON") from err


def read_json(path):
    regular(path)
    with path.open("rb") as f:
        return parse_bytes(f.read(MAX_JSON + 1))


def linked(path):
    """True for symlinks and Windows junctions/mount points; needs no Python 3.12 pathlib."""
    st = os.lstat(path)
    # 0x20000000 is the name-surrogate bit: set for links, clear for cloud placeholders.
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_reparse_tag", 0) & 0x20000000)


def regular(path):
    need(path.is_file() and not linked(path),
         f"missing or non-regular file: {path.name}")


def safe_dir(path):
    need(path.is_dir() and not linked(path),
         f"missing or linked directory: {path.name}")


def digest_bytes(raw):
    return hashlib.sha256(raw).hexdigest()


def digest_file(path):
    regular(path)
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def number(value):
    if type(value) is int:
        return True
    return type(value) is float and math.isfinite(value)


def ident(value):
    return isinstance(value, str) and bool(IDENT.fullmatch(value)) and value.upper() not in RESERVED


def keys(value, required, optional=()):
    return isinstance(value, dict) and set(required) <= set(value) <= set(required) | set(optional)


def repo_path(value):
    """A literal repository-relative path: no globs, pathspec magic, drives, traversal or Git internals."""
    return (isinstance(value, str) and value.isprintable() and not value.startswith("-")
            and not any(c in value for c in "\\:*?[")
            and all(part not in {"", ".", ".."} and part.casefold() != ".git" for part in value.split("/")))


def validate_policy(policy):
    need(keys(policy, {"mode", "protected_paths"}), "policy requires exactly mode and protected_paths")
    need(policy["mode"] in ("strict", "additive"), "policy mode must be strict or additive")
    paths = policy["protected_paths"]
    need(isinstance(paths, list) and 1 <= len(paths) <= 200 and all(repo_path(p) for p in paths) and len(set(paths)) == len(paths),
         "policy protected_paths must list 1..200 unique repository-relative files or directories, without globs")


def validate_tests(j, anchored):
    jid, tests = j["id"], j["tests"]
    need(anchored, f"{jid}: tests needs a version 3 manifest with a policy")
    need(keys(tests, {"runner", "node_ids"}), f"{jid}: tests requires exactly runner and node_ids")
    need(tests["runner"] in ("unittest", "pytest"), f"{jid}: tests runner must be unittest or pytest")
    ids = tests["node_ids"]
    need(isinstance(ids, list) and len(ids) > 0 and all(isinstance(n, str) and n and n.isprintable() for n in ids)
         and len(set(ids)) == len(ids), f"{jid}: tests node_ids must list unique printable test IDs")
    need(set(j["checks"]) == set(OUTCOMES), f"{jid}: a job with tests must have checks for exactly {', '.join(sorted(OUTCOMES))}")


def validate_manifest(m):
    need(isinstance(m, dict) and type(m.get("version")) is int and m["version"] in (1, 2, 3), "unsupported manifest version")
    if m["version"] == 1:
        need(keys(m, {"version", "jobs"}), "manifest requires exactly version and jobs")
    else:
        need(isinstance(m.get("build_id"), str) and bool(BUILD_ID.fullmatch(m["build_id"])),
             "build_id must be 1..128 characters of A-Z a-z 0-9 . _ + -")
        files = m.get("provenance")
        need(isinstance(files, list) and 1 <= len(files) <= 200 and all(isinstance(p, str) and p and "\0" not in p for p in files)
             and len(set(files)) == len(files), "provenance must list 1..200 unique file paths")
        names = m.get("env_passthrough", [])
        need(isinstance(names, list) and len(names) <= 50 and all(isinstance(n, str) and ENV_NAME.fullmatch(n)
             and not n.upper().startswith("PASSPACT_") for n in names), "env_passthrough must list up to 50 variable names, none PASSPACT_*")
        need(keys(m, {"version", "build_id", "provenance", "jobs"}, {"env_passthrough"} | ({"policy"} if m["version"] == 3 else set())),
             "missing or unknown manifest fields")
        if "policy" in m:
            validate_policy(m["policy"])
    need(isinstance(m["jobs"], list) and 1 <= len(m["jobs"]) <= 10000, "jobs must be a non-empty list (max 10,000)")
    ids = set()
    for j in m["jobs"]:
        need(keys(j, {"id", "argv", "seed", "checks"}, {"timeout_seconds", "reject_log_literals", "tests"}), "invalid job fields")
        jid = j["id"]
        need(ident(jid) and jid.casefold() not in ids, "invalid or duplicate job ID")
        ids.add(jid.casefold())
        need(type(j["seed"]) is int and -(2**63) <= j["seed"] < 2**63, f"{jid}: seed must be signed 64-bit integer")
        argv = j["argv"]
        need(isinstance(argv, list) and len(argv) > 0 and all(isinstance(a, str) and "\0" not in a for a in argv) and bool(argv[0]), f"{jid}: argv must be a nonempty string list")
        # Windows ignores trailing dots and spaces in file names.
        need(not argv[0].rstrip(" .").lower().endswith((".bat", ".cmd")), f"{jid}: batch scripts not supported")
        timeout = j.get("timeout_seconds", 60)
        need(type(timeout) is int and 1 <= timeout <= 86400, f"{jid}: timeout must be 1..86400 seconds")
        checks = j["checks"]
        need(isinstance(checks, dict) and 1 <= len(checks) <= 200, f"{jid}: checks required")
        for metric, bounds in checks.items():
            need(ident(metric) and keys(bounds, set(), {"min", "max"}) and bool(bounds), f"{jid}: invalid metric/bounds")
            need(all(number(v) for v in bounds.values()), f"{jid}: finite numeric bounds required")
            need("min" not in bounds or "max" not in bounds or bounds["min"] <= bounds["max"], f"{jid}: reversed bounds")
        patterns = j.get("reject_log_literals", [])
        need(isinstance(patterns, list) and len(patterns) <= 20 and all(isinstance(p, str) and 1 <= len(p.encode("utf-8")) <= 256 for p in patterns), f"{jid}: invalid rejected log literals")
        if "tests" in j:
            validate_tests(j, "policy" in m)
    return m


def dump_json(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def write_new(path, raw):
    with path.open("xb") as f:
        f.write(raw)


def find_executable(name, cwd):
    """Explicit path relative to cwd, or absolute PATH entries only; never an implicit current directory."""
    filename = name if os.name != "nt" or name.lower().endswith((".exe", ".com")) else name + ".exe"
    if os.path.dirname(name):
        folders = [cwd]
    else:
        folders = [Path(p.strip('"')) for p in os.environ.get("PATH", "").split(os.pathsep)]
    for folder in folders:
        path = folder / filename
        if folder.is_absolute() and path.is_absolute() and path.is_file() and os.access(path, os.X_OK):
            return os.path.abspath(path)
    raise GateError(f"executable not found: {name}")


def digest_executable(path):
    return digest_file(Path(os.path.realpath(path)))


def pin_build(m, cwd):
    executables = {}
    for name in dict.fromkeys(j["argv"][0] for j in m["jobs"]):
        path = find_executable(name, cwd)
        try:
            executables[name] = {"path": path, "sha256": digest_executable(path)}
        except (GateError, OSError) as err:
            raise GateError(f"executable cannot be read, use its real path: {name}") from err
    provenance = {}
    for name in m["provenance"]:
        path = cwd / name
        need(path.is_file() and not linked(path), f"provenance file missing or non-regular: {name}")
        provenance[name] = digest_file(path)
    return {"executables": executables, "provenance": provenance}


def build_drift(ctx, cwd):
    """Describe the first pinned file that no longer matches, or None. Version 1 has no pins."""
    checks = [("executable", name, pin["sha256"], digest_executable, pin["path"])
              for name, pin in ctx.get("executables", {}).items()]
    checks += [("provenance file", name, sha, digest_file, cwd / name)
               for name, sha in ctx.get("provenance", {}).items()]
    for kind, name, sha, digest, path in checks:
        try:
            same = digest(path) == sha
        except (GateError, OSError):
            same = False
        if not same:
            return f"build drift: {kind} changed or missing since init: {name}"
    return None


def git_raw(cwd, *args):
    # Inherited GIT_* variables could point at another repository or index.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env["GIT_NO_LAZY_FETCH"] = "1"  # a partial clone must not reach the network here
    try:
        # Replace refs can show other content under a trusted ID. A file-system monitor is a program
        # named by repository config, and it can hide changes.
        done = subprocess.run([find_executable("git", cwd), "--no-replace-objects", "--no-optional-locks",
                               "-c", "core.fsmonitor=false", *args],
                              cwd=cwd, env=env, shell=False, stdin=subprocess.DEVNULL, capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        raise GateError(f"git {args[0]} timed out") from None
    need(done.returncode == 0, f"git {args[0]} failed; version 3 needs a Git work tree with a commit: "
                               + bounded(done.stderr.decode("utf-8", "replace").strip()))
    return done.stdout


def git(cwd, *args):
    return os.fsdecode(git_raw(cwd, *args))


def seal_target(identity, artifacts):
    """Add the mode and the digest over canonical JSON: sorted keys, no whitespace, ASCII escapes."""
    return {"mode": "git_dirty" if identity["dirty"] else "git_clean", **identity,
            "target_provenance_sha256": canonical_sha({**identity, "artifacts": artifacts})}


def canonical_sha(value):
    return digest_bytes(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii"))


def valid_target(target, artifacts):
    if not isinstance(target, dict):
        return False
    identity = {k: v for k, v in target.items() if k not in {"mode", "target_provenance_sha256"}}
    dirty = identity.get("dirty")
    extra = "workspace_digest" if dirty is True else "tree_sha"
    return (type(dirty) is bool and keys(identity, {"head_sha", "dirty", extra})
            and all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]+", v) for k, v in identity.items() if k != "dirty")
            and target == seal_target(identity, artifacts))


def work_tree(cwd):
    return Path(git(cwd, "rev-parse", "--show-toplevel").rstrip("\r\n"))


def index_entries(top):
    """Map each tracked path to (mode, blob ID); reject content Git status cannot vouch for."""
    entries = {}
    for entry in filter(None, git(top, "ls-files", "-v", "-s", "-z").split("\0")):
        info, name = entry.split("\t", 1)
        tag, mode, blob = info.split(" ")[:3]
        need(tag == "H", f"git target file is unmerged, assume-unchanged or skip-worktree: {name}")
        need(mode in {"100644", "100755"}, f"git target contains an unsupported symlink or submodule: {name}")
        entries[name] = (mode, blob)
    return entries


def changed_names(top):
    status = git(top, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--no-renames", "--ignore-submodules=none")
    return {entry[3:] for entry in status.split("\0") if entry}


def git_target(cwd, artifacts):
    """Identify the whole work tree containing cwd."""
    top = work_tree(cwd)
    commits = git(top, "rev-parse", "HEAD^{commit}", "HEAD^{tree}").split()
    need(len(commits) == 2 and all(GIT_SHA.fullmatch(c) for c in commits), "git target needs 40-character SHA-1 object names")
    index_entries(top)
    names = sorted(changed_names(top))
    if not names:
        return seal_target({"head_sha": commits[0], "tree_sha": commits[1], "dirty": False}, artifacts)
    workspace = []
    for name in names:
        path = top / name
        need(not any(os.path.lexists(p) and linked(p) for p in (path, *path.parents) if p != top and top in p.parents)
             and (path.is_file() or not os.path.lexists(path)), f"git target contains an unsupported link, directory or special file: {name}")
        workspace.append([name, digest_file(path) if os.path.lexists(path) else "deleted"])
    return seal_target({"head_sha": commits[0], "dirty": True, "workspace_digest": canonical_sha(workspace)}, artifacts)


def target_drift(ctx, cwd):
    """Describe a changed Git target, or None. Only version 3 has one."""
    if "target_provenance" not in ctx:
        return None
    try:
        if git_target(cwd, ctx["provenance"]) == ctx["target_provenance"]:
            return None
        detail = "run directories and job output inside the repository must be ignored by Git"
    except (GateError, OSError) as err:
        detail = str(err)
    return f"target provenance mismatch; start a new run directory ({detail})"


def read_base(top, base_sha, manifest_path):
    """Return the base commit's files as {path: (mode, object ID)} and its manifest bytes."""
    kind = ""
    if GIT_SHA.fullmatch(base_sha):
        with suppress(GateError):
            kind = git(top, "cat-file", "-t", base_sha).strip()
    need(kind == "commit", "base commit must be the full 40-character lowercase ID of a commit in this repository")
    entries = {}
    for entry in filter(None, git(top, "ls-tree", "-r", "-z", "--full-tree", base_sha).split("\0")):
        info, name = entry.split("\t", 1)
        mode, _, blob = info.split(" ")
        entries[name] = (mode, blob)
    need(manifest_path in entries, f"base policy violation: manifest is not in the base commit: {manifest_path}")
    need(entries[manifest_path][0] in {"100644", "100755"}, f"base commit contains an unsupported symlink or submodule: {manifest_path}")
    return entries, git_raw(top, "cat-file", "blob", entries[manifest_path][1])


def check_policy(cwd, base_sha, manifest_path):
    """Compare protected content with the base commit, using only the policy stored in that commit.

    Blob IDs are compared, so checkout line endings do not matter; uncommitted edits come from Git status.
    Changed Python files are then compared by AST. Those violations are raised last, so a refusal always wins.
    """
    top = work_tree(cwd)
    tree, raw = read_base(top, base_sha, manifest_path)
    policy = validate_manifest(parse_bytes(raw)).get("policy")
    need(policy, "base policy violation: the base manifest has no policy")
    protected = [p.casefold() for p in (*policy["protected_paths"], manifest_path)]
    folders = {"", *(p.rsplit("/", i)[0] for p in protected for i in range(1, p.count("/") + 1))}

    def config(name):
        return name.casefold().rsplit("/", 1)[-1] in RUNNER_CONFIG

    def inside(name):
        return any(name.casefold() == p or name.casefold().startswith(p + "/") for p in protected)

    for path in policy["protected_paths"]:
        need(any(n == path or n.startswith(path + "/") for n in tree), f"protected path is not in the base commit: {path}")
    base = {n: entry for n, entry in tree.items() if config(n) or inside(n)}
    for name, (mode, _) in base.items():
        need(mode in {"100644", "100755"}, f"base commit contains an unsupported symlink or submodule: {name}")
    # Import locations of the protected modules and of the packages that contain them.
    keys_in_base = {module_key(n) for n in base if inside(n)} - {None}
    modules = {k.rsplit("/", i)[0] for k in keys_in_base for i in range(k.count("/") + 1)}
    stems = {k.rpartition("/")[2] for k in modules}

    def guarded(name):
        """A protected file, or a new module that would be imported instead of a protected one.

        Stems contain no slash, so they only match modules in the repository root, which wins for a bare import.
        """
        return config(name) or inside(name) or (name not in tree and module_key(name) in modules | stems)

    index = {n: entry for n, entry in index_entries(top).items() if guarded(n)}
    status = changed_names(top)
    dirty = {n for n in status if guarded(n)}
    # Without exclude options this also lists ignored files; a trailing slash marks a nested repository.
    hidden = {n for n in git(top, "ls-files", "--others", "-z").split("\0") if n and (
        (config(n) and (inside(n) or n.casefold().rpartition("/")[0] in folders)) or (n.endswith("/") and inside(n))
        or (n not in status and module_key(n) is not None and not config(n) and guarded(n)))}
    known = {n.casefold() for n in base}
    additive = policy["mode"] == "additive"
    changed = []
    for name in sorted({*base, *index, *dirty, *hidden}):
        if name in base and base[name] == index.get(name) and name not in dirty and name not in hidden:
            continue
        frozen = name in hidden or config(name) or name == manifest_path
        if not frozen and module_key(name) is not None and (name not in base or name.casefold().endswith(".py")):
            changed.append(name)
            continue
        added = additive and not frozen and name.casefold() not in known
        need(added, f"base policy violation: protected file changed, added, removed or hidden: {name}")
    violations = []
    for name in changed:
        path = top / name
        old = git_raw(top, "cat-file", "blob", base[name][1]) if name in base else None
        new = None
        if os.path.lexists(path):
            regular(path)
            new = path.read_bytes()
        if old is None and module_key(name).rpartition("/")[2] in stems:  # pytest also confuses equal base names
            found = [("<module>", "new module would shadow a protected module")]
        else:
            found = check_file(name, old, new, additive)
        violations += [{"file": name, "symbol": symbol, "reason": bounded(reason)} for symbol, reason in found]
    if violations:
        raise ContractFailure(base_sha, violations)


def policy_drift(ctx, cwd):
    """Describe a base policy violation, or None. Only runs frozen with a base commit have one."""
    if "base" in ctx:
        try:
            check_policy(cwd, ctx["base"]["base_sha"], ctx["base"]["manifest_path"])
        except (GateError, OSError) as err:
            return str(err)
    return None


def check_build(ctx, cwd):
    changed = build_drift(ctx, cwd) or target_drift(ctx, cwd) or policy_drift(ctx, cwd)
    need(not changed, changed)


def check_frozen(ctx, cwd, manifest_sha):
    """The frozen manifest must be the base commit's version; its own hash file only shows consistency."""
    if "base" in ctx:
        need(digest_bytes(read_base(work_tree(cwd), **ctx["base"])[1]) == manifest_sha, "base policy violation: frozen manifest differs from the base commit")


def check_gate(ctx, base_sha):
    """Release gate, requested by passing a base commit to run or report."""
    if base_sha is not None:
        need("base" in ctx and ctx["base"]["base_sha"] == base_sha, "release gate needs a version 3 run frozen with this base commit")
        need(not ctx["target_provenance"]["dirty"], "release gate needs a clean Git target")


def receipt_pair(ctx, manifest_sha):
    """Version 3 completion fields. The frozen manifest is the policy."""
    if "target_provenance" not in ctx:
        return {}
    return {"policy_sha256": manifest_sha, "base_sha": ctx["base"]["base_sha"] if "base" in ctx else None,
            "target_provenance_sha256": ctx["target_provenance"]["target_provenance_sha256"]}


def init(manifest, root, base_sha=None):
    regular(manifest)
    cwd = Path.cwd().resolve()
    if base_sha is None:
        with manifest.open("rb") as f:
            raw = f.read(MAX_JSON + 1)
    else:
        top = work_tree(cwd)
        try:
            manifest_path = manifest.resolve().relative_to(top.resolve()).as_posix()
        except ValueError:
            raise GateError("manifest is outside the Git work tree") from None
        need(repo_path(manifest_path), "manifest path contains unsupported characters")
        raw = read_base(top, base_sha, manifest_path)[1]
    m = validate_manifest(parse_bytes(raw))
    need(("policy" in m) == (base_sha is not None), "a version 3 manifest policy and --base-sha require each other")
    need(not root.exists() and not root.is_symlink(), "run directory already exists")
    need(root.parent.is_dir(), "run directory parent must already exist")
    ctx = {"workdir": str(cwd)}
    if m["version"] >= 2:
        ctx.update(pin_build(m, cwd))
    if m["version"] == 3:
        ctx["target_provenance"] = git_target(cwd, ctx["provenance"])
    if base_sha is not None:
        check_policy(cwd, base_sha, manifest_path)
        ctx["base"] = {"base_sha": base_sha, "manifest_path": manifest_path}
    ctx_raw = dump_json(ctx)
    need(len(ctx_raw) <= MAX_JSON, "run context exceeds 1 MiB")
    root.mkdir()
    write_new(root / "manifest.json", raw)
    write_new(root / "manifest.sha256", (digest_bytes(raw) + "\n").encode("ascii"))
    write_new(root / "context.json", ctx_raw)
    if m["version"] >= 2:
        write_new(root / "context.sha256", (digest_bytes(ctx_raw) + "\n").encode("ascii"))
    (root / "attempts").mkdir()
    return digest_bytes(raw)


def load_run(root):
    safe_dir(root)
    manifest_path = root / "manifest.json"
    regular(manifest_path)
    regular(root / "manifest.sha256")
    with manifest_path.open("rb") as f:
        raw = f.read(MAX_JSON + 1)
    sha = digest_bytes(raw)
    need((root / "manifest.sha256").read_text(encoding="ascii").strip() == sha, "frozen manifest SHA-256 mismatch")
    manifest = validate_manifest(parse_bytes(raw))
    regular(root / "context.json")
    with (root / "context.json").open("rb") as f:
        ctx_raw = f.read(MAX_JSON + 1)
    ctx = parse_bytes(ctx_raw)
    ctx_sha = None
    if manifest["version"] == 1:
        need(keys(ctx, {"workdir"}), "invalid run context")
    else:
        ctx_sha = digest_bytes(ctx_raw)
        regular(root / "context.sha256")
        need((root / "context.sha256").read_text(encoding="ascii").strip() == ctx_sha, "frozen context SHA-256 mismatch")
        need(keys(ctx, {"workdir", "executables", "provenance"} | ({"target_provenance"} if manifest["version"] == 3 else set())
                  | ({"base"} if "policy" in manifest else set()))
             and isinstance(ctx["executables"], dict) and set(ctx["executables"]) == {j["argv"][0] for j in manifest["jobs"]}
             and all(keys(e, {"path", "sha256"}) and all(isinstance(v, str) for v in e.values()) for e in ctx["executables"].values())
             and isinstance(ctx["provenance"], dict) and set(ctx["provenance"]) == set(manifest["provenance"])
             and all(isinstance(v, str) for v in ctx["provenance"].values()), "invalid run context")
        need(manifest["version"] == 2 or valid_target(ctx["target_provenance"], ctx["provenance"]), "invalid target provenance")
        need("policy" not in manifest or (keys(ctx["base"], {"base_sha", "manifest_path"}) and repo_path(ctx["base"]["manifest_path"])
             and isinstance(ctx["base"]["base_sha"], str) and bool(GIT_SHA.fullmatch(ctx["base"]["base_sha"]))), "invalid base commit record")
    need(isinstance(ctx["workdir"], str), "invalid run context")
    safe_dir(root / "attempts")
    return manifest, sha, ctx, ctx_sha


def forbidden(log, patterns):
    """Return the first matching literal, or None."""
    needles = [p.encode("utf-8").lower() for p in patterns]
    width = max(map(len, needles))
    tail = b""
    with log.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            data = tail + chunk.lower()
            for pattern, needle in zip(patterns, needles):
                if needle in data:
                    return pattern
            tail = data[-(width - 1):] if width > 1 else b""
    return None


def bounded(text):
    """One printable ASCII line; reasons can contain text chosen by the child."""
    text = text[:MAX_REASON].encode("ascii", "backslashreplace").decode("ascii")
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)[:MAX_REASON]


def short(value):
    text = str(value)
    return text if len(text) <= 40 else f"{text[:20]}...({len(text)} characters)"


def non_regular(path):
    """Kind of a result that is not a plain file, without following it; None when it is one."""
    if linked(path):
        return "non-regular link"
    if path.is_file():
        return None
    return "non-regular directory" if path.is_dir() else "non-regular other"


def evidence_hashes(folder):
    hashes = {}
    for name in ARTIFACTS:
        path = folder / name
        if os.path.lexists(path):
            kind = non_regular(path) if name == "result.json" else None
            hashes[name] = kind or digest_file(path)
    return hashes


def check_record(j, metrics, record):
    """The adapter's record must agree with itself, the metrics and the manifest."""
    def id_list(value):
        return isinstance(value, list) and all(isinstance(n, str) for n in value) and value == sorted(set(value))

    need(keys(record, {"runner", "collected_node_ids", "executed_node_ids", "outcomes"}), "result tests has missing or unknown fields")
    need(record["runner"] == j["tests"]["runner"], "result tests runner does not match manifest")
    outcomes = record["outcomes"]
    need(keys(outcomes, set(OUTCOMES)) and all(id_list(v) for v in outcomes.values())
         and id_list(record["collected_node_ids"]) and id_list(record["executed_node_ids"]),
         "result tests must hold sorted unique ID lists for every outcome")
    listed = [n for names in outcomes.values() for n in names]
    need(len(set(listed)) == len(listed), "result tests gives one ID two outcomes")
    need(set(listed) <= set(record["collected_node_ids"]), "result tests has an outcome for an ID that was not collected")
    executed = sorted(n for k, names in outcomes.items() if k not in ("skipped", "deselected") for n in names)
    need(record["executed_node_ids"] == executed, "result tests executed IDs do not match the outcomes")
    need(metrics == {k: len(v) for k, v in outcomes.items()}, "result metrics do not match the tests outcomes")


def parity(tests, record, mode):
    """Every collected test must pass and every baseline ID must be collected; strict allows no other ID."""
    baseline, collected = set(tests["node_ids"]), record["collected_node_ids"]
    outcome = {n: k for k, names in record["outcomes"].items() for n in names}
    reasons = [f"{outcome.get(n, 'not executed')}: {n}" for n in collected if outcome.get(n) != "passed"]
    reasons += [f"not collected: {n}" for n in sorted(baseline - set(collected))]
    if mode == "strict":
        reasons += [f"unexpected, not in the baseline: {n}" for n in collected if n not in baseline]
    if len(reasons) > MAX_MISMATCHES:
        reasons[MAX_MISMATCHES:] = [f"{len(reasons) - MAX_MISMATCHES} more node ID mismatches"]
    return [bounded(r) for r in reasons]


def read_result(j, path):
    """Return the metrics and, for a job with tests, the node ID record."""
    need(os.path.lexists(path), "result.json is missing")
    kind = non_regular(path)
    need(not kind, f"result.json is a {kind}")
    result = read_json(path)
    if "tests" in j:
        need(keys(result, {"job_id", "seed", "metrics", "tests"}), "result must contain exactly job_id, seed, metrics and tests")
    else:
        need(keys(result, {"job_id", "seed", "metrics"}), "result must contain exactly job_id, seed and metrics")
    need(result["job_id"] == j["id"], "result job_id does not match manifest")
    need(type(result["seed"]) is int and result["seed"] == j["seed"], "result seed does not match manifest")
    metrics = result["metrics"]
    need(isinstance(metrics, dict), "result metrics must be an object")
    absent, extra = sorted(set(j["checks"]) - set(metrics)), sorted(set(metrics) - set(j["checks"]))
    need(not absent and not extra, f"result metrics differ from manifest: absent {json.dumps(absent[:3])}, unexpected {json.dumps(extra[:3])}")
    for metric, value in metrics.items():
        need(number(value), f"{metric}: metric must be a finite number")
    if "tests" in j:
        check_record(j, metrics, result["tests"])
    return metrics, result.get("tests")


def policy_mode(m):
    return m["policy"]["mode"] if "policy" in m else None


def assess(j, folder, exitcode, termination, legacy=False, mode=None):
    """Recompute a verdict. legacy keeps the v0.1.0 reason wording so its archives still verify.

    Reasons are compared on every report: never include text that varies by Python version or OS.
    """
    if termination != "exited":
        return "FAIL", {}, [termination]
    if exitcode != 0:
        return "FAIL", {}, [f"exit code {exitcode}"]
    patterns = [REQUIRED_LOG_REJECT, *j.get("reject_log_literals", [])]
    for name in ARTIFACTS[:2]:
        literal = forbidden(folder / name, patterns)
        if literal is not None:
            return "FAIL", {}, ["rejected log literal detected" if legacy
                                else bounded(f"rejected log literal in {name}: {json.dumps(literal)}")]
    try:
        metrics, record = read_result(j, folder / "result.json")
    except (GateError, OSError) as err:
        if legacy:
            return "FAIL", {}, ["missing, malformed or mismatched structured result"]
        return "FAIL", {}, [bounded(str(err)) if isinstance(err, GateError) else "result.json is unreadable"]
    show = str if legacy else short
    errors = []
    for metric, bounds in j["checks"].items():
        value = metrics[metric]
        if "min" in bounds and value < bounds["min"]:
            errors.append(f"{metric}: {show(value)} below min {show(bounds['min'])}")
        if "max" in bounds and value > bounds["max"]:
            errors.append(f"{metric}: {show(value)} above max {show(bounds['max'])}")
    if "tests" in j:
        errors += parity(j["tests"], record, mode)
    return ("FAIL" if errors else "PASS"), metrics, errors


def attempt_rows(j, folder, manifest_sha, ctx_sha, pair, mode):
    if not folder.exists():
        return []
    safe_dir(folder)
    dirs = sorted(folder.iterdir(), key=lambda p: p.name)
    rows = []
    for index, p in enumerate(dirs, 1):
        need(p.name == f"{index:06d}", f"{j['id']}: missing/unexpected attempt directory")
        safe_dir(p)
        allowed = {*ARTIFACTS, "completion.json", "completion.partial"}
        # A non-regular result.json is retained evidence of a FAIL; assess never follows it.
        need(all(f.name in allowed and (f.name == "result.json" or (f.is_file() and not linked(f))) for f in p.iterdir()), f"{j['id']}: unexpected or linked evidence file")
        if not (p / "completion.json").exists():
            rows.append({"attempt": index, "status": "PENDING", "metrics": {}, "reasons": ["interrupted or incomplete attempt"], "evidence": p.name})
            continue
        need(not (p / "completion.partial").exists(), f"{j['id']}: incomplete completion write")
        c = read_json(p / "completion.json")
        required = {"manifest_sha256", "job_id", "seed", "returncode", "termination", "elapsed_seconds", "hashes", "status", "metrics", "reasons"}
        legacy = ctx_sha is None and keys(c, required)
        need(legacy or keys(c, required | {"completion_version", "context_sha256"} | set(pair)), f"{j['id']}: invalid completion fields")
        need(legacy or (type(c["completion_version"]) is int and c["completion_version"] == (3 if pair else 2) and c["context_sha256"] == ctx_sha),
             f"{j['id']}: completion belongs to a different build context")
        need(all(c[k] == v for k, v in pair.items()), f"{j['id']}: completion belongs to a different policy or target")
        drift = {"build_drift"} | ({"target_drift"} if pair else set()) | ({"policy_drift"} if pair.get("base_sha") else set())
        need(c["manifest_sha256"] == manifest_sha and c["job_id"] == j["id"] and type(c["seed"]) is int and c["seed"] == j["seed"], f"{j['id']}: completion identity mismatch")
        need((type(c["returncode"]) is int and c["termination"] in {"exited"} | drift)
             or (c["returncode"] is None and c["termination"] in {"timeout", "spawn_error"} | drift), f"{j['id']}: invalid termination record")
        need(number(c["elapsed_seconds"]) and c["elapsed_seconds"] >= 0, f"{j['id']}: invalid duration")
        actual = evidence_hashes(p)
        need(set(ARTIFACTS[:2]) <= set(actual) and c["hashes"] == actual, f"{j['id']}: missing or modified evidence")
        verdict, metrics, errors = assess(j, p, c["returncode"], c["termination"], legacy, mode)
        need(c["status"] == verdict and c["metrics"] == metrics and c["reasons"] == errors, f"{j['id']}: stored assessment differs from evidence")
        rows.append({"attempt": index, "status": verdict, "metrics": metrics,
                     "reasons": errors, "evidence": p.name, "hashes": actual,
                     "returncode": c["returncode"], "elapsed_seconds": c["elapsed_seconds"]})
        if "tests" in j and metrics:  # metrics exist only when the record is valid
            rows[-1]["tests"] = read_result(j, p / "result.json")[1]
    return rows


def report(root, live=False, base_sha=None):
    """Verify stored evidence only. live is set by run, which has just rechecked the pinned files."""
    m, sha, ctx, ctx_sha = load_run(root)
    check_gate(ctx, base_sha)
    expected = {j["id"] for j in m["jobs"]}
    for p in (root / "attempts").iterdir():
        need(p.name in expected, f"unexpected job evidence: {p.name}")
        safe_dir(p)
    jobs = []
    counts = {"PASS": 0, "FAIL": 0, "PENDING": 0}
    for j in m["jobs"]:
        rows = attempt_rows(j, root / "attempts" / j["id"], sha, ctx_sha, receipt_pair(ctx, sha), policy_mode(m))
        status = rows[-1]["status"] if rows else "PENDING"
        counts[status] += 1
        jobs.append({"id": j["id"], "seed": j["seed"], "status": status, "checks": j["checks"], "attempts": rows})
    overall = "FAIL" if counts["FAIL"] else "PENDING" if counts["PENDING"] else "PASS"
    pinned = m["version"] >= 2
    target = {"target_provenance": ctx["target_provenance"], "base_sha": receipt_pair(ctx, sha)["base_sha"]} if m["version"] == 3 else {}
    dirty = bool(target) and ctx["target_provenance"]["dirty"]
    build = {"build_id": m["build_id"], "context_sha256": ctx_sha, "provenance": ctx["provenance"],
             "executables": {j["id"]: ctx["executables"][j["argv"][0]] for j in m["jobs"]}} if pinned else None
    return {"tool_version": VERSION, "manifest_sha256": sha, "expected_jobs": len(jobs),
            "provenance_status": "PINNED" if pinned else "UNPINNED", "authoritative": pinned and not dirty, **target,
            "live_recheck": "performed" if live and pinned else "not performed", "build": build,
            "overall": overall, "counts": counts, "jobs": jobs}


@contextmanager
def lock(root):
    safe_dir(root)
    p = root / ".run.lock"
    try:
        p.mkdir()
    except FileExistsError:
        raise GateError("run already locked; see recovery instructions") from None
    try:
        yield
    finally:
        p.rmdir()


class WindowsJob:
    """Job object holding one child and everything it spawns, so a timeout stops only those."""

    def __init__(self):
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        self.k.CreateJobObjectW.restype = wintypes.HANDLE
        self.k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        self.k.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        self.k.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
        self.k.CloseHandle.argtypes = [wintypes.HANDLE]
        self.handle = self.k.CreateJobObjectW(None, None)
        self.check(self.handle)

    def check(self, ok):
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())

    def adopt(self, p):
        """p was created suspended, so it cannot spawn anything before it joins the job."""
        handle = int(p._handle)
        self.check(self.k.AssignProcessToJobObject(self.handle, handle))
        resume = ctypes.WinDLL("ntdll").NtResumeProcess
        resume.argtypes = [wintypes.HANDLE]
        resume.restype = ctypes.c_long
        if resume(handle) != 0:
            raise OSError("cannot resume child process")

    def stop(self):
        self.check(self.k.TerminateJobObject(self.handle, 1))
        deadline = time.monotonic() + 10
        info = ctypes.create_string_buffer(48)  # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION
        while True:
            self.check(self.k.QueryInformationJobObject(self.handle, 1, info, 48, None))
            if struct.unpack("<4q4I", info.raw)[6] == 0:  # ActiveProcesses
                return
            need(time.monotonic() < deadline, "timed-out process tree did not stop")
            time.sleep(0.02)

    def close(self):
        self.k.CloseHandle(self.handle)


def run_child(argv, timeout, **options):
    """Return the exit code. On timeout or interruption stop the child's own process tree, then re-raise."""
    job = WindowsJob() if os.name == "nt" else None
    try:
        if job:
            options["creationflags"] = 0x4  # CREATE_SUSPENDED
        else:
            options["start_new_session"] = True
        p = subprocess.Popen(argv, **options)
        try:
            if job:
                job.adopt(p)
            return p.wait(timeout)
        except BaseException:
            if not job:
                with suppress(ProcessLookupError):
                    os.killpg(p.pid, signal.SIGKILL)
            p.kill()
            p.wait()
            if job:
                job.stop()
            raise
    finally:
        if job:
            job.close()


def child_env(m):
    if m["version"] == 1:
        return os.environ.copy()
    names = ENV_ALLOW | set(m.get("env_passthrough", []))
    if os.name == "nt":  # os.environ keys are upper case there
        names = {n.upper() for n in names}
    return {k: v for k, v in os.environ.items() if k in names}


def execute_job(j, root, sha, ctx, ctx_sha, env, index, mode):
    """Record one attempt; return its verdict and any build drift found after it."""
    cwd = Path(ctx["workdir"])
    argv = j["argv"]
    if ctx_sha is not None:
        adapter = ["-B", str(ADAPTER), j["tests"]["runner"]] if "tests" in j else []
        argv = [ctx["executables"][argv[0]]["path"], *adapter, *argv[1:]]
    job_dir = root / "attempts" / j["id"]
    job_dir.mkdir(exist_ok=True)
    safe_dir(job_dir)
    folder = job_dir / f"{index:06d}"
    folder.mkdir()
    env = {**env, "PASSPACT_JOB_ID": j["id"], "PASSPACT_SEED": str(j["seed"]),
           "PASSPACT_RESULT": str((folder / "result.json").resolve())}
    start = time.monotonic()
    exitcode = None
    termination = "exited"
    with (folder / "stdout.log").open("xb") as stdout, (folder / "stderr.log").open("xb") as stderr:
        try:
            exitcode = run_child(argv, j.get("timeout_seconds", 60), cwd=cwd, env=env, shell=False,
                                 stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
        except subprocess.TimeoutExpired:
            termination = "timeout"
        except OSError:
            termination = "spawn_error"
    for check in (build_drift, target_drift, policy_drift):
        changed = check(ctx, cwd)
        if changed:
            termination = check.__name__
            break
    hashes = evidence_hashes(folder)
    verdict, metrics, errors = assess(j, folder, exitcode, termination, mode=mode)
    pair = receipt_pair(ctx, sha)
    completion = {"completion_version": 3 if pair else 2, "context_sha256": ctx_sha, **pair,
                  "manifest_sha256": sha, "job_id": j["id"], "seed": j["seed"],
                  "returncode": exitcode, "termination": termination,
                  "elapsed_seconds": round(time.monotonic() - start, 6), "hashes": hashes,
                  "status": verdict, "metrics": metrics, "reasons": errors}
    partial = folder / "completion.partial"
    write_new(partial, dump_json(completion))
    partial.rename(folder / "completion.json")
    return verdict, changed


def run(root, require_clean=False, base_sha=None):
    with lock(root):
        m, sha, ctx, ctx_sha = load_run(root)
        check_gate(ctx, base_sha)
        need(not require_clean or m["version"] == 3, "--require-clean-target needs a version 3 manifest")
        cwd = Path(ctx["workdir"])
        need(cwd.is_absolute() and cwd.is_dir(), "frozen working directory is missing")
        check_build(ctx, cwd)
        check_frozen(ctx, cwd, sha)
        if m["version"] == 3 and (require_clean or os.environ.get("CI", "").lower() not in {"", "0", "false"}):
            need(not ctx["target_provenance"]["dirty"], "a clean Git target is required by --require-clean-target or CI")
        env = child_env(m)
        state = report(root)
        for j, previous in zip(m["jobs"], state["jobs"]):
            if previous["status"] == "PASS":
                print(f"{j['id']}: SKIP (verified PASS)", file=sys.stderr)
                continue
            check_build(ctx, cwd)
            verdict, changed = execute_job(j, root, sha, ctx, ctx_sha, env, len(previous["attempts"]) + 1, policy_mode(m))
            print(f"{j['id']}: {verdict}", file=sys.stderr)
            need(not changed, changed)
        check_build(ctx, cwd)
        return report(root, live=True)


def public_name(path):
    """ASCII label for shareable output: absolute paths shrink to their file name."""
    absolute = PureWindowsPath(path).is_absolute() or PurePosixPath(path).is_absolute()
    return json.dumps(PureWindowsPath(path).name if absolute else path)


def markdown(r):
    """ASCII only, so any console or redirect encoding preserves it."""
    build = r["build"]
    target = r.get("target_provenance")
    dirty = " - git_dirty, non-authoritative, not release acceptance" if target and target["dirty"] else ""
    text = ["# PassPact verification", "", f"**Overall:** {r['overall']}",
            f"**Provenance:** PINNED{dirty}" if build else "**Provenance:** UNPINNED - non-authoritative, not release acceptance",
            f"**Live build recheck:** {r['live_recheck']}",
            f"**Manifest SHA-256:** {r['manifest_sha256']}",
            f"**Expected jobs:** {r['expected_jobs']}",
            f"**Counts:** PASS {r['counts']['PASS']}, FAIL {r['counts']['FAIL']}, PENDING {r['counts']['PENDING']}"]
    if build:
        text.extend(["", "## Build", f"- Build ID: {build['build_id']}", f"- Context SHA-256: {build['context_sha256']}"])
        text.extend(f"- Provenance {public_name(name)}: {sha}" for name, sha in build["provenance"].items())
    if target:
        text.extend(["", "## Git target", f"- base_sha: {r['base_sha'] or 'none, policy is not anchored'}", *(f"- {name}: {value}" for name, value in sorted(target.items()))])
    text.extend(["", "| Job | Seed | Latest status | Attempts |", "|---|---:|---|---:|"])
    for j in r["jobs"]:
        text.append(f"| {j['id']} | {j['seed']} | {j['status']} | {len(j['attempts'])} |")
    for j in r["jobs"]:
        text.extend(["", f"## {j['id']} (seed {j['seed']})",
                     "Declared bounds: " + json.dumps(j["checks"], sort_keys=True)])
        if build:
            exe = build["executables"][j["id"]]
            text.append(f"- Executable {public_name(exe['path'])}: {exe['sha256']}")
        for item in j["attempts"]:
            text.extend([f"- Attempt {item['attempt']}: {item['status']} - evidence: attempts/{j['id']}/{item['evidence']}",
                         f"  - Metrics: {json.dumps(item['metrics'], sort_keys=True)}",
                         f"  - Reasons: {', '.join(item['reasons']) or 'none'}"])
            for name, sha in item.get("hashes", {}).items():
                text.append(f"  - {name}: {sha}")
    return "\n".join(text) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init", help="freeze an explicit manifest in a new run directory")
    p.add_argument("manifest", type=Path)
    p.add_argument("run_directory", type=Path)
    p.add_argument("--base-sha", help="trusted base commit holding the manifest policy (version 3)")
    for name in ("run", "report"):
        p = sub.add_parser(name, help="execute pending/failed jobs" if name == "run" else "verify all evidence and report")
        p.add_argument("run_directory", type=Path)
        p.add_argument("--format", choices=("json", "markdown"), default="json")
        p.add_argument("--base-sha", help="release gate: exit 2 unless frozen with this base commit and a clean target")
        if name == "run":
            p.add_argument("--require-clean-target", action="store_true",
                           help="exit 2 before any job unless the frozen Git target is clean (version 3; implied when CI is set)")
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            print(init(args.manifest, args.run_directory.absolute(), args.base_sha))
            return 0
        root = args.run_directory.absolute()
        if args.command == "report":
            need(not (root / ".run.lock").exists(), "run currently locked; report after it finishes")
        r = run(root, args.require_clean_target, args.base_sha) if args.command == "run" else report(root, base_sha=args.base_sha)
        if not r["authoritative"]:
            cause = "dirty Git target" if r["build"] else "UNPINNED version 1 manifest"
            print(f"PassPact: WARNING: {cause}; result is non-authoritative", file=sys.stderr)
        print(markdown(r) if args.format == "markdown" else json.dumps(r, indent=2, sort_keys=True))
        return 0 if r["overall"] == "PASS" else 1
    except ContractFailure as err:  # only from init: run records it as policy drift
        print(f"PassPact: {err}", file=sys.stderr)
        print(json.dumps(err.result, indent=2, sort_keys=True))
        return 1
    except (GateError, OSError, UnicodeError, ValueError, RecursionError) as err:
        print(f"PassPact: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
