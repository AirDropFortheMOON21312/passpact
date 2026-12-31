"""Static test contract: compare protected Python files by canonical AST. Never imports or runs the target."""
import ast
import warnings

MODULE = "<module>"
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
DEFS = (*FUNCTIONS, ast.ClassDef)
IMPORTABLE = (".py", ".pyw", ".pyc", ".pyd", ".so")
SKIPS = {"skip", "skipif", "skipunless", "skiptest", "xfail", "expectedfailure", "importorskip"}
# Assertions that check nothing unless they get a callable or are used in a with statement.
CONTEXT = {"raises", "warns", "assertRaises", "assertWarns", "assertLogs", "assertNoLogs"}
ONE_ARGUMENT = {"assertTrue", "assertFalse", "assertIsNone", "assertIsNotNone"}


def module_key(name):
    """Import location of a repository path ("a/b" for a/b.py and a/b/__init__.py), or None if Python never imports it."""
    folder, _, file = name.casefold().rpartition("/")
    cached = file.endswith(".pyc") and folder.rpartition("/")[2] == "__pycache__"
    if cached or not file.endswith(IMPORTABLE):
        return None
    stem = file.split(".")[0]
    return folder if stem == "__init__" else f"{folder}/{stem}".lstrip("/")


def parse(raw):
    """AST without docstrings; positions are left out later, by ast.dump."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(raw)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, *DEFS)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                del node.body[0]
    return tree


def dotted(node):
    """"pytest.mark.skip" for such an expression; "?" replaces a root that is not a plain name."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    parts.append(node.id if isinstance(node, ast.Name) else "?")
    return ".".join(reversed(parts))


def skips(nodes):
    found = set()
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, (ast.Name, ast.Attribute)):
                name = dotted(node)
                last = name.rpartition(".")[2].casefold()
                if last in SKIPS and (last == "skiptest" or "." not in name or name.split(".")[0] in {"pytest", "unittest", "self"}):
                    found.add(name)
    return found


def variable(node):
    return any(isinstance(n, (ast.Name, ast.Attribute, ast.Call)) for n in ast.walk(node))


def assertion(node):
    """None if node is no assertion, False if it is trivial (constant), otherwise True."""
    if isinstance(node, ast.Assert):
        # A non-empty display such as (value, "message") is always true.
        return variable(node.test) and not isinstance(node.test, (ast.Tuple, ast.List, ast.Set, ast.Dict))
    if isinstance(node, ast.Call):
        name = dotted(node.func)
        last = name.rpartition(".")[2]
        if name in ("pytest.raises", "pytest.warns"):
            return True
        if "." in name and last.startswith("assert"):
            checked = node.args[:1 if last in ONE_ARGUMENT else 2] or [k.value for k in node.keywords]
            return any(variable(a) for a in checked)
    return None


def empty(function):
    return all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant)) for s in function.body)


def own(node):
    """Walk node without entering nested functions, lambdas or classes."""
    if not isinstance(node, (*DEFS, ast.Lambda)):
        yield node
        for child in ast.iter_child_nodes(node):
            yield from own(child)


def direct(statement):
    """Assertions that this statement of a new test always reaches."""
    if isinstance(statement, ast.Assert):
        yield statement
    elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
        call = statement.value
        name = dotted(call.func)
        unused = name.rpartition(".")[2] in CONTEXT and len(call.args) < 2
        if not unused and name.startswith(("self.assert", "pytest.")):
            yield call
    elif isinstance(statement, ast.With):
        calls = [i.context_expr for i in statement.items if isinstance(i.context_expr, ast.Call)]
        yield from (c for c in calls if dotted(c.func).startswith(("self.assert", "pytest.")))
        if all(dotted(c.func) == "self.subTest" for c in calls) and len(calls) == len(statement.items):
            for child in statement.body:
                yield from direct(child)


def check_test(function):
    """Why a new test is not acceptable, or None."""
    for decorator in function.decorator_list:
        name = dotted(getattr(decorator, "func", decorator))
        if name != "pytest.mark.parametrize":
            return f"decorator is not allowed on a new test: {name}"
    found = skips([function])
    if found:
        return f"skip or xfail in a new test: {', '.join(sorted(found))}"
    if empty(function):
        return "empty body"
    if any(isinstance(n, (ast.Yield, ast.YieldFrom)) for s in function.body for n in own(s)):
        return "a generator function is never run as a test"
    trivial = False
    for statement in function.body:
        for candidate in direct(statement):
            result = assertion(candidate)
            if result:
                return None
            trivial = trivial or result is False
        if isinstance(statement, ast.Raise) or any(isinstance(n, ast.Return) for n in own(statement)):
            break
    return "trivial assertion" if trivial else "no direct, reachable assertion"


def bound(scope):
    """Names a module or class body uses or defines, without the names of methods inside its classes."""
    names = set()
    for node in ast.walk(scope):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.alias):
            names.add(node.asname or node.name.split(".")[0])
    for item in scope.body:
        names |= {n.name for n in ([item] if isinstance(item, DEFS) else ast.walk(item)) if isinstance(n, DEFS)}
    return names


def plain(node):
    """No inherited test that a new method could silently override."""
    return not node.keywords and all(dotted(b) in {"unittest.TestCase", "TestCase", "object"} for b in node.bases)


def take(body, taken, prefix=""):
    """Split off allowed new tests: return the other statements and the violations in the new tests."""
    kept, found = [], []
    for node in body:
        # After a star import any name may already be a test.
        new = isinstance(node, DEFS) and node.name not in taken and "*" not in taken
        if new and isinstance(node, ast.FunctionDef) and node.name.startswith("test"):
            problem = check_test(node)
            if problem:
                found.append((prefix + node.name, problem))
        elif (new and not prefix and isinstance(node, ast.ClassDef) and not node.decorator_list and plain(node)
              and (node.name.startswith("Test") or any(dotted(b).endswith("TestCase") for b in node.bases))):
            rest, inner = take(node.body, set(), node.name + ".")
            found += inner
            if rest or not node.body:
                found.append((node.name, "a new test class may hold only test methods, and at least one"))
        else:
            kept.append(node)
            continue
        taken.add(node.name)
    return kept, found


def take_new_tests(before, after):
    """Remove new tests from after, so that the rest must equal before."""
    after.body, found = take(after.body, bound(before))
    classes = {n.name: n for n in before.body if isinstance(n, ast.ClassDef)}
    for node in after.body:
        if isinstance(node, ast.ClassDef) and node.name in classes and plain(node):
            node.body, inner = take(node.body, bound(classes[node.name]), node.name + ".")
            found += inner
    return found


def symbols(tree):
    """Map "name", "Class", "Class.name" and "<module>" to (canonical text, node) pairs."""
    table = {}

    def add(symbol, node):
        table.setdefault(symbol, []).append((ast.dump(node), node))

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            body = node.body
            node.body = [n for n in body if not isinstance(n, FUNCTIONS)]
            add(node.name, node)
            node.body = body
            for method in body:
                if isinstance(method, FUNCTIONS):
                    add(f"{node.name}.{method.name}", method)
        else:
            add(node.name if isinstance(node, FUNCTIONS) else MODULE, node)
    return table


def describe(old, new):
    """Reason for a changed definition; the hints only help the reader, any change is a violation."""
    def count(nodes, test):
        return sum(1 for root in nodes for n in ast.walk(root) if test(n))

    hints = ["changed"]
    added = skips(new) - skips(old)
    if added:
        hints.append(f"added skip or xfail: {', '.join(sorted(added))}")
    for text, test in (("empty body", lambda n: isinstance(n, FUNCTIONS) and empty(n)),
                       ("added return", lambda n: isinstance(n, ast.Return)),
                       ("trivial assertion", lambda n: assertion(n) is False)):
        if count(new, test) > count(old, test):
            hints.append(text)
    if count(new, assertion) < count(old, assertion):
        hints.append("fewer real assertions")
    return "; ".join(hints)


def differences(before, after):
    if ast.dump(before) == ast.dump(after):
        return []
    old, new = symbols(before), symbols(after)
    found = []
    for symbol, entries in old.items():
        now = new.get(symbol, [])
        if [text for text, _ in now] == [text for text, _ in entries]:
            continue
        if not now:
            reason = "missing"
        elif len(now) > len(entries) and symbol != MODULE:
            reason = "duplicate definition"
        else:
            reason = describe([n for _, n in entries], [n for _, n in now])
        found.append((symbol, reason))
    found += [(symbol, "not in the base commit and not an allowed new test") for symbol in new if symbol not in old]
    return found or [(MODULE, "definitions were reordered")]


def check_file(name, old, new, additive):
    """Return (symbol, reason) violations for one protected file. None as content means that the file does not exist."""
    found = []
    file = name.casefold().rpartition("/")[2]
    if new is None:
        found.append((MODULE, "missing file"))
    elif old is None:
        if not additive:
            found.append((MODULE, "new file needs additive mode"))
        elif not (file.endswith("_test.py") or (file.startswith("test_") and file.endswith(".py"))):
            found.append((MODULE, "only test_*.py and *_test.py files may be added"))
        if not file.endswith(".py"):
            return found
    trees = []
    for label, raw in (("base", old), ("current", new)):
        try:
            trees.append(parse(raw or b""))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return [*found, (MODULE, f"syntax error in the {label} file")]
    before, after = trees
    if additive and new is not None:
        if old is None:
            after.body = [n for n in after.body if not isinstance(n, (ast.Import, ast.ImportFrom))]
            if not after.body:
                found.append((MODULE, "new test file has no test"))
        found += take_new_tests(before, after)
    return found + differences(before, after)
