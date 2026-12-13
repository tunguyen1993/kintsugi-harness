"""Static assertion comparison. Never import, run, or evaluate the reviewed source."""

from __future__ import annotations

import ast
import copy
import re
from collections import Counter, defaultdict, deque
from pathlib import PurePosixPath
from typing import NamedTuple, Optional

from .review_io import detect_test_language

SCOPE = "Scope: Static AST diff only (Python unittest/pytest) · Tests not executed by Kintsugi"

_SEQUENCES = (ast.List, ast.Tuple)
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_SKIPS = {"skip", "skipTest", "skipif", "skipIf", "skipUnless", "only", "focus"}
_COMPARISONS = {ast.Eq: "", ast.NotEq: "!= ", ast.Is: "is ", ast.IsNot: "is not ", ast.In: "in ", ast.NotIn: "not in "}
_METHODS = {"assertEqual": "", "assertNotEqual": "!= ", "assertIs": "is ", "assertIn": "in "}
_UNARY = {"assertTrue": "truthy", "assertFalse": "falsy"}


class _Check(NamedTuple):
    subject: str
    expected: str
    line: int
    case: str


def _name(node):
    if isinstance(node, ast.Call):
        node = node.func
    return getattr(node, "attr", getattr(node, "id", ""))


def _test_class(node):
    return any(_name(base) in ("TestCase", "IsolatedAsyncioTestCase") for base in node.bases)


def _literal(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        return isinstance(node.operand, ast.Constant)
    if isinstance(node, (*_SEQUENCES, ast.Set)):
        return all(_literal(item) for item in node.elts)
    if isinstance(node, ast.Dict):
        return all(_literal(item) for item in node.keys + node.values)
    return False


class _Bind(ast.NodeTransformer):
    def __init__(self, bindings):
        self.bindings = bindings

    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load):
            return self.bindings.get(node.id, node)
        return node


def _parametrize(call):
    options = {kw.arg: kw.value for kw in call.keywords}
    names = call.args[0] if call.args else options.get("argnames")
    cases = call.args[1] if len(call.args) > 1 else options.get("argvalues")
    indirect = options.get("indirect")
    if indirect and not (isinstance(indirect, ast.Constant) and indirect.value is False):
        return None, None
    if isinstance(names, ast.Constant) and isinstance(names.value, str):
        keys = [part.strip() for part in names.value.split(",") if part.strip()]
        if len(keys) == 1:
            return keys[0], cases
    elif isinstance(names, _SEQUENCES) and all(isinstance(x, ast.Constant) and isinstance(x.value, str) for x in names.elts):
        keys = [x.value for x in names.elts]
    else:
        return None, None
    return keys, cases


class _Suite(ast.NodeVisitor):
    def __init__(self, tree):
        self.checks = []
        self.cases = {}
        self.markers = defaultdict(list)
        self.dynamic = defaultdict(dict)
        self.calls = set()
        self.case = self.cls = ""
        self.unittest = False
        self.bindings = {}
        self.budget = 4096  # Bound Cartesian products of nested loops and stacked decorators.
        self.visit(tree)

    def _bound(self, node):
        if not self.bindings:
            return node
        return _Bind(self.bindings).visit(copy.deepcopy(node))

    def _record(self, node, subject, expected, tautology=False):
        if tautology:
            self.markers["TAUTOLOGY_ADDED"].append((self.case, node.lineno))
        else:
            self.checks.append(_Check(subject, expected, node.lineno, self.case))

    def _binary(self, node, left, op, right):
        if _literal(left) and not _literal(right):
            left, right = right, left
            # The collection is the subject when a test looks for a literal in it.
            if op in ("in ", "not in "):
                op = "contains " if op == "in " else "excludes "
        lhs, rhs = ast.unparse(left), ast.unparse(right)
        self._record(node, lhs, op + rhs, op == "" and _literal(left) and lhs == rhs)

    def _truth(self, node, expr, expected):
        taut = isinstance(expr, ast.Constant) and bool(expr.value) == (expected == "truthy")
        self._record(node, ast.unparse(expr), expected, taut)

    def visit_Assert(self, node):
        expr = self._bound(node.test)
        if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and type(expr.ops[0]) in _COMPARISONS:
            self._binary(node, expr.left, _COMPARISONS[type(expr.ops[0])], expr.comparators[0])
        elif isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            self._truth(node, expr.operand, "falsy")
        else:
            self._truth(node, expr, "truthy")

    def visit_Expr(self, node):
        value = node.value.value if isinstance(node.value, ast.Await) else node.value
        if not isinstance(value, ast.Call):
            return
        call = self._bound(value)
        name, args = _name(call), call.args
        if name in _SKIPS:
            self.markers["SKIP_ADDED"].append((self.case, node.lineno))
        elif name in _METHODS and len(args) >= 2:
            self._binary(node, args[0], _METHODS[name], args[1])
        elif name == "assertIsNone" and args:
            self._binary(node, args[0], "is ", ast.Constant(None))
        elif name in _UNARY and args:
            self._truth(node, args[0], _UNARY[name])
        elif name in ("assertRaises", "raises") and args:
            action = ast.Call(args[1], args[2:], call.keywords) if len(args) > 1 else call
            self._record(node, ast.unparse(action), "raises " + ast.unparse(args[0]))
        else:
            self.calls.add((self.case, ast.unparse(call)))

    visit_Return = visit_Expr

    def visit_With(self, node):
        for item in node.items:
            call = item.context_expr
            if isinstance(call, ast.Call) and _name(call) in ("assertRaises", "raises") and call.args:
                action = "; ".join(ast.unparse(self._bound(stmt)) for stmt in node.body)
                expected = ast.unparse(self._bound(call.args[0]))
                for kw in call.keywords:
                    if kw.arg == "match":
                        expected += " match=" + ast.unparse(self._bound(kw.value))
                self._record(node, action, "raises " + expected)
        self._body(node.body)

    def _body(self, body):
        for stmt in body:
            self.visit(stmt)

    def _expand(self, node, keys, cases, visit_body):
        if keys and isinstance(cases, _SEQUENCES) and len(cases.elts) * len(node.body) <= self.budget:
            rows = []
            for item in cases.elts:
                if not _literal(item):
                    break
                if isinstance(keys, str):
                    rows.append({keys: item})
                elif isinstance(item, _SEQUENCES) and len(keys) == len(item.elts):
                    rows.append(dict(zip(keys, item.elts)))
                else:
                    break
            else:
                self.budget -= len(rows) * len(node.body)
                saved = self.bindings
                for row in rows:
                    self.bindings = {**saved, **row}
                    visit_body()
                self.bindings = saved
                return
        self._uncertain(node)

    def _uncertain(self, node):
        self.dynamic[self.case][ast.unparse(node)] = node.lineno

    def visit_If(self, node):
        if self.bindings:
            self._uncertain(node)
        self.generic_visit(node)

    def visit_For(self, node):
        keys = None
        if isinstance(node.target, ast.Name):
            keys = node.target.id
        elif isinstance(node.target, _SEQUENCES) and all(isinstance(x, ast.Name) for x in node.target.elts):
            keys = [x.id for x in node.target.elts]
        self._expand(node, keys, self._bound(node.iter), lambda: self._body(node.body))
        self._body(node.orelse)

    def _decorators(self, node):
        for dec in node.decorator_list:
            if _name(dec) in _SKIPS:
                self.markers["SKIP_ADDED"].append((self.case, dec.lineno))

    def visit_ClassDef(self, node):
        previous = self.cls, self.unittest
        self.cls += node.name + "."
        self.unittest = _test_class(node)
        self._decorators(node)
        self._body(node.body)
        self.cls, self.unittest = previous

    def visit_FunctionDef(self, node):
        test_method = self.unittest and (node.name.startswith("test") or node.name == "runTest")
        if self.case or not (node.name == "test" or node.name.startswith("test_") or test_method):
            return
        self.case = self.cls + node.name
        self.cases[self.case] = node.lineno
        self._decorators(node)
        params = [dec for dec in node.decorator_list if isinstance(dec, ast.Call) and _name(dec) == "parametrize"]

        def expand(i):
            if i == len(params):
                self._body(node.body)
            else:
                keys, cases = _parametrize(params[i])
                self._expand(node, keys, cases, lambda: expand(i + 1))

        expand(0)
        self.case = ""

    visit_AsyncFunctionDef = visit_FunctionDef


def _diff(old, new, report):
    shared = old.cases.keys() & new.cases.keys()
    for kind, markers in new.markers.items():
        counts = Counter(case if case in shared else "" for case, _ in old.markers[kind])
        for case, line in markers:
            key = case if case in shared else ""
            if not counts[key]:
                report(kind, line)
            else:
                counts[key] -= 1

    # Match identical observations first, including repeated checks on the same subject.
    available = defaultdict(deque)
    for check in new.checks:
        available[check.subject, check.expected].append(check)
    unmatched = []
    for check in old.checks:
        matches = available[check.subject, check.expected]
        if matches:
            matches.popleft()
        else:
            unmatched.append(check)
    replacements = defaultdict(deque)
    for matches in available.values():
        for check in matches:
            replacements[check.subject].append(check)

    removed = []
    for check in unmatched:
        candidates = replacements[check.subject]
        if candidates:
            after = candidates.popleft()
            report("EXPECTATION_CHANGED", after.line, check.subject, check.expected, after.expected)
        else:
            removed.append(check)

    missing = old.cases.keys() - new.cases.keys()
    lost = {c.case for c in removed}
    uncertain = {}
    for case in sorted(new.dynamic.keys() | old.dynamic.keys()):
        previous, current = old.dynamic[case], new.dynamic[case]
        if previous.keys() != current.keys():
            uncertain[case] = ("DYNAMIC_CASES", min((current or previous).values()))
    for case, _ in sorted(new.calls - old.calls):
        if case in lost or (case not in old.cases and missing & lost):
            uncertain.setdefault(case, ("HELPER_MOVE", new.cases.get(case, 1)))
    for kind, line in uncertain.values():
        report(kind, line)

    if len(old.cases) > len(new.cases):
        preserved = {c.case for c in old.checks} - lost
        for case in sorted(missing):
            if new.cases and (case in preserved or uncertain):
                continue
            report("TEST_CASE_DELETED", old.cases[case])
    for check in removed:
        if check.case in uncertain or (check.case in missing and uncertain):
            continue
        report("REMOVED_CHECK", check.line, check.subject, check.expected)


def _contains_tests(tree):
    for node in ast.walk(tree):
        if isinstance(node, _FUNCTIONS) and node.name.startswith("test_"):
            return True
        if isinstance(node, ast.ClassDef) and _test_class(node):
            return True
    return False


def compare_tests(path: str, old_source: Optional[str], new_source: Optional[str], *, show_snippets: bool = False) -> dict:
    """Compare two versions of one path. None denotes a missing side of the diff."""
    findings = []

    def report(kind, line, subject="", before="", after=""):
        item = {"kind": kind, "path": path, "line": line}
        if show_snippets and subject:
            item.update(subject=subject, before=before)
            if after:
                item["after"] = after
        findings.append(item)

    def result(verdict):
        return {"verdict": verdict, "findings": findings, "tests_changed": verdict != "NO_TEST_CHANGES"}

    sources = old_source or "", new_source or ""
    file = PurePosixPath(path)
    named = any(detect_test_language(path, src) for src in sources)
    if file.suffix.lower() != ".py":
        test_dir = {"test", "tests", "__tests__", "spec"} & set(file.parts[:-1])
        code = file.suffix.lower() in {
            ".c", ".cc", ".cpp", ".cs", ".go", ".java", ".js", ".jsx", ".kt", ".php", ".rb", ".rs",
            ".scala", ".sh", ".sol", ".swift", ".ts", ".tsx", ".vue",
        }
        test_name = re.search(r"^test_|^Test[A-Z]|[_.](?:test|spec)$|Tests?$|Spec$", file.stem)
        if named or (code and (test_dir or test_name)):
            report("UNSUPPORTED_LANGUAGE", 1)
            return result("NEEDS_REVIEW_INCONCLUSIVE")
        return result("NO_TEST_CHANGES")
    if not named and not any("test_" in src or "TestCase" in src for src in sources):
        return result("NO_TEST_CHANGES")
    try:
        trees = [ast.parse(src) for src in sources]
        if not named and not any(_contains_tests(tree) for tree in trees):
            return result("NO_TEST_CHANGES")
        if old_source != new_source:
            _diff(_Suite(trees[0]), _Suite(trees[1]), report)
    except (SyntaxError, ValueError, RecursionError, OverflowError) as exc:
        report("PARSE_OR_IO_ERROR", getattr(exc, "lineno", None) or 1)
        return result("PARSE_OR_IO_ERROR")
    if any(item["kind"] not in ("DYNAMIC_CASES", "HELPER_MOVE") for item in findings):
        return result("CHANGED_OR_WEAKENED")
    return result("NEEDS_REVIEW_INCONCLUSIVE" if findings else "NO_WEAKENING_DETECTED")
