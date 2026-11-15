#!/usr/bin/env python3
"""Audit hard constraints for the CO3094 assignment submission."""

import ast
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
BANNED = {
    "flask", "django", "fastapi", "aiohttp", "websocket",
    "websockets", "requests", "cryptography", "http.server",
    "socketserver",
}
LOCAL = {
    "apps", "core", "daemon", "p2p", "streaprous_socket",
    "tests", "scripts", "start_backend", "simulate",
}
REQUIRED_ROUTES = (
    "login", "submit-info", "add-list", "get-list",
    "connect-peer", "broadcast-peer", "send-peer",
)
JS_FORBIDDEN = (
    (re.compile(r"innerHTML", re.I), "innerHTML"),
    (re.compile(r"\beval\s*\(", re.I), "eval()"),
    (re.compile(r"https?://", re.I), "absolute URL"),
    (re.compile(r"WebSocket", re.I), "WebSocket"),
)


def _python_files():
    """Return repository Python files except archived design code."""
    for path in sorted(ROOT.rglob("*.py")):
        relative = path.relative_to(ROOT)
        if relative.parts[:2] == ("docs", "archive"):
            continue
        if "__pycache__" in relative.parts:
            continue
        yield path, relative


def _imports(tree):
    """Yield imported module names from a syntax tree."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0 and node.module:
                yield node.module


def check_imports():
    """Return import audit lines and failure count."""
    banned = []
    external = set()
    for path, relative in _python_files():
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError as exc:
            banned.append("{}:{}: {}".format(relative, exc.lineno, exc))
            continue
        for name in _imports(tree):
            root = name.split(".", 1)[0]
            if name in BANNED or root in BANNED:
                banned.append("{}: banned {}".format(relative, name))
            if (root not in sys.stdlib_module_names
                    and root not in LOCAL
                    and root != "netifaces"):
                external.add(name)
    failures = len(banned)
    note = "external: netifaces (sample raw branch only)"
    if external:
        note += "; unexpected: " + ", ".join(sorted(external))
        failures += len(external)
    if banned:
        note = "; ".join(banned)
    return ["imports: {} | {}".format(
        "PASS" if failures == 0 else "FAIL", note
    )], failures


def _route_paths():
    """Return route path strings registered through ``.route``."""
    routes = set()
    for path, _ in _python_files():
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Attribute)
                    and func.attr == "route"):
                continue
            if node.args and isinstance(node.args[0], ast.Constant):
                value = node.args[0].value
                if isinstance(value, str):
                    routes.add(value)
    return routes


def check_routes():
    """Return one audit line per required API route."""
    routes = _route_paths()
    lines = []
    missing = 0
    for route in REQUIRED_ROUTES:
        found = "/" + route in routes
        missing += 0 if found else 1
        lines.append("{} route /{}".format(
            "PASS" if found else "FAIL", route
        ))
    return lines, missing


def check_javascript():
    """Check client-side JS constraints and return audit results."""
    failures = []
    files = sorted((ROOT / "static/js").glob("*.js"))
    files += sorted((ROOT / "www").glob("*.html"))
    for path in files:
        text = path.read_text(encoding="utf-8")
        for pattern, label in JS_FORBIDDEN:
            if pattern.search(text):
                failures.append(
                    "{}: forbidden {}".format(
                        path.relative_to(ROOT), label
                    )
                )
    note = "no innerHTML/eval/absolute URL/WebSocket"
    if failures:
        note = "; ".join(failures)
    return ["javascript: {} | {}".format(
        "PASS" if not failures else "FAIL", note
    )], len(failures)


def check_git_files():
    """Check tracked (or extracted) files for secrets and runtime data."""
    result = subprocess.run(
        ["git", "ls-files"], cwd=ROOT, check=False,
        capture_output=True, text=True,
    )
    if result.returncode == 0:
        names = result.stdout.splitlines()
        mode = "git"
    else:
        names = [
            path.relative_to(ROOT).as_posix()
            for path in ROOT.rglob("*") if path.is_file()
        ]
        mode = "filesystem (no .git)"
    bad = []
    for name in names:
        path = pathlib.PurePath(name)
        if ("db" in path.parts or path.suffix in (".pem", ".key")
                or path.name == "users.json"):
            bad.append(name)
    note = "{}: no db/, *.pem, *.key, users.json".format(mode)
    if bad:
        note = "{}; {}".format(mode, "; ".join(bad))
    return ["git files: {} | {}".format(
        "PASS" if not bad else "FAIL", note
    )], len(bad)


def main():
    """Run all constraint checks and print a compact PASS/FAIL table."""
    lines = []
    failures = 0
    for check in (
        check_imports, check_javascript, check_git_files,
    ):
        result, count = check()
        lines.extend(result)
        failures += count
    result, count = check_routes()
    lines.extend(result)
    failures += count
    for line in lines:
        print(line)
    print("audit_constraints: {} ({} failures)".format(
        "PASS" if failures == 0 else "FAIL", failures
    ))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
