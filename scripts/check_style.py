#!/usr/bin/env python3
"""Check style rules for the new CO3094 implementation files."""

import ast
import pathlib
import sys
import tokenize

ROOT = pathlib.Path(__file__).resolve().parents[1]
BANNED = {
    "flask", "django", "fastapi", "aiohttp", "websocket",
    "websockets", "requests", "cryptography", "http.server",
    "socketserver",
}
MAX_LINE = 79


def _paths():
    """Return the new-code files covered by this checker."""
    paths = []
    for directory in ("p2p", "core"):
        paths.extend(sorted((ROOT / directory).glob("*.py")))
    paths.extend([
        ROOT / "apps/tracker.py",
        ROOT / "apps/peer.py",
        ROOT / "start_peer.py",
        ROOT / "start_tracker.py",
    ])
    for directory in ("scripts", "tests"):
        paths.extend(sorted((ROOT / directory).glob("*.py")))
    return sorted(set(paths))


def _is_test(path):
    """Return True for files under tests/."""
    return "tests" in path.parts


def _public_nodes(tree):
    """Yield public classes and functions, including class methods."""
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef,
                             ast.AsyncFunctionDef)):
            if not node.name.startswith("_"):
                yield node
            if isinstance(node, ast.ClassDef):
                for child in node.body:
                    if isinstance(
                        child, (ast.FunctionDef, ast.AsyncFunctionDef)
                    ):
                        if (not child.name.startswith("_")
                                and not child.name.startswith("test_")):
                            yield child


def _comments(source):
    """Yield comment strings from a Python source."""
    try:
        for token in tokenize.generate_tokens(
            iter(source.splitlines(True)).__next__
        ):
            if token.type == tokenize.COMMENT:
                yield token.string
    except (tokenize.TokenError, IndentationError):
        return


def _import_names(node):
    """Yield imported module names from an Import/ImportFrom node."""
    if isinstance(node, ast.Import):
        for alias in node.names:
            yield alias.name
    elif isinstance(node, ast.ImportFrom):
        if node.module:
            yield node.module


def _check_file(path):
    """Return a list of style violations for one file."""
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    errors = []
    rel = path.relative_to(ROOT)
    for number, line in enumerate(lines, 1):
        if len(line) > MAX_LINE:
            errors.append(
                "{}:{}: line {} > {}".format(
                    rel, number, len(line), MAX_LINE
                )
            )
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        return ["{}:{}: syntax error: {}".format(rel, exc.lineno, exc)]
    if ast.get_docstring(tree) is None:
        errors.append("{}:1: missing module docstring".format(rel))
    if not _is_test(path):
        for node in _public_nodes(tree):
            if ast.get_docstring(node) is None:
                errors.append(
                    "{}:{}: missing docstring for {}".format(
                        rel, node.lineno, node.name
                    )
                )
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            errors.append(
                "{}:{}: bare except".format(rel, node.lineno)
            )
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "print":
                if not (rel.parts[0] == "scripts"
                        or rel.name.startswith("start_")):
                    errors.append(
                        "{}:{}: print() outside script".format(
                            rel, node.lineno
                        )
                    )
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for name in _import_names(node):
                if name in BANNED or name.split(".")[0] in BANNED:
                    errors.append(
                        "{}:{}: banned import {}".format(
                            rel, node.lineno, name
                        )
                    )
    for comment in _comments(text):
        if "TODO" in comment or "FIXME" in comment:
            errors.append(
                "{}: TODO/FIXME comment: {}".format(rel, comment)
            )
    return errors


def main():
    """Run all checks and print one PASS/FAIL summary."""
    errors = []
    paths = _paths()
    for path in paths:
        errors.extend(_check_file(path))
    if errors:
        for error in errors:
            print("FAIL " + error)
        print(
            "check_style: FAIL ({} files, {} violations)".format(
                len(paths), len(errors)
            )
        )
        return 1
    print(
        "check_style: PASS ({} files, 0 violations)".format(len(paths))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
