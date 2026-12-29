"""Inventory product-code execution/import sinks and enforce Python -m safe paths.

The inventory is deliberately a review tripwire, not a safety proof: changes to
the set of execution sinks require a reviewed baseline update, and every sink
still needs a trust-boundary assessment.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import stat
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
BASELINE = ROOT / "scripts" / "security" / "execution-sinks.json"
SCAN_ROOTS = (
    "src/keeper_manifest",
    "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server",
    "src/keeper-manifest-drift-watch/keeper_manifest_drift_watch",
    "integrations",
    "scripts",
)

_CALL_SINKS = {
    "builtins.__import__",
    "builtins.eval",
    "builtins.exec",
    "importlib.import_module",
    "importlib.util.spec_from_file_location",
    "importlib.machinery.SourceFileLoader",
    "marshal.loads",
    "os.popen",
    "os.system",
    "pickle.load",
    "pickle.loads",
    "pickle.Unpickler",
    "runpy.run_module",
    "runpy.run_path",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
    "subprocess.run",
    "yaml.full_load",
    "yaml.load",
    "yaml.unsafe_load",
}
_CALL_SINKS.update(f"os.{name}" for name in ("execv", "execve", "execvp", "execvpe"))


def _python_files() -> list[Path]:
    files: list[Path] = []
    for relative_root in SCAN_ROOTS:
        root = ROOT / relative_root
        if root.exists():
            files.extend(path for path in root.rglob("*.py") if "__pycache__" not in path.parts)
    return sorted(set(files))


def _qualified_name(node: ast.expr, aliases: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        if node.id in aliases:
            return aliases[node.id]
        if node.id in {"__import__", "eval", "exec"}:
            return f"builtins.{node.id}"
        return node.id
    if isinstance(node, ast.Attribute):
        base = _qualified_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else None
    return None


def _aliases(tree: ast.Module) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                aliases[item.asname or item.name.split(".", 1)[0]] = (
                    item.name if item.asname else item.name.split(".", 1)[0]
                )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for item in node.names:
                aliases[item.asname or item.name] = f"{module}.{item.name}".strip(".")
    return aliases


class _SinkVisitor(ast.NodeVisitor):
    def __init__(self, path: Path, aliases: dict[str, str]) -> None:
        self.path = path
        self.aliases = aliases
        self.scope: list[str] = []
        self.sites: Counter[tuple[str, str, str]] = Counter()
        self.details: list[tuple[int, str, str]] = []
        self.unsafe_module_launches: list[tuple[int, str]] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_Call(self, node: ast.Call) -> None:
        name = _qualified_name(node.func, self.aliases)
        if name in _CALL_SINKS:
            relative = self.path.relative_to(ROOT).as_posix()
            scope = ".".join(self.scope) or "<module>"
            self.sites[(relative, scope, name)] += 1
            self.details.append((node.lineno, scope, name))
        self.generic_visit(node)

    def visit_List(self, node: ast.List) -> None:
        self._check_python_module_launch(node)
        self.generic_visit(node)

    def visit_Tuple(self, node: ast.Tuple) -> None:
        self._check_python_module_launch(node)
        self.generic_visit(node)

    def _check_python_module_launch(self, node: ast.List | ast.Tuple) -> None:
        strings = [
            item.value
            for item in node.elts
            if isinstance(item, ast.Constant) and isinstance(item.value, str)
        ]
        executable = any(
            _qualified_name(item, self.aliases) == "sys.executable" for item in node.elts
        )
        if not executable or "-m" not in strings:
            return
        module_index = strings.index("-m")
        if "-P" not in strings[:module_index]:
            self.unsafe_module_launches.append((node.lineno, ".".join(self.scope) or "<module>"))


def collect_inventory() -> tuple[list[dict[str, Any]], list[str], list[str]]:
    counts: Counter[tuple[str, str, str]] = Counter()
    detail_rows: list[tuple[str, int, str, str]] = []
    unsafe: list[str] = []
    parse_errors: list[str] = []

    for path in _python_files():
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, SyntaxError) as exc:
            parse_errors.append(f"{path.relative_to(ROOT)}: {exc}")
            continue
        visitor = _SinkVisitor(path, _aliases(tree))
        visitor.visit(tree)
        counts.update(visitor.sites)
        relative = path.relative_to(ROOT).as_posix()
        detail_rows.extend((relative, line, scope, sink) for line, scope, sink in visitor.details)
        unsafe.extend(
            f"{relative}:{line}: Python module launch in {scope} is missing -P before -m"
            for line, scope in visitor.unsafe_module_launches
        )

    inventory = [
        {"path": path, "scope": scope, "sink": sink, "count": count}
        for (path, scope, sink), count in sorted(counts.items())
    ]
    details = [
        f"{path}:{line}: {sink} (in {scope})" for path, line, scope, sink in sorted(detail_rows)
    ]
    return inventory, details, unsafe + parse_errors


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o644) -> None:
    """Atomically write *content* to *path*, refusing symlink or non-regular targets."""
    if path.is_symlink():
        raise ValueError(f"refusing to write symlink target: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        st = None
    if st is not None and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"refusing to overwrite non-regular target: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        if os.name == "posix" and hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update", action="store_true", help="write the reviewed sink inventory")
    parser.add_argument("--check", action="store_true", help="check the inventory (the default)")
    parser.add_argument(
        "--report", action="store_true", help="print discovered sinks with line numbers"
    )
    args = parser.parse_args()

    inventory, details, errors = collect_inventory()
    if args.report:
        print("\n".join(details))
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1

    if args.update:
        _atomic_write_text(BASELINE, json.dumps(inventory, indent=2) + "\n")
        print(f"Updated {BASELINE.relative_to(ROOT)} with {len(inventory)} reviewed sink groups.")
        return 0

    expected = json.loads(BASELINE.read_text(encoding="utf-8"))
    if inventory != expected:
        print("Execution/import sink inventory changed.", file=sys.stderr)
        print(
            f"Review all entries with: uv run python {BASELINE.parent / 'execution_surface.py'} --report",
            file=sys.stderr,
        )
        print(
            f"After review, update with: uv run python {BASELINE.parent / 'execution_surface.py'} --update",
            file=sys.stderr,
        )
        print(
            json.dumps({"expected": expected, "found": inventory}, indent=2),
            file=sys.stderr,
        )
        return 1
    print(f"Execution/import sink inventory matches ({len(inventory)} reviewed sink groups).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
