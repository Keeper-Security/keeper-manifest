"""Tests for the AST execution-surface tripwire."""

from __future__ import annotations

import ast

from scripts.security.execution_surface import ROOT, _aliases, _SinkVisitor


def test_execution_inventory_resolves_import_aliases() -> None:
    tree = ast.parse(
        "import subprocess as process\n"
        "from importlib import import_module as load_module\n"
        "from builtins import exec as dynamic_exec\n"
        "def start():\n"
        "    process.run(['tool'])\n"
        "    load_module('optional_plugin')\n"
        "    dynamic_exec('pass')\n"
        "    eval('1 + 1')\n"
    )
    visitor = _SinkVisitor(ROOT / "fixture.py", _aliases(tree))
    visitor.visit(tree)

    assert visitor.sites[("fixture.py", "start", "subprocess.run")] == 1
    assert visitor.sites[("fixture.py", "start", "importlib.import_module")] == 1
    assert visitor.sites[("fixture.py", "start", "builtins.exec")] == 1
    assert visitor.sites[("fixture.py", "start", "builtins.eval")] == 1


def test_python_module_launch_guard_rejects_missing_safe_path() -> None:
    tree = ast.parse(
        "import sys as python\ncommand = [python.executable, '-m', 'untrusted.module']\n"
    )
    visitor = _SinkVisitor(ROOT / "fixture.py", _aliases(tree))
    visitor.visit(tree)

    assert visitor.unsafe_module_launches == [(2, "<module>")]


def test_python_module_launch_guard_accepts_imported_safe_path() -> None:
    tree = ast.parse(
        "from sys import executable as python_exe\n"
        "command = [python_exe, '-P', '-m', 'keeper_manifest.cli']\n"
    )
    visitor = _SinkVisitor(ROOT / "fixture.py", _aliases(tree))
    visitor.visit(tree)

    assert visitor.unsafe_module_launches == []
