"""Coverage for package module entry points."""

from __future__ import annotations

import runpy


def test_python_m_keeper_manifest_invokes_cli_main(monkeypatch) -> None:
    calls: list[bool] = []

    monkeypatch.setattr("keeper_manifest.cli.main", lambda: calls.append(True))

    runpy.run_module("keeper_manifest.__main__", run_name="__main__")

    assert calls == [True]
