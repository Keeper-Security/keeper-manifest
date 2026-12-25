from __future__ import annotations

import sys
from types import ModuleType

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.cmd_mcp import mcp_cli


def test_serve_does_not_pass_its_own_arguments_to_the_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The real server refuses to load next to Commander, which other tests import.
    package = ModuleType("keeper_manifest_mcp_server")
    server = ModuleType("keeper_manifest_mcp_server.server")
    seen: list[list[str] | None] = []

    def main(argv: list[str] | None = None) -> int:
        seen.append(argv)
        return 0

    server.main = main  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keeper_manifest_mcp_server", package)
    monkeypatch.setitem(sys.modules, "keeper_manifest_mcp_server.server", server)
    monkeypatch.setattr(sys, "argv", ["keeper-manifest", "mcp", "serve"])

    assert CliRunner().invoke(mcp_cli, ["serve"]).exit_code == 0
    assert seen == [[]]
