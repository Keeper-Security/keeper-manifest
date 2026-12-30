"""Regression tests ensuring every Click CLI command --help encodes cleanly in cp1252."""

from __future__ import annotations

import io
import sys

import click
import pytest

from keeper_manifest.cli.main import main as root_cli


def _iter_click_commands(
    cmd: click.Command, prefix: tuple[str, ...] = ()
) -> list[tuple[tuple[str, ...], click.Command]]:
    path = (*prefix, cmd.name or "")
    items: list[tuple[tuple[str, ...], click.Command]] = [(path, cmd)]
    if isinstance(cmd, click.Group):
        for sub_name in sorted(cmd.commands):
            items.extend(_iter_click_commands(cmd.commands[sub_name], path))
    return items


@pytest.mark.parametrize(
    ("cmd_path", "cmd"),
    _iter_click_commands(root_cli),
    ids=lambda val: " ".join(val) if isinstance(val, tuple) else str(val),
)
def test_cli_command_help_encodes_strict_cp1252(
    cmd_path: tuple[str, ...],
    cmd: click.Command,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Every Click command/subcommand --help must encode strictly under Windows cp1252."""
    info_name = " ".join(cmd_path)
    with click.Context(cmd, info_name=info_name) as ctx:
        help_text = cmd.get_help(ctx)
    help_text.encode("cp1252", errors="strict")

    raw_buf = io.BytesIO()
    cp1252_stdout = io.TextIOWrapper(raw_buf, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", cp1252_stdout)
    sub_args = [*cmd_path[1:], "--help"]
    with pytest.raises(SystemExit) as exc_info:
        root_cli.main(args=sub_args, prog_name="keeper-manifest", standalone_mode=True)
    assert exc_info.value.code == 0
    cp1252_stdout.flush()
    decoded = raw_buf.getvalue().decode("cp1252", errors="strict")
    assert "Usage:" in decoded, f"{cmd_path} --help missing Usage banner"
