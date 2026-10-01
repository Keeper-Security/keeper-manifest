"""Tests for the new batch-command subprocess executor."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider


@pytest.fixture
def provider() -> CommanderCliProvider:
    prov = CommanderCliProvider.__new__(CommanderCliProvider)
    prov._bin = "keeper"
    prov._config = "/path/to/config.json"
    prov._password = "secret_password"
    prov._service_timeout = 30
    prov._service_mode = False
    return prov


def test_run_batch_cmds_empty_is_noop(provider: CommanderCliProvider) -> None:
    assert provider._run_batch_cmds([]) == ""


def test_run_batch_cmds_happy_path(provider: CommanderCliProvider) -> None:
    mock_run = MagicMock()
    mock_run.returncode = 0
    mock_run.stdout = "Folder created successfully\nShare added successfully"
    mock_run.stderr = ""

    with patch("subprocess.run", return_value=mock_run) as mock_sub:
        res = provider._run_batch_cmds(
            [["mkdir", "My Folder"], ["share-folder", "grant", "My Folder", "user@example.com"]]
        )

        assert res == mock_run.stdout
        mock_sub.assert_called_once()
        called_args = mock_sub.call_args[0][0]
        called_kwargs = mock_sub.call_args[1]

        # Verify correct batch-mode arguments and stdin feed input
        assert called_args == ["keeper", "--batch-mode", "--config", "/path/to/config.json"]
        # Every argument is quoted unconditionally: conditional quoting cannot be
        # correct against Commander's whitespace-normalizing line parser.
        assert called_kwargs["input"] == (
            b'"mkdir" "My Folder"\n"share-folder" "grant" "My Folder" "user@example.com"\n'
        )
        assert called_kwargs["env"]["KEEPER_PASSWORD"] == "secret_password"


@pytest.mark.parametrize(
    "separator",
    [
        " ",  # NO-BREAK SPACE
        "\u2028",  # LINE SEPARATOR
        "\u2029",  # PARAGRAPH SEPARATOR
        " ",  # EM SPACE
        "\u0085",  # NEXT LINE
        "\t",
        "\n",
        "\r",
    ],
)
def test_run_batch_cmds_rejects_whitespace_argument_injection(
    provider: CommanderCliProvider, separator: str
) -> None:
    """Commander collapses any `\\s` run to a single space before shlex.split.

    A manifest value carrying a non-space whitespace character would therefore be
    re-split into extra argv tokens, letting an invisible character inject flags
    such as `-s`/`-w` into a privileged share command. Reject at the boundary.
    """
    injected = f"attacker@evil.com{separator}-s{separator}-w"
    with patch("subprocess.run") as mock_sub:
        with pytest.raises(CapabilityError) as exc_info:
            provider._run_batch_cmds([["share-record", "-a", "grant", "-e", injected]])
    assert "injection" in str(exc_info.value).lower()
    mock_sub.assert_not_called()


def test_run_batch_cmds_failure_raises_capability_error(provider: CommanderCliProvider) -> None:
    mock_run = MagicMock()
    mock_run.returncode = 1
    mock_run.stdout = ""
    mock_run.stderr = "Error: invalid argument"

    with patch("subprocess.run", return_value=mock_run):
        with pytest.raises(CapabilityError) as exc_info:
            provider._run_batch_cmds([["mkdir", "My Folder"]])
        assert "keeper batch execution failed" in str(exc_info.value)
