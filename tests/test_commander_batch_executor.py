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
        assert (
            called_kwargs["input"]
            == 'mkdir "My Folder"\nshare-folder grant "My Folder" user@example.com\n'
        )
        assert called_kwargs["env"]["KEEPER_PASSWORD"] == "secret_password"


def test_run_batch_cmds_failure_raises_capability_error(provider: CommanderCliProvider) -> None:
    mock_run = MagicMock()
    mock_run.returncode = 1
    mock_run.stdout = ""
    mock_run.stderr = "Error: invalid argument"

    with patch("subprocess.run", return_value=mock_run):
        with pytest.raises(CapabilityError) as exc_info:
            provider._run_batch_cmds([["mkdir", "My Folder"]])
        assert "keeper batch execution failed" in str(exc_info.value)
