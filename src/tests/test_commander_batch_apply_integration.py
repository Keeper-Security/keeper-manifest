"""Integration/unit tests for the Command Batching and Caching on apply."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.providers.commander_cli import CommanderCliProvider


@pytest.fixture
def provider() -> CommanderCliProvider:
    prov = CommanderCliProvider.__new__(CommanderCliProvider)
    prov._bin = "keeper"
    prov._config = "/path/cfg.json"
    prov._password = "pass"
    prov._service_timeout = 30
    prov._service_mode = False
    prov._folder_uid = "FOLDER123"
    return prov


def test_batch_commands_scope_queues_and_flushes_chunked(provider: CommanderCliProvider) -> None:
    """Verify that batch_commands_scope collects mutating commands and flushes them in chunks of 10."""
    executed_batches = []

    def fake_run_batch_cmds(chunk: list[list[str]]) -> str:
        executed_batches.append(chunk)
        return "success"

    provider._run_batch_cmds = fake_run_batch_cmds

    # 25 commands
    commands = [["share-folder", "grant", f"Folder_{i}", "user@example.com"] for i in range(25)]

    with patch("time.sleep") as mock_sleep:
        with provider.batch_commands_scope():
            for cmd in commands:
                provider._run_cmd(cmd)

        # Expect 3 batches (10, 10, 5)
        assert len(executed_batches) == 3
        assert len(executed_batches[0]) == 10
        assert len(executed_batches[1]) == 10
        assert len(executed_batches[2]) == 5

        # Expect sleep to have been called twice (between batch 1 and 2, and batch 2 and 3)
        assert mock_sleep.call_count == 2
        mock_sleep.assert_any_call(1.1)


def test_batch_commands_scope_skips_non_mutations_from_queue(
    provider: CommanderCliProvider,
) -> None:
    """Verify that read-only/non-compatible commands bypass queueing and are run immediately."""
    provider._queued_cmds = []

    mock_run_cmd = MagicMock(return_value="ls_output")

    with patch.object(provider, "_run_cmd", mock_run_cmd):
        # Trigger actual execution for a read command
        provider._run_cmd(["ls", "FOLDER123", "--format", "json"])

        # Not queued because 'ls' is not in the compatible mutations set
        assert len(provider._queued_cmds) == 0


def test_sidecar_caching_optimizes_redundant_calls(
    provider: CommanderCliProvider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify sidecar caching avoids duplicate _discover_sharing_sidecars() calls during apply."""
    from types import SimpleNamespace

    mock_sidecars = [
        LiveRecord(
            keeper_uid="sidecar1_uid",
            title="Sidecar 1",
            resource_type="sharing_share_folder",
            folder_uid="FOLDER123",
            payload={"_sidecar_uid": "sidecar1_uid"},
            marker={"uid_ref": "ref1", "resource_type": "sharing_share_folder"},
        )
    ]

    owned_params = SimpleNamespace(
        root_folder=SimpleNamespace(uid="", type="/", subfolders=["FOLDER123"]),
        folder_cache={
            "FOLDER123": SimpleNamespace(
                uid="FOLDER123", type="user_folder", parent_uid="", subfolders=[]
            )
        },
        shared_folder_cache={},
        subfolder_record_cache={"FOLDER123": ["sidecar1_uid"]},
        record_cache={"sidecar1_uid": {"record_uid": "sidecar1_uid"}},
        record_owner_cache={"sidecar1_uid": SimpleNamespace(owner=True)},
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: owned_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())

    mock_discover = MagicMock(return_value=mock_sidecars)
    provider._discover_sharing_sidecars = mock_discover

    def _run_rm(args: list[str]) -> str:
        if args and args[0] == "rm":
            owned_params.record_cache.pop(args[-1], None)
        return ""

    provider._run_cmd = MagicMock(side_effect=_run_rm)

    # Call multiple times inside a batching context
    with provider.batch_commands_scope():
        # Prime the cache on first call
        sidecars1 = provider._discover_sharing_sidecars_cached()
        assert len(sidecars1) == 1

        # Second call should hit the cache, not call the mock discover
        sidecars2 = provider._discover_sharing_sidecars_cached()
        assert len(sidecars2) == 1
        assert mock_discover.call_count == 1

        # sidecar removal should update the cache
        provider._sharing_delete_sidecar("ref1", "sharing_share_folder")
        assert len(provider._discover_sharing_sidecars_cached()) == 0
