"""Live smoke for keeper-secrets-sync.v1 (Universal Secrets Sync) discovery."""

from __future__ import annotations

from typing import Any

import pytest

from .helpers import commander_provider


@pytest.mark.live(requires=())
def test_secrets_sync_discover_on_lab(keeper_manifest_params: Any) -> None:
    """List USS configs on the lab tenant (empty list is a valid outcome)."""

    provider = commander_provider(
        keeper_manifest_params,
        {"schema": "keeper-secrets-sync.v1", "sync_configs": []},
    )
    live = provider.discover_secrets_sync(
        {"schema": "keeper-secrets-sync.v1", "sync_configs": []},
    )
    assert isinstance(live, dict)
    for network_uid, row in live.items():
        assert isinstance(network_uid, str)
        assert isinstance(row, dict)
        assert row.get("record_uid") == network_uid
