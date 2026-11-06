from __future__ import annotations

from keeper_manifest.core.connection_profile_diff import compute_connection_profile_diff
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.models_connection_profile import PamConnectionProfileManifestV1
from keeper_manifest.core.schema import load_schema_for_family


def _connection_profile_manifest() -> PamConnectionProfileManifestV1:
    return PamConnectionProfileManifestV1.model_validate(
        {
            "schema": "pam-connection-profile.v1",
            "name": "connection-profiles",
            "profiles": [
                {
                    "uid_ref": "profile.ssh-admin",
                    "name": "SSH Admin",
                    "protocol": "ssh",
                    "record_uid_ref": "keeper-vault:records:REC_UID",
                    "ssh": {"port": 2222},
                    "recording_quality": "high",
                }
            ],
        }
    )


def test_pam_connection_profile_schema_loads() -> None:
    blob = load_schema_for_family("pam-connection-profile.v1")

    assert blob["title"]
    assert blob["properties"]["schema"]["const"] == "pam-connection-profile.v1"
    assert blob["x-keeper-live-proof"]["status"] in (
        "partial",
        "wired",
        "partial-live",
        "live-proven",
        "supported",
    )


def test_pam_connection_profile_empty_live_state_returns_create_plan() -> None:
    changes = compute_connection_profile_diff(
        _connection_profile_manifest(),
        live={},
        manifest_name="connection-profiles",
    )

    assert [change.kind for change in changes] == [ChangeKind.CREATE]
    assert changes[0].resource_type == "pam_connection_profile"
    assert changes[0].after["record_uid_ref"] == "keeper-vault:records:REC_UID"


def test_pam_connection_profile_matching_state_returns_noop() -> None:
    changes = compute_connection_profile_diff(
        _connection_profile_manifest(),
        live={
            "REC_UID": {
                "record_uid": "REC_UID",
                "protocol": "ssh",
                "port": 2222,
            }
        },
        manifest_name="connection-profiles",
    )

    assert [change.kind for change in changes] == [ChangeKind.NOOP]
    assert changes[0].keeper_uid == "REC_UID"
    assert changes[0].reason == "no drift"
