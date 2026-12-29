"""KC-1361: owner-targeted shares emit CONFLICT offline."""

from __future__ import annotations

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.sharing_diff import compute_sharing_diff
from keeper_manifest.core.sharing_models import SHARING_FAMILY, SharingManifestV1

REC = "keeper-vault:records:rec.prod"
SF = "keeper-vault-sharing:shared_folders:sf.prod"


def _record_share_manifest() -> SharingManifestV1:
    return SharingManifestV1.model_validate(
        {
            "schema": SHARING_FAMILY,
            "share_records": [
                {
                    "uid_ref": "keeper-vault-sharing:record_shares:share.owner",
                    "record_uid_ref": REC,
                    "user_email": "owner@example.com",
                    "permissions": {"can_edit": True, "can_share": False},
                }
            ],
        }
    )


def test_record_share_to_owner_is_conflict() -> None:
    changes = compute_sharing_diff(
        _record_share_manifest(),
        live_share_records=[],
        record_owner_emails={REC: "owner@example.com"},
        manifest_name="vault-sharing",
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert changes[0].reason
    assert "owner" in changes[0].reason.casefold()
    assert "KC-1361" in changes[0].reason


def test_share_folder_grantee_to_owner_is_conflict() -> None:
    manifest = SharingManifestV1.model_validate(
        {
            "schema": SHARING_FAMILY,
            "share_folders": [
                {
                    "kind": "grantee",
                    "uid_ref": "keeper-vault-sharing:share_folders:sfshare.owner",
                    "shared_folder_uid_ref": SF,
                    "grantee": {"kind": "user", "user_email": "owner@example.com"},
                    "permissions": {"manage_users": False, "manage_records": True},
                }
            ],
        }
    )
    changes = compute_sharing_diff(
        manifest,
        live_share_folders=[],
        shared_folder_owner_emails={SF: "owner@example.com"},
        manifest_name="vault-sharing",
    )
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert "owner" in (changes[0].reason or "").casefold()
