"""keeper-vault-sharing.v1 ``shared_folders[]`` sibling-block diff tests."""

from __future__ import annotations

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.sharing_diff import compute_sharing_diff
from keeper_manifest.core.sharing_models import SHARING_FAMILY, SharingManifestV1


def _shared_folder(
    uid_ref: str = "sf.prod",
    path: str = "/Shared/Prod",
    *,
    defaults: dict[str, bool] | None = None,
) -> dict[str, object]:
    data: dict[str, object] = {"uid_ref": uid_ref, "path": path}
    if defaults is not None:
        data["defaults"] = defaults
    return data


def _folder(uid_ref: str = "folder.prod", path: str = "/Prod") -> dict[str, object]:
    return {"uid_ref": uid_ref, "path": path}


def _manifest(
    *shared_folders: dict[str, object],
    folders: list[dict[str, object]] | None = None,
) -> SharingManifestV1:
    return SharingManifestV1.model_validate(
        {
            "schema": SHARING_FAMILY,
            "folders": folders or [],
            "shared_folders": list(shared_folders),
        }
    )


def _marker(
    uid_ref: str = "sf.prod",
    *,
    manifest_name: str = "vault-sharing",
    manager: str | None = None,
    version: str | None = None,
) -> dict[str, object]:
    marker = encode_marker(
        uid_ref=uid_ref,
        manifest=manifest_name,
        resource_type="sharing_shared_folder",
    )
    if manager is not None:
        marker["manager"] = manager
    if version is not None:
        marker["version"] = version
    return marker


def _live_shared_folder(
    uid_ref: str = "sf.prod",
    name: str = "/Shared/Prod",
    *,
    default_manage_records: bool = True,
    default_manage_users: bool = False,
    default_can_edit: bool = True,
    default_can_share: bool = False,
    marker: dict[str, object] | None = None,
) -> dict[str, object]:
    return {
        "keeper_uid": f"live-{uid_ref}",
        "uid_ref": uid_ref,
        "name": name,
        "_native_owner_verified": True,
        "default_manage_records": default_manage_records,
        "default_manage_users": default_manage_users,
        "default_can_edit": default_can_edit,
        "default_can_share": default_can_share,
        "marker": marker if marker is not None else _marker(uid_ref),
    }


def test_shared_folders_empty_manifest_and_live_no_changes() -> None:
    changes = compute_sharing_diff(
        _manifest(), live_shared_folders=[], manifest_name="vault-sharing"
    )

    assert changes == []


def test_shared_folders_manifest_only_adds() -> None:
    changes = compute_sharing_diff(
        _manifest(_shared_folder()), live_shared_folders=[], manifest_name="vault-sharing"
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.ADD
    assert changes[0].uid_ref == "sf.prod"
    assert changes[0].resource_type == "sharing_shared_folder"


def test_shared_folders_live_owned_orphan_deletes_when_allowed() -> None:
    changes = compute_sharing_diff(
        _manifest(),
        live_shared_folders=[_live_shared_folder()],
        allow_delete=True,
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.DELETE


def test_shared_folders_live_owned_orphan_skips_without_allow_delete() -> None:
    changes = compute_sharing_diff(
        _manifest(), live_shared_folders=[_live_shared_folder()], manifest_name="vault-sharing"
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.SKIP
    assert changes[0].reason == "managed shared_folder missing from manifest"


def test_shared_folders_same_fields_no_changes() -> None:
    changes = compute_sharing_diff(
        _manifest(
            _shared_folder(
                defaults={
                    "manage_records": True,
                    "manage_users": False,
                    "can_edit": True,
                    "can_share": False,
                }
            )
        ),
        live_shared_folders=[_live_shared_folder()],
        manifest_name="vault-sharing",
    )

    assert changes == []


def test_shared_folders_name_drift_updates() -> None:
    changes = compute_sharing_diff(
        _manifest(_shared_folder(path="/Shared/Prod New")),
        live_shared_folders=[_live_shared_folder(name="/Shared/Prod")],
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].before == {"name": "/Shared/Prod"}
    assert changes[0].after == {"name": "/Shared/Prod New"}


@pytest.mark.parametrize(
    ("field", "manifest_value", "live_value"),
    [
        ("manage_records", False, True),
        ("manage_users", True, False),
        ("can_edit", False, True),
        ("can_share", True, False),
    ],
)
def test_shared_folders_default_field_drift_updates(
    field: str,
    manifest_value: bool,
    live_value: bool,
) -> None:
    defaults = {
        "manage_records": True,
        "manage_users": False,
        "can_edit": True,
        "can_share": False,
    }
    defaults[field] = manifest_value
    live_field = f"default_{field}"
    live = _live_shared_folder()
    live[live_field] = live_value

    changes = compute_sharing_diff(
        _manifest(_shared_folder(defaults=defaults)),
        live_shared_folders=[live],
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].before == {live_field: live_value}
    assert changes[0].after == {live_field: manifest_value}


def test_shared_folders_live_unmanaged_skips() -> None:
    changes = compute_sharing_diff(
        _manifest(_shared_folder()),
        live_shared_folders=[_live_shared_folder(marker=_marker(manager="other-manager"))],
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.SKIP
    assert changes[0].reason == "unmanaged shared_folder"


def test_shared_folders_duplicate_manifest_uid_ref_raises() -> None:
    manifest = _manifest(_shared_folder(path="/One"), _shared_folder(path="/Two"))

    with pytest.raises(ValueError, match="duplicate manifest shared_folder uid_ref"):
        compute_sharing_diff(manifest, live_shared_folders=[], manifest_name="vault-sharing")


def test_shared_folders_manifest_name_propagates_to_change_rows() -> None:
    changes = compute_sharing_diff(
        _manifest(_shared_folder()),
        live_shared_folders=[],
        manifest_name="customer-prod",
    )

    assert len(changes) == 1
    assert changes[0].manifest_name == "customer-prod"
    assert changes[0].after["marker"]["manifest"] == "customer-prod"


def test_shared_folders_marker_version_mismatch_raises() -> None:
    with pytest.raises(OwnershipError, match="marker version 9999"):
        compute_sharing_diff(
            _manifest(),
            live_shared_folders=[_live_shared_folder(marker=_marker(version="9999"))],
            manifest_name="vault-sharing",
        )


def test_shared_folders_only_diffed_when_live_shared_folders_passed() -> None:
    changes = compute_sharing_diff(
        _manifest(_shared_folder(), folders=[_folder()]),
        live_shared_folders=[],
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].resource_type == "sharing_shared_folder"


@pytest.mark.parametrize("collision", ["name", "uid_ref"])
@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("orphan", [False, True])
def test_shared_folders_duplicate_live_identity_raises(collision, reverse, orphan):
    """A copied marker or name must not select one folder and delete the other."""
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, serialize_marker

    rows = [
        _live_shared_folder(),
        _live_shared_folder(
            uid_ref="sf.other" if collision == "name" else "sf.prod",
            name="/Shared/Prod" if collision == "name" else "/Shared/Other",
        ),
    ]
    for index, row in enumerate(rows):
        row["keeper_uid"] = f"SHARED{index}"
        row.pop("uid_ref")
        row["custom"] = [
            {"label": MARKER_FIELD_LABEL, "value": [serialize_marker(row.pop("marker"))]}
        ]
    if reverse:
        rows.reverse()
    manifest = _manifest() if orphan else _manifest(_shared_folder(defaults={"can_edit": False}))

    from keeper_manifest.core.errors import CollisionError

    exc_cls = CollisionError if collision == "uid_ref" else ValueError
    with pytest.raises(exc_cls, match=f"duplicate live shared_folder {collision}"):
        compute_sharing_diff(
            manifest, live_shared_folders=rows, allow_delete=True, manifest_name="test-sharing"
        )


def test_shared_folders_duplicate_unmanaged_name_does_not_crash():
    rows = [_live_shared_folder(uid_ref=ref) for ref in ("sf.one", "sf.two")]
    for row in rows:
        row.pop("marker")
        row.pop("uid_ref")
    changes = compute_sharing_diff(
        _manifest(_shared_folder()), live_shared_folders=rows, manifest_name="test-sharing"
    )
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]
    assert len(conflicts) == 1
    assert "multiple unmanaged live shared folders" in conflicts[0].reason
    assert all(c.kind in (ChangeKind.CONFLICT, ChangeKind.SKIP) for c in changes)


def test_shared_folders_duplicate_markers_not_hidden_by_payload_refs():
    from keeper_manifest.core.errors import CollisionError

    rows = [
        _live_shared_folder(uid_ref="sf.one", name="/One", marker=_marker()),
        _live_shared_folder(uid_ref="sf.two", name="/Two", marker=_marker()),
    ]
    with pytest.raises(CollisionError, match="duplicate live shared_folder uid_ref"):
        compute_sharing_diff(
            _manifest(), live_shared_folders=rows, allow_delete=True, manifest_name="test-sharing"
        )


@pytest.mark.parametrize("proof", ["missing", None, False, "true", 1])
@pytest.mark.parametrize("orphan", [False, True])
def test_shared_folders_sole_forged_marker_requires_native_owner(proof, orphan):
    live = _live_shared_folder()
    live.pop("_native_owner_verified")
    live["marker"]["_native_owner_verified"] = True
    live["owner"] = "foreign@example.invalid"
    live["can_edit"] = True
    if proof != "missing":
        live["_native_owner_verified"] = proof
    manifest = _manifest() if orphan else _manifest(_shared_folder(defaults={"can_edit": False}))

    changes = compute_sharing_diff(
        manifest, live_shared_folders=[live], allow_delete=True, manifest_name="vault-sharing"
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert "native ownership" in changes[0].reason


def test_shared_folder_desired_payload_cannot_carry_native_proof():
    from keeper_manifest.core.domains.vault.sharing_diff import _desired_shared_folder_payload

    desired = {**_shared_folder(), "_native_owner_verified": True}
    after = _desired_shared_folder_payload(desired, manifest_name="vault-sharing")
    assert "_native_owner_verified" not in after
    assert "_native_owner_verified" not in after["marker"]
    assert desired["_native_owner_verified"] is True
