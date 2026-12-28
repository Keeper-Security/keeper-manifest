"""keeper-vault-sharing.v1 folder diff tests."""

from __future__ import annotations

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.sharing_diff import compute_sharing_diff
from keeper_manifest.core.sharing_models import SHARING_FAMILY, SharingManifestV1


def _folder(
    uid_ref: str = "folder.prod",
    path: str = "/Prod",
    *,
    parent_folder_uid_ref: str | None = None,
    color: str | None = "blue",
) -> dict[str, str]:
    data = {"uid_ref": uid_ref, "path": path}
    if parent_folder_uid_ref is not None:
        data["parent_folder_uid_ref"] = parent_folder_uid_ref
    if color is not None:
        data["color"] = color
    return data


def _manifest(*folders: dict[str, str]) -> SharingManifestV1:
    return SharingManifestV1.model_validate({"schema": SHARING_FAMILY, "folders": list(folders)})


def _marker(
    uid_ref: str = "folder.prod",
    *,
    manifest_name: str = "vault-sharing",
    manager: str | None = None,
) -> dict[str, object]:
    marker = encode_marker(
        uid_ref=uid_ref,
        manifest=manifest_name,
        resource_type="sharing_folder",
    )
    if manager is not None:
        marker["manager"] = manager
    return marker


def _live_folder(
    uid_ref: str = "folder.prod",
    path: str = "/Prod",
    *,
    parent_folder_uid_ref: str | None = None,
    color: str | None = "blue",
    marker: dict[str, object] | None = None,
) -> dict[str, object]:
    data: dict[str, object] = {
        "keeper_uid": f"live-{uid_ref}",
        "uid_ref": uid_ref,
        "path": path,
        "_native_owner_verified": True,
    }
    if parent_folder_uid_ref is not None:
        data["parent_folder_uid_ref"] = parent_folder_uid_ref
    if color is not None:
        data["color"] = color
    if marker is not None:
        data["marker"] = marker
    else:
        data["marker"] = _marker(uid_ref)
    return data


def test_sharing_folders_empty_manifest_and_live_no_changes() -> None:
    changes = compute_sharing_diff(_manifest(), live_folders=[], manifest_name="vault-sharing")

    assert changes == []


def test_sharing_folders_manifest_only_adds() -> None:
    changes = compute_sharing_diff(
        _manifest(_folder()), live_folders=[], manifest_name="vault-sharing"
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.ADD
    assert changes[0].uid_ref == "folder.prod"
    assert changes[0].resource_type == "sharing_folder"


def test_sharing_folders_live_owned_orphan_deletes_when_allowed() -> None:
    changes = compute_sharing_diff(
        _manifest(), live_folders=[_live_folder()], allow_delete=True, manifest_name="vault-sharing"
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.DELETE


def test_sharing_folders_live_owned_orphan_skips_without_allow_delete() -> None:
    changes = compute_sharing_diff(
        _manifest(), live_folders=[_live_folder()], manifest_name="vault-sharing"
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.SKIP
    assert (
        changes[0].reason == "managed folder missing from manifest; pass --allow-delete to remove"
    )


def test_sharing_folders_same_fields_no_changes() -> None:
    changes = compute_sharing_diff(
        _manifest(_folder()), live_folders=[_live_folder()], manifest_name="vault-sharing"
    )

    assert changes == []


def test_sharing_folders_path_drift_updates() -> None:
    changes = compute_sharing_diff(
        _manifest(_folder(path="/Prod/New")),
        live_folders=[_live_folder(path="/Prod")],
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].before == {"path": "/Prod"}
    assert changes[0].after == {"path": "/Prod/New"}


def test_sharing_folders_parent_folder_uid_ref_drift_updates() -> None:
    changes = compute_sharing_diff(
        _manifest(
            _folder(
                parent_folder_uid_ref="keeper-vault-sharing:folders:folder.new-parent",
            )
        ),
        live_folders=[
            _live_folder(
                parent_folder_uid_ref="keeper-vault-sharing:folders:folder.old-parent",
            )
        ],
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].before == {
        "parent_folder_uid_ref": "keeper-vault-sharing:folders:folder.old-parent"
    }
    assert changes[0].after == {
        "parent_folder_uid_ref": "keeper-vault-sharing:folders:folder.new-parent"
    }


def test_sharing_folders_color_drift_updates() -> None:
    changes = compute_sharing_diff(
        _manifest(_folder(color="green")),
        live_folders=[_live_folder(color="blue")],
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].before == {"color": "blue"}
    assert changes[0].after == {"color": "green"}


def test_sharing_folders_live_unmanaged_skips() -> None:
    changes = compute_sharing_diff(
        _manifest(_folder()),
        live_folders=[_live_folder(marker=_marker(manager="other-manager"))],
        manifest_name="vault-sharing",
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.SKIP
    assert changes[0].reason == "unmanaged folder"


def test_sharing_folders_duplicate_manifest_uid_ref_raises() -> None:
    manifest = _manifest(_folder(path="/Prod"), _folder(path="/Prod 2"))

    with pytest.raises(ValueError, match="duplicate manifest folder uid_ref"):
        compute_sharing_diff(manifest, live_folders=[], manifest_name="vault-sharing")


def test_compute_sharing_diff_empty_future_block_has_no_changes() -> None:
    changes = compute_sharing_diff(
        _manifest(), live_shared_folders=[], manifest_name="vault-sharing"
    )

    assert changes == []


def test_sharing_folders_manifest_name_propagates_to_change_rows() -> None:
    changes = compute_sharing_diff(
        _manifest(_folder()),
        live_folders=[],
        manifest_name="customer-prod",
    )

    assert len(changes) == 1
    assert changes[0].manifest_name == "customer-prod"
    assert changes[0].after["marker"]["manifest"] == "customer-prod"


# ── Helper unit tests ─────────────────────────────────────────────────────


def test_marker_value_list_first_string() -> None:
    """_marker_value unwraps a list and decodes the first item as JSON string."""
    import json

    from keeper_manifest.core.sharing_diff import _marker_value

    m_str = json.dumps({"manager": "keeper-manifest", "uid_ref": "a.ref"})
    result = _marker_value([m_str])
    assert isinstance(result, dict)
    assert result.get("uid_ref") == "a.ref"


def test_marker_value_returns_none_for_invalid() -> None:
    """_marker_value returns None when given a non-decodable type."""
    from keeper_manifest.core.sharing_diff import _marker_value

    assert _marker_value(None) is None
    assert _marker_value(42) is None


def test_folder_marker_from_custom_dict_with_manager() -> None:
    """_folder_marker extracts marker from custom dict containing 'manager' key."""
    from keeper_manifest.core.sharing_diff import _folder_marker

    live_folder = {"custom": {"manager": "keeper-manifest", "uid_ref": "x.ref"}}
    marker = _folder_marker(live_folder)
    assert marker is not None
    assert marker.get("manager") == "keeper-manifest"


def test_folder_marker_from_custom_list() -> None:
    """_folder_marker extracts marker from custom list with MARKER_FIELD_LABEL entry."""
    from keeper_manifest.core.metadata import encode_marker
    from keeper_manifest.core.sharing_diff import MARKER_FIELD_LABEL, _folder_marker

    m = encode_marker(uid_ref="fl.ref", manifest="m1", resource_type="folder")
    live_folder = {"custom": [{"label": MARKER_FIELD_LABEL, "value": m}]}
    marker = _folder_marker(live_folder)
    assert marker is not None


def test_managed_by_manifest_false_when_no_marker() -> None:
    """_managed_by_manifest returns False when marker is None."""
    from keeper_manifest.core.sharing_diff import _managed_by_manifest

    assert not _managed_by_manifest(
        None, uid_ref="a.ref", manifest_name="m", resource_type="folder"
    )


def test_managed_by_manifest_false_for_other_manager() -> None:
    """_managed_by_manifest returns False for foreign manager name."""
    from keeper_manifest.core.sharing_diff import _managed_by_manifest

    marker = {"manager": "other_tool", "uid_ref": "a.ref", "manifest": "m"}
    assert not _managed_by_manifest(
        marker, uid_ref="a.ref", manifest_name="m", resource_type="folder"
    )


# ── sharing_diff.py additional coverage ───────────────────────────────────


def test_folder_marker_from_custom_list_name_field() -> None:
    """_folder_marker finds marker from custom list entry matching by 'name' field."""
    import json

    from keeper_manifest.core.sharing_diff import MARKER_FIELD_LABEL, _folder_marker

    m_str = json.dumps({"manager": "keeper-manifest", "uid_ref": "fl.ref"})
    live_folder = {"custom": [{"name": MARKER_FIELD_LABEL, "value": m_str}]}
    marker = _folder_marker(live_folder)
    assert marker is not None
    assert marker.get("uid_ref") == "fl.ref"


def test_folder_marker_from_custom_dict_marker_key() -> None:
    """_folder_marker extracts marker when MARKER_FIELD_LABEL key is in custom dict."""
    import json

    from keeper_manifest.core.sharing_diff import MARKER_FIELD_LABEL, _folder_marker

    m_str = json.dumps({"manager": "keeper-manifest", "uid_ref": "fl.marker"})
    live_folder = {"custom": {MARKER_FIELD_LABEL: m_str}}
    marker = _folder_marker(live_folder)
    assert marker is not None


def test_folder_marker_returns_none_when_custom_entry_wrong_label() -> None:
    """_folder_marker returns None when custom list entry labels don't match."""
    from keeper_manifest.core.sharing_diff import _folder_marker

    live_folder = {"custom": [{"label": "other_label", "value": "irrelevant"}]}
    marker = _folder_marker(live_folder)
    assert marker is None


def test_folder_marker_skips_non_dict_custom_list_items() -> None:
    """_folder_marker skips non-dict items in custom list."""
    from keeper_manifest.core.sharing_diff import _folder_marker

    live_folder = {"custom": ["string_item", None, 42]}
    marker = _folder_marker(live_folder)
    assert marker is None


@pytest.mark.parametrize("collision", ["path", "uid_ref"])
@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("orphan", [False, True])
def test_sharing_folders_duplicate_live_identity_raises(collision, reverse, orphan):
    """A copied marker or path must not select one folder and delete the other."""
    from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, serialize_marker

    rows = [
        _live_folder(),
        _live_folder(
            uid_ref="folder.other" if collision == "path" else "folder.prod",
            path="/Prod" if collision == "path" else "/Other",
        ),
    ]
    for index, row in enumerate(rows):
        row["keeper_uid"] = f"FOLDER{index}"
        row.pop("uid_ref")
        row["custom"] = [
            {"label": MARKER_FIELD_LABEL, "value": [serialize_marker(row.pop("marker"))]}
        ]
    if reverse:
        rows.reverse()
    manifest = _manifest() if orphan else _manifest(_folder(color="green"))

    from keeper_manifest.core.errors import CollisionError

    exc_cls = CollisionError if collision == "uid_ref" else ValueError
    with pytest.raises(exc_cls, match=f"duplicate live folder {collision}"):
        compute_sharing_diff(
            manifest, live_folders=rows, allow_delete=True, manifest_name="test-sharing"
        )


def test_sharing_folders_duplicate_unmanaged_path_does_not_crash():
    rows = [_live_folder(uid_ref=ref) for ref in ("folder.one", "folder.two")]
    for row in rows:
        row.pop("marker")
        row.pop("uid_ref")
    changes = compute_sharing_diff(
        _manifest(_folder()), live_folders=rows, manifest_name="test-sharing"
    )
    conflicts = [c for c in changes if c.kind is ChangeKind.CONFLICT]
    assert len(conflicts) == 1
    assert "multiple unmanaged live folders" in conflicts[0].reason
    assert all(c.kind in (ChangeKind.CONFLICT, ChangeKind.SKIP) for c in changes)


def test_sharing_folders_duplicate_markers_not_hidden_by_payload_refs():
    from keeper_manifest.core.errors import CollisionError

    rows = [
        _live_folder(uid_ref="folder.one", path="/One", marker=_marker()),
        _live_folder(uid_ref="folder.two", path="/Two", marker=_marker()),
    ]
    with pytest.raises(CollisionError, match="duplicate live folder uid_ref"):
        compute_sharing_diff(
            _manifest(), live_folders=rows, allow_delete=True, manifest_name="test-sharing"
        )


@pytest.mark.parametrize("proof", ["missing", None, False, "true", 1])
@pytest.mark.parametrize("orphan", [False, True])
def test_sharing_folders_sole_forged_marker_requires_native_owner(proof, orphan):
    live = _live_folder()
    live.pop("_native_owner_verified")
    # A marker (including an embedded proof claim) and edit access are forgeable.
    live["marker"]["_native_owner_verified"] = True
    live["owner"] = "foreign@example.invalid"
    live["can_edit"] = True
    if proof != "missing":
        live["_native_owner_verified"] = proof
    manifest = _manifest() if orphan else _manifest(_folder(color="green"))

    changes = compute_sharing_diff(
        manifest, live_folders=[live], allow_delete=True, manifest_name="vault-sharing"
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CONFLICT
    assert "native ownership" in changes[0].reason


def test_sharing_folder_desired_payload_cannot_carry_native_proof():
    from keeper_manifest.core.domains.vault.sharing_diff import _desired_folder_payload

    desired = {**_folder(), "_native_owner_verified": True}
    after = _desired_folder_payload(desired, manifest_name="vault-sharing")
    assert "_native_owner_verified" not in after
    assert "_native_owner_verified" not in after["marker"]
    assert desired["_native_owner_verified"] is True
