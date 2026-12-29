"""Regression tests for propagating live revisions onto UPDATE/DELETE changes."""

from __future__ import annotations

import json

import pytest

from keeper_manifest.core._diff_classify import (
    _classify_desired,
    _classify_orphans,
    _index_live,
    classify_live_item_change,
    owned_artifact_orphan_changes,
)
from keeper_manifest.core.boundaries.untrusted_input import serialize_prepared_plan
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import MANAGER_NAME
from keeper_manifest.core.planner import Plan, PreparedPlan


def _marker(uid_ref: str, manifest_name: str = "m1") -> dict[str, str]:
    return {
        "manager": MANAGER_NAME,
        "manifest": manifest_name,
        "uid_ref": uid_ref,
    }


def _to_prepared_and_serialize(change, *, manifest_name: str = "m1", max_deletes: int = 0):
    plan = Plan(
        manifest_name=manifest_name,
        changes=[change],
        order=[change.uid_ref or change.title],
        allow_delete=max_deletes > 0,
        requires_allow_delete=max_deletes > 0,
    )
    prepared = PreparedPlan.from_plan(plan)
    text, digest = serialize_prepared_plan(
        prepared,
        tenant_id="tenant-1",
        max_deletes=max_deletes,
    )
    return prepared, json.loads(text), digest


def test_standard_update_propagates_live_revision_and_serializes() -> None:
    live = LiveRecord(
        keeper_uid="REC123",
        resource_type="login",
        title="Demo Login",
        payload={"title": "Demo Login", "notes": "", "_vault_owner_verified": True},
        marker=_marker("login-1"),
        owned=True,
        revision=7,
    )
    _, by_title = _index_live([live])
    change = _classify_desired(
        uid_ref="login-1",
        resource_type="login",
        title="Demo Login",
        payload={"title": "Demo Login", "notes": "updated note"},
        live=live,
        by_title=by_title,
        adopt=False,
        manifest_name="m1",
    )

    assert change.kind is ChangeKind.UPDATE
    assert change.revision == 7

    prepared, payload, digest = _to_prepared_and_serialize(change)
    assert digest
    assert prepared.steps[0].revision == 7
    assert payload["operations"][0]["kind"] == "update"
    assert payload["operations"][0]["revision"] == 7
    assert prepared.to_plan().changes[0].revision == 7


def test_retry_marker_update_propagates_live_revision() -> None:
    live = LiveRecord(
        keeper_uid="REC_RETRY",
        resource_type="login",
        title="Incomplete Login",
        payload={"title": "Incomplete Login", "notes": "old"},
        marker={},
        owned=True,
        revision=3,
    )
    _, by_title = _index_live([live])
    change = _classify_desired(
        uid_ref="login-retry",
        resource_type="login",
        title="Incomplete Login",
        payload={"title": "Incomplete Login", "notes": "old"},
        live=live,
        by_title=by_title,
        adopt=False,
        manifest_name="m1",
        pre_marker_uid_refs=frozenset({"login-retry"}),
    )

    assert change.kind is ChangeKind.UPDATE
    assert change.reason == "retry: attach missing ownership marker from incomplete apply"
    assert change.revision == 3

    prepared, payload, _ = _to_prepared_and_serialize(change)
    assert prepared.steps[0].revision == 3
    assert payload["operations"][0]["revision"] == 3


def test_adopt_update_propagates_live_revision() -> None:
    live = LiveRecord(
        keeper_uid="REC_ADOPT",
        resource_type="login",
        title="Unmanaged Login",
        payload={"title": "Unmanaged Login"},
        marker={},
        owned=True,
        revision=11,
    )
    _, by_title = _index_live([live])
    change = _classify_desired(
        uid_ref="login-adopt",
        resource_type="login",
        title="Unmanaged Login",
        payload={"title": "Unmanaged Login"},
        live=live,
        by_title=by_title,
        adopt=True,
        manifest_name="m1",
    )

    assert change.kind is ChangeKind.UPDATE
    assert change.reason == "adoption: write ownership marker"
    assert change.revision == 11

    prepared, payload, _ = _to_prepared_and_serialize(change)
    assert prepared.steps[0].revision == 11
    assert payload["operations"][0]["revision"] == 11


def test_classify_live_item_change_update_propagates_valid_revision() -> None:
    change = classify_live_item_change(
        uid_ref="item-1",
        resource_type="compliance_rule",
        title="Rule 1",
        payload={"uid_ref": "item-1", "enabled": True},
        manifest_name="m1",
        live_index={
            "item-1": {
                "uid_ref": "item-1",
                "keeper_uid": "UID_ITEM",
                "enabled": False,
                "revision": "rev-42",
            }
        },
    )

    assert change.kind is ChangeKind.UPDATE
    assert change.revision == "rev-42"

    prepared, payload, _ = _to_prepared_and_serialize(change)
    assert prepared.steps[0].revision == "rev-42"
    assert payload["operations"][0]["revision"] == "rev-42"


@pytest.mark.parametrize("bad_revision", [None, "", "   ", True, False, 1.5, {}])
def test_classify_live_item_change_drops_invalid_revision_and_fails_closed(
    bad_revision: object,
) -> None:
    change = classify_live_item_change(
        uid_ref="item-bad-rev",
        resource_type="compliance_rule",
        title="Rule Bad",
        payload={"uid_ref": "item-bad-rev", "enabled": True},
        manifest_name="m1",
        live_index={
            "item-bad-rev": {
                "uid_ref": "item-bad-rev",
                "keeper_uid": "UID_BAD",
                "enabled": False,
                "revision": bad_revision,
            }
        },
    )

    assert change.kind is ChangeKind.UPDATE
    assert change.revision is None
    with pytest.raises(ValueError, match="requires a revision or precondition"):
        _to_prepared_and_serialize(change)


def test_orphan_delete_still_propagates_live_revision() -> None:
    live = LiveRecord(
        keeper_uid="REC_DEL",
        resource_type="login",
        title="Old Login",
        payload={"title": "Old Login", "_vault_owner_verified": True},
        marker=_marker("login-old"),
        owned=True,
        revision=5,
    )
    changes = _classify_orphans(
        [live],
        matched=set(),
        manifest_name="m1",
        allow_delete=True,
    )

    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.DELETE
    assert changes[0].revision == 5

    prepared, payload, _ = _to_prepared_and_serialize(changes[0], max_deletes=1)
    assert prepared.steps[0].revision == 5
    assert payload["operations"][0]["kind"] == "delete"
    assert payload["operations"][0]["revision"] == 5


def test_owned_artifact_orphan_delete_propagates_revision_and_skip_omits_it() -> None:
    live_index = {
        "art-1": {
            "_policy_artifact": True,
            "_artifact_resource_type": "policy_artifact",
            "keeper_uid": "ART_UID",
            "uid_ref": "art-1",
            "name": "Artifact 1",
            "revision": 9,
        }
    }

    deletes = owned_artifact_orphan_changes(
        [],
        live_index,
        manifest_name="m1",
        allow_delete=True,
    )
    assert len(deletes) == 1
    assert deletes[0].kind is ChangeKind.DELETE
    assert deletes[0].revision == 9
    _, payload, _ = _to_prepared_and_serialize(deletes[0], max_deletes=1)
    assert payload["operations"][0]["revision"] == 9

    skips = owned_artifact_orphan_changes(
        [],
        live_index,
        manifest_name="m1",
        allow_delete=False,
    )
    assert len(skips) == 1
    assert skips[0].kind is ChangeKind.SKIP
    assert skips[0].revision is None


def test_update_with_none_revision_still_fails_closed() -> None:
    live = LiveRecord(
        keeper_uid="REC_NO_REV",
        resource_type="login",
        title="No Revision Login",
        payload={"title": "No Revision Login", "notes": "", "_vault_owner_verified": True},
        marker=_marker("login-norev"),
        owned=True,
        revision=None,
    )
    _, by_title = _index_live([live])
    change = _classify_desired(
        uid_ref="login-norev",
        resource_type="login",
        title="No Revision Login",
        payload={"title": "No Revision Login", "notes": "changed"},
        live=live,
        by_title=by_title,
        adopt=False,
        manifest_name="m1",
    )

    assert change.kind is ChangeKind.UPDATE
    assert change.revision is None
    with pytest.raises(
        ValueError,
        match=r"prepared plan operations\[0\] \(update\) requires a revision or precondition",
    ):
        _to_prepared_and_serialize(change)
