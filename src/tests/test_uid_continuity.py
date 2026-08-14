"""UID continuity + blast-radius recreate helpers."""

from __future__ import annotations

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.uid_continuity import (
    apply_uid_continuity,
    live_consumers_for_keeper_uid,
    plan_recreate_warnings,
)
from keeper_manifest.governance.blast_radius import blast_radius


def _plan(*changes: Change) -> Plan:
    return Plan(
        manifest_name="uid-continuity",
        changes=list(changes),
        order=[c.uid_ref or "" for c in changes],
    )


def test_plan_recreate_warnings_when_delete_and_create_same_uid_ref() -> None:
    plan = _plan(
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="rec.db",
            resource_type="login",
            title="DB",
            keeper_uid="OLDUID",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="rec.db",
            resource_type="login",
            title="DB",
            after={"title": "DB"},
        ),
    )
    warnings = plan_recreate_warnings(plan)
    assert len(warnings) == 1
    assert warnings[0]["code"] == "uid_recreate"
    assert warnings[0]["previous_keeper_uid"] == "OLDUID"
    assert "Keeper record UID will change" in warnings[0]["message"]


def test_apply_uid_continuity_maps_recreate() -> None:
    plan = _plan(
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="rec.db",
            resource_type="login",
            title="DB",
            keeper_uid="OLDUID",
        ),
        Change(
            kind=ChangeKind.CREATE,
            uid_ref="rec.db",
            resource_type="login",
            title="DB",
        ),
    )
    outcomes = [
        ApplyOutcome(uid_ref="rec.db", keeper_uid="", action="delete"),
        ApplyOutcome(uid_ref="rec.db", keeper_uid="NEWUID", action="create"),
    ]
    report = apply_uid_continuity(plan, outcomes)
    assert report["recreate_count"] == 1
    assert report["rows"][0]["previous_keeper_uid"] == "OLDUID"
    assert report["rows"][0]["new_keeper_uid"] == "NEWUID"


def test_blast_radius_includes_recreate_note_and_live_consumers() -> None:
    manifest = {
        "records": [
            {"uid_ref": "rec.db", "keeper_uid": "ABC123", "dependencies": []},
            {"uid_ref": "rec.app", "dependencies": ["rec.db"]},
        ],
        "grants": [],
        "principals": [],
    }
    payload = blast_radius(
        "rec.db",
        manifest,
        live_records=[{"keeper_uid": "OTHER", "title": "share-hit", "payload": {"ref": "ABC123"}}],
        ksm_apps=[{"app_uid": "app1", "title": "CI", "records": ["ABC123"]}],
    )
    assert payload["recreate_note"]
    assert payload["live_consumers"]["consumer_count"] >= 1
    assert len(payload["downstream_records"]) == 1


def test_live_consumers_helper() -> None:
    hit = live_consumers_for_keeper_uid(
        "UID1",
        ksm_apps=[{"app_uid": "a", "records": ["UID1"]}],
    )
    assert hit["consumer_count"] == 1
