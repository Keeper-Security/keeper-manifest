"""Fail-before regression tests for all 6 Class B twin-input collision fixes."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.ksm.models_ksm import KsmManifestV1
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.indexing import index_unique, insert_unique
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.providers._commander_handlers import rotation as rotation_mod
from keeper_manifest.providers._commander_handlers._ksm_helpers import (
    _build_ksm_desired_indexes,
)
from keeper_manifest.providers._commander_handlers._vault_records import (
    plan_sidecar_reconciliations_for_provider,
)
from keeper_manifest.providers._commander_mixins.vault import _VaultMixin


def test_indexing_helpers_reject_duplicates() -> None:
    d: dict[str, int] = {}
    insert_unique(d, "a", 1, error_factory=lambda k, a, b: ValueError(f"{k}:{a}:{b}"))
    with pytest.raises(ValueError, match="a:1:2"):
        insert_unique(d, "a", 2, error_factory=lambda k, a, b: ValueError(f"{k}:{a}:{b}"))
    with pytest.raises(ValueError, match="dup"):
        index_unique(
            [{"id": "x"}, {"id": "x"}],
            key_fn=lambda r: r["id"],
            error_factory=lambda k, _a, _b: ValueError(f"dup:{k}"),
        )


def test_ksm_manifest_and_desired_indexes_reject_twin_clients_and_apps() -> None:
    with pytest.raises(ValidationError, match="duplicate client"):
        KsmManifestV1.model_validate(
            {
                "schema": "keeper-ksm.v1",
                "apps": [{"uid_ref": "app1", "name": "Payments"}],
                "clients": [
                    {
                        "uid_ref": "c1",
                        "app_uid_ref": "keeper-ksm:apps:app1",
                        "name": "Runner",
                    },
                    {
                        "uid_ref": "c2",
                        "app_uid_ref": "keeper-ksm:apps:app1",
                        "name": "runner",
                    },
                ],
            }
        )
    with pytest.raises(CapabilityError, match="duplicate KSM application name"):
        _build_ksm_desired_indexes(
            {
                "apps": [
                    {"uid_ref": "app1", "name": "Payments"},
                    {"uid_ref": "app2", "name": "payments"},
                ]
            }
        )
    with pytest.raises(CapabilityError, match="duplicate KSM client key"):
        _build_ksm_desired_indexes(
            {
                "clients": [
                    {
                        "uid_ref": "c1",
                        "app_uid_ref": "keeper-ksm:apps:app1",
                        "name": "Runner",
                    },
                    {
                        "uid_ref": "c2",
                        "app_uid_ref": "keeper-ksm:apps:app1",
                        "name": "runner",
                    },
                ]
            }
        )


def test_sidecar_planner_rejects_duplicate_uid_ref_changes() -> None:
    manifest = {
        "name": "dup-ref-test",
        "resources": [
            {
                "uid_ref": "res.app",
                "type": "pamMachine",
                "title": "app",
                "workflow_settings": {"checkout_needed": True},
            }
        ],
    }
    duplicate_changes = [
        Change(
            kind=ChangeKind.UPDATE,
            uid_ref="res.app",
            resource_type="pamMachine",
            title="app",
            keeper_uid="UidKeep123456789012345",
        ),
        Change(
            kind=ChangeKind.DELETE,
            uid_ref="res.app",
            resource_type="pamMachine",
            title="app",
            keeper_uid="UidDel1234567890123456",
        ),
    ]
    rows = plan_sidecar_reconciliations_for_provider(object(), manifest, [], duplicate_changes)
    wf_rows = [r for r in rows if r.resource_type == "pam_workflow_settings"]
    assert len(wf_rows) == 1
    assert wf_rows[0].kind is ChangeKind.CONFLICT
    assert "duplicate plan changes share uid_ref='res.app'" in (wf_rows[0].reason or "")


def test_shared_folder_members_by_email_rejects_casefolded_duplicates() -> None:
    with pytest.raises(CapabilityError, match="duplicate shared folder member email"):
        _VaultMixin._vault_shared_folder_members_by_email(
            [
                {"email": "Alice@example.com", "manage_records": True},
                {"email": "alice@example.com", "manage_users": True},
            ]
        )


def test_read_gateway_discovery_rules_rejects_duplicate_rule_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeListCmd:
        def execute(self, _params: Any, **_kwargs: Any) -> dict[str, Any]:
            return {
                "rules": [
                    {"rule_id": "rule-1", "action": "allow"},
                    {"rule_id": "rule-1", "action": "deny"},
                ]
            }

    class _FakeMod:
        PAMGatewayActionDiscoverRuleListCommand = _FakeListCmd

    monkeypatch.setattr(rotation_mod.importlib, "import_module", lambda _name: _FakeMod)
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="dr1",
        resource_type="pam_discovery_rule",
        title="rule-1",
    )
    with pytest.raises(CapabilityError, match="duplicate gateway discovery rule_id 'rule-1'"):
        rotation_mod._read_gateway_discovery_rules(
            object(), gateway="gw-1", configuration_uid=None, change=change
        )


def test_rotation_script_title_fallback_refuses_marked_live_record(tmp_path: Path) -> None:
    script = tmp_path / "rot.sh"
    script.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    manifest = {
        "name": "p",
        "manifest_path": str(tmp_path / "manifest.yaml"),
        "resources": [
            {
                "uid_ref": "r1",
                "type": "pamMachine",
                "title": "host",
                "users": [
                    {
                        "type": "pamUser",
                        "title": "svc",
                        "scripts": [{"file": script.name}],
                    }
                ],
            }
        ],
    }
    live = [
        LiveRecord(
            keeper_uid="ForeignUid123456789012",
            title="svc",
            resource_type="pamUser",
            marker={"uid_ref": "foreign.user", "manager": "other-tool"},
            owned=False,
        )
    ]
    rows = plan_sidecar_reconciliations_for_provider(object(), manifest, live, [])
    script_rows = [r for r in rows if r.resource_type == "pam_rotation_script"]
    assert len(script_rows) == 1
    assert script_rows[0].kind is ChangeKind.CONFLICT
    assert "marker.uid_ref" in (script_rows[0].reason or "")


def test_resource_attachment_title_fallback_refuses_marked_live_record(tmp_path: Path) -> None:
    att = tmp_path / "cert.pem"
    att.write_text("CERT", encoding="utf-8")
    manifest = {
        "name": "p",
        "manifest_path": str(tmp_path / "manifest.yaml"),
        "resources": [
            {
                "type": "pamMachine",
                "title": "host",
                "attachments": [att.name],
            }
        ],
    }
    live = [
        LiveRecord(
            keeper_uid="ForeignHost12345678901",
            title="host",
            resource_type="pamMachine",
            marker={"uid_ref": "foreign.host", "manager": "other-tool"},
            owned=False,
        )
    ]
    rows = plan_sidecar_reconciliations_for_provider(object(), manifest, live, [])
    att_rows = [r for r in rows if r.resource_type == "pam_resource_attachment"]
    assert len(att_rows) == 1
    assert att_rows[0].kind is ChangeKind.CONFLICT
    assert "marker.uid_ref" in (att_rows[0].reason or "")
