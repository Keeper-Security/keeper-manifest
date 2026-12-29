"""Tests for schema↔plan↔apply field disposition contract and bijection gate."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.field_dispositions import (
    FIELD_DISPOSITIONS,
    FieldDisposition,
    sidecar_resource_types,
)
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models import (
    Manifest,
    PamConfigurationLocal,
    PamDatabase,
    PamMachine,
    PamUser,
)
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers._commander_handlers._pam_core_apply import (
    _SIDECAR_RESOURCE_TYPES,
    _PamCoreApplyMixin,
)
from keeper_manifest.providers._commander_handlers._vault_records import (
    plan_sidecar_reconciliations_for_provider,
)
from scripts.security import check_schema_field_dispositions as gate

REPO_ROOT = Path(__file__).resolve().parents[3]
TUNNEL_UID = "AbCdEfGhIjKlMnOpQrStUv"


def _copy_gate_inputs(tmp_path: Path) -> Path:
    for rel in (
        "src/keeper_manifest/core/models.py",
        "src/keeper_manifest/core/field_dispositions.py",
        "src/keeper_manifest/core/_diff_fields.py",
        "src/keeper_manifest/providers/_commander_handlers/_pam_core_apply.py",
        "src/keeper_manifest/providers/_commander_handlers/_vault_records.py",
    ):
        dest = tmp_path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dest)
    return tmp_path


def test_real_repo_passes_schema_field_dispositions_gate() -> None:
    assert gate.check_repo(REPO_ROOT) == []
    assert "pam_saas_plugin" not in _SIDECAR_RESOURCE_TYPES
    assert sidecar_resource_types() == _SIDECAR_RESOURCE_TYPES


def test_gate_fails_on_unregistered_model_field(tmp_path: Path) -> None:
    root = _copy_gate_inputs(tmp_path)
    models_path = root / "src/keeper_manifest/core/models.py"
    text = models_path.read_text(encoding="utf-8")
    models_path.write_text(
        text.replace(
            "    provider_region: str | None = None\n",
            "    provider_region: str | None = None\n    planted_unregistered: str | None = None\n",
            1,
        ),
        encoding="utf-8",
    )
    errors = gate.check_repo(root)
    assert any("planted_unregistered" in err for err in errors)


def test_gate_fails_on_policy_field_missing_from_diff_ignored(tmp_path: Path) -> None:
    root = _copy_gate_inputs(tmp_path)
    diff_path = root / "src/keeper_manifest/core/_diff_fields.py"
    text = diff_path.read_text(encoding="utf-8")
    diff_path.write_text(text.replace('        "secret_class",\n', "", 1), encoding="utf-8")
    errors = gate.check_repo(root)
    assert any("secret_class" in err and "_DIFF_IGNORED_FIELDS" in err for err in errors)


def test_gate_fails_on_sidecar_missing_from_standalone_dispatch(tmp_path: Path) -> None:
    root = _copy_gate_inputs(tmp_path)
    apply_path = root / "src/keeper_manifest/providers/_commander_handlers/_pam_core_apply.py"
    text = apply_path.read_text(encoding="utf-8")
    apply_path.write_text(
        text.replace(
            'if "pam_tunnel_settings" in actionable_types:',
            'if "pam_removed_sidecar" in actionable_types:',
            1,
        ),
        encoding="utf-8",
    )
    errors = gate.check_repo(root)
    assert any("pam_tunnel_settings" in err and "standalone_dispatch" in err for err in errors)


def test_field_disposition_entry_rejects_missing_sidecar_type() -> None:
    for fields in FIELD_DISPOSITIONS.values():
        for entry in fields.values():
            if entry.disposition is FieldDisposition.SIDECAR:
                assert entry.sidecar_resource_type


def test_unsupported_fields_rejected_in_models() -> None:
    with pytest.raises(ValidationError, match="resources\\[\\]\\.scripts"):
        PamMachine.model_validate(
            {
                "uid_ref": "m1",
                "type": "pamMachine",
                "title": "host",
                "scripts": [{"file": "rotate.sh"}],
            }
        )
    with pytest.raises(ValidationError, match="pam_configurations\\[\\]\\.scripts"):
        PamConfigurationLocal.model_validate(
            {
                "uid_ref": "cfg1",
                "environment": "local",
                "scripts": [{"id": "hook"}],
            }
        )
    with pytest.raises(ValidationError, match="pam_configurations\\[\\]\\.attachments"):
        PamConfigurationLocal.model_validate(
            {
                "uid_ref": "cfg1",
                "environment": "local",
                "attachments": ["cert.pem"],
            }
        )
    with pytest.raises(ValidationError, match="pamUser\\.attachments"):
        PamUser.model_validate(
            {
                "type": "pamUser",
                "title": "svc",
                "attachments": ["key.pem"],
            }
        )
    for bad_user in (
        {"uid_ref": "u1", "type": "pamUser", "title": "u", "scripts": [{"file": "a.sh"}]},
        {
            "uid_ref": "u1",
            "type": "pamUser",
            "title": "u",
            "rotation_scripts": [{"script_uid": TUNNEL_UID}],
        },
        {
            "uid_ref": "u1",
            "type": "pamUser",
            "title": "u",
            "script_archive_record_uid": TUNNEL_UID,
        },
    ):
        with pytest.raises(ValidationError, match="top-level users"):
            Manifest.model_validate({"version": "1", "name": "p", "users": [bad_user]})


def test_unsupported_fields_emit_conflict_for_raw_dicts() -> None:
    raw_manifest = {
        "version": "1",
        "name": "p",
        "pam_configurations": [
            {
                "uid_ref": "cfg1",
                "environment": "local",
                "scripts": [{"id": "h1"}],
                "attachments": ["a.pem"],
            }
        ],
        "resources": [
            {
                "uid_ref": "m1",
                "type": "pamMachine",
                "title": "host",
                "scripts": [{"file": "r.sh"}],
                "users": [
                    {
                        "uid_ref": "nu1",
                        "type": "pamUser",
                        "title": "svc",
                        "attachments": ["k.pem"],
                    }
                ],
            }
        ],
        "users": [
            {
                "uid_ref": "tu1",
                "type": "pamUser",
                "title": "top",
                "scripts": [{"file": "t.sh"}],
                "rotation_scripts": [{"script_uid": TUNNEL_UID}],
                "script_archive_record_uid": TUNNEL_UID,
            }
        ],
    }
    rows = plan_sidecar_reconciliations_for_provider(object(), raw_manifest, [], [])
    conflicts = [r for r in rows if r.kind is ChangeKind.CONFLICT]
    reasons = "\n".join(r.reason or "" for r in conflicts)
    assert "pam_configurations[].scripts" in reasons
    assert "pam_configurations[].attachments" in reasons
    assert "resources[].scripts" in reasons
    assert "pamUser.attachments" in reasons
    assert "top-level users[].scripts" in reasons
    assert "top-level users[].rotation_scripts" in reasons
    assert "top-level users[].script_archive_record_uid" in reasons


def test_tunnel_settings_sidecar_conflict_on_symbolic_ref_and_update_on_valid_uid() -> None:
    live = [
        LiveRecord(
            keeper_uid="DbRecUid12345678901234",
            title="db-prod",
            resource_type="pamDatabase",
            marker=encode_marker(uid_ref="db1", manifest="p", resource_type="pamDatabase"),
            owned=True,
        )
    ]
    bad_db = PamDatabase.model_validate(
        {
            "uid_ref": "db1",
            "type": "pamDatabase",
            "title": "db-prod",
            "database_type": "postgresql",
            "tunnel_settings": {
                "db_proxy_enabled": True,
                "db_proxy_uid_ref": "ref.tunnel.symbolic",
                "db_proxy_local_port": 15432,
            },
        }
    )
    bad_manifest = Manifest(version="1", name="p", resources=[bad_db])
    bad_rows = plan_sidecar_reconciliations_for_provider(object(), bad_manifest, live, [])
    ts_bad = [r for r in bad_rows if r.resource_type == "pam_tunnel_settings"]
    assert len(ts_bad) == 1
    assert ts_bad[0].kind is ChangeKind.CONFLICT

    good_db = bad_db.model_copy(
        update={
            "tunnel_settings": bad_db.tunnel_settings.model_copy(
                update={"db_proxy_uid_ref": TUNNEL_UID}
            )
        }
    )
    good_manifest = Manifest(version="1", name="p", resources=[good_db])
    good_rows = plan_sidecar_reconciliations_for_provider(object(), good_manifest, live, [])
    ts_good = [r for r in good_rows if r.resource_type == "pam_tunnel_settings"]
    assert len(ts_good) == 1
    assert ts_good[0].kind is ChangeKind.UPDATE
    assert ts_good[0].after["readback_status"] == "unverified-live"
    assert ts_good[0].after["db_proxy_local_port_applied"] is False
    assert len(str(ts_good[0].after["desired_digest"])) == 64


def test_standalone_workflow_and_tunnel_sidecar_apply(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.providers._commander_handlers import _pam_core_apply as apply_mod

    monkeypatch.setattr(apply_mod, "_ensure_pam_workflow_config_commands_available", lambda: None)

    manifest_source = {
        "name": "sidecar-standalone",
        "resources": [
            {
                "uid_ref": "m1",
                "type": "pamMachine",
                "title": "web",
                "workflow_settings": {"approvals_needed": 1, "checkout_needed": True},
            },
            {
                "uid_ref": "db1",
                "type": "pamDatabase",
                "title": "pg",
                "database_type": "postgresql",
                "tunnel_settings": {
                    "db_proxy_enabled": True,
                    "db_proxy_uid_ref": TUNNEL_UID,
                    "db_proxy_local_port": 15432,
                },
            },
        ],
    }
    live = [
        LiveRecord(
            keeper_uid="MaChInEuId123456789012",
            title="web",
            resource_type="pamMachine",
            marker=encode_marker(
                uid_ref="m1", manifest="sidecar-standalone", resource_type="pamMachine"
            ),
            owned=True,
        ),
        LiveRecord(
            keeper_uid="DbReCoRdUiD12345678901",
            title="pg",
            resource_type="pamDatabase",
            marker=encode_marker(
                uid_ref="db1", manifest="sidecar-standalone", resource_type="pamDatabase"
            ),
            owned=True,
        ),
    ]

    class _Fake(_PamCoreApplyMixin):
        def __init__(self) -> None:
            self.cmds: list[list[str]] = []

        def _get_manifest_source(self) -> dict[str, Any]:
            return manifest_source

        def _get_apply_manifest_path(self) -> None:
            return None

        def _detect_unsupported_capabilities(self, *_a: Any, **_kw: Any) -> list[str]:
            return []

        def _rotation_apply_is_enabled(self) -> bool:
            return False

        def _ensure_keepercommander_version_for_apply(self) -> None:
            pass

        def _manifest_source_is_ai_agent(self, *_a: Any) -> bool:
            return False

        def _manifest_source_is_nhi(self, *_a: Any) -> bool:
            return False

        def _discover(self) -> list[LiveRecord]:
            return live

        def _run_cmd(self, argv: list[str]) -> str:
            self.cmds.append(list(argv))
            if argv[:3] == ["pam", "workflow", "read"]:
                return json.dumps(
                    {"approvers": [{"type": "user", "email": "approver@example.com"}]}
                )
            return ""

    fake = _Fake()
    sidecars = plan_sidecar_reconciliations_for_provider(fake, manifest_source, live, [])
    plan = build_plan("sidecar-standalone", sidecars, [c.uid_ref for c in sidecars if c.uid_ref])
    outcomes = fake.apply_plan(plan, dry_run=False)
    assert any(cmd[:3] == ["pam", "workflow", "update"] for cmd in fake.cmds)
    assert ["pam", "tunnel", "edit", TUNNEL_UID, "--keeper-db-proxy", "on"] in fake.cmds
    assert {o.details.get("sidecar") for o in outcomes} == {
        "pam_workflow_settings",
        "pam_tunnel_settings",
    }
    ts_outcome = next(o for o in outcomes if o.details.get("sidecar") == "pam_tunnel_settings")
    assert ts_outcome.details["db_proxy_local_port_applied"] is False
    assert ts_outcome.details["readback_status"] == "unverified-live"


def test_workflow_settings_sidecar_rejects_foreign_or_unowned_live_record() -> None:
    live = [
        LiveRecord(
            keeper_uid="ForeignUid123456789012",
            title="web",
            resource_type="pamMachine",
            marker={"uid_ref": "m1", "manager": "other-tool"},
            owned=True,
        ),
        LiveRecord(
            keeper_uid="UnownedUid123456789012",
            title="db",
            resource_type="pamDatabase",
            marker=encode_marker(uid_ref="db1", manifest="p", resource_type="pamDatabase"),
            owned=False,
        ),
    ]
    manifest = Manifest.model_validate(
        {
            "version": "1",
            "name": "p",
            "resources": [
                {
                    "uid_ref": "m1",
                    "type": "pamMachine",
                    "title": "web",
                    "workflow_settings": {"checkout_needed": True},
                },
                {
                    "uid_ref": "db1",
                    "type": "pamDatabase",
                    "title": "db",
                    "database_type": "postgresql",
                    "workflow_settings": {"require_mfa": True},
                },
            ],
        }
    )
    rows = plan_sidecar_reconciliations_for_provider(object(), manifest, live, [])
    wf_rows = [r for r in rows if r.resource_type == "pam_workflow_settings"]
    assert len(wf_rows) == 2
    assert all(r.kind is ChangeKind.CONFLICT for r in wf_rows)
    assert ChangeKind.CONFLICT in {r.kind for r in wf_rows}
    assert any("foreign manager" in (r.reason or "") for r in wf_rows)
    assert any("owned=False" in (r.reason or "") for r in wf_rows)
