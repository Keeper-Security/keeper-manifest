"""Focused unit tests for core/ + cli/ first-class sidecar plan contract."""

from __future__ import annotations

import io
from pathlib import Path
from types import SimpleNamespace

import click
import pytest
from rich.console import Console

from keeper_manifest.cli import renderer as renderer_module
from keeper_manifest.cli._plan.build import build_plan as cli_build_plan
from keeper_manifest.cli.plan_output import _plan_to_dict
from keeper_manifest.cli.renderer import RichRenderer
from keeper_manifest.core.boundaries.untrusted_input import serialize_prepared_plan
from keeper_manifest.core.diff import (
    _DIFF_IGNORED_FIELDS,
    Change,
    ChangeKind,
    _field_diff_pam_user,
    _field_diff_vault_login,
    compute_diff,
)
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord, Provider
from keeper_manifest.core.models import Manifest, PamUser
from keeper_manifest.core.planner import Plan, PreparedPlan, build_plan, plan_intent_matches


def _sample_script_change(
    *,
    kind: ChangeKind = ChangeKind.UPDATE,
    sha256: str = "a" * 64,
    retention: str = "unlink_sole_link_gc_risk",
    archive_uid: str | None = None,
    reason: str = (
        "Replacing rotation script triggers sole-link Keeper Cloud server GC; "
        "set script_archive_record_uid to retain prior version."
    ),
) -> Change:
    return Change(
        kind=kind,
        uid_ref="user.root:script:rotate.sh",
        resource_type="pam_rotation_script",
        title="rotate.sh",
        keeper_uid="U" * 22,
        before={"file_uid": "F" * 22, "name": "rotate.sh", "size": 12, "sha256": "b" * 64},
        after={
            "target_uid": "U" * 22,
            "target_uid_ref": "user.root",
            "logical_key": "rotate.sh",
            "source_path": "/tmp/rotate.sh",
            "source_sha256": sha256,
            "source_size": 24,
            "script_command": "run",
            "additional_credentials_uid_refs": [],
            "resolved_credential_uids": ["C" * 22],
            "retention": retention,
            "script_archive_record_uid": archive_uid,
            "live_file_uid": "F" * 22,
            "operation": "replace",
        },
        reason=reason,
        revision=1,
    )


def test_provider_default_plan_sidecar_reconciliations_returns_empty() -> None:
    class _MinimalProvider(Provider):
        def discover(self) -> list[LiveRecord]:
            return []

        def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list:  # noqa: ARG002
            return []

        def unsupported_capabilities(self, manifest: object) -> list[str]:  # noqa: ARG002
            return []

        def check_tenant_bindings(self, manifest: object) -> list[str]:  # noqa: ARG002
            return []

    assert _MinimalProvider().plan_sidecar_reconciliations(object(), [], []) == []


def test_pam_user_model_accepts_script_archive_record_uid() -> None:
    archive_uid = "Q" * 22
    default_user = PamUser(type="pamUser", title="root")
    assert default_user.script_archive_record_uid is None

    archived_user = PamUser(
        type="pamUser",
        title="root",
        script_archive_record_uid=archive_uid,
    )
    assert archived_user.script_archive_record_uid == archive_uid


def test_diff_ignored_fields_and_pam_user_ignores_sidecar_fields() -> None:
    assert "script_archive_record_uid" in _DIFF_IGNORED_FIELDS
    assert "rotation_scripts" in _DIFF_IGNORED_FIELDS
    changed = _field_diff_pam_user(
        {"title": "root"},
        {
            "title": "root",
            "rotation_scripts": [{"script_uid": "S" * 22}],
            "script_archive_record_uid": "Q" * 22,
        },
    )
    assert changed == []


def test_vault_login_write_only_pincode_casefold_match_and_drift() -> None:
    # Blank live pinCode must promote to desired value (no spurious UPDATE).
    live_blank = {
        "title": "bank",
        "fields": [{"type": "pinCode", "label": "pin", "value": [""]}],
    }
    desired = {
        "title": "bank",
        "fields": [{"type": "pinCode", "label": "pin", "value": ["1234"]}],
    }
    assert _field_diff_vault_login(live_blank, desired) == []

    # Non-blank live pinCode that differs from desired must still report drift.
    live_drift = {
        "title": "bank",
        "fields": [{"type": "pinCode", "label": "pin", "value": ["9999"]}],
    }
    assert _field_diff_vault_login(live_drift, desired) == ["fields"]


def test_compute_diff_omits_noop_rotation_scripts_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    from keeper_manifest.providers import commander_version

    monkeypatch.setattr(commander_version, "supports_rotation_info_json", lambda: False)
    manifest = Manifest.model_validate(
        {
            "version": "1",
            "name": "sidecar-test",
            "resources": [
                {
                    "uid_ref": "res.host",
                    "type": "pamMachine",
                    "title": "host",
                    "users": [
                        {
                            "uid_ref": "user.root",
                            "type": "pamUser",
                            "title": "root",
                            "rotation_scripts": [{"script_uid": "S" * 22}],
                        }
                    ],
                }
            ],
        }
    )
    changes = compute_diff(manifest, [])
    assert not any(
        c.kind is ChangeKind.NOOP and "rotation_scripts readback" in (c.reason or "")
        for c in changes
    )


def test_cli_build_plan_appends_sidecar_rows_and_binds_prepared_plan(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text("version: '1'\nname: demo\n", encoding="utf-8")

    observed_args: list[tuple[object, object, list[Change]]] = []
    sidecar = _sample_script_change()
    base_noop = Change(
        kind=ChangeKind.NOOP,
        uid_ref="user.root",
        resource_type="pamUser",
        title="root",
        keeper_uid="U" * 22,
    )
    sentinel_live = [LiveRecord(keeper_uid="U" * 22, title="root", resource_type="pamUser")]

    class _Provider:
        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

        def plan_sidecar_reconciliations(
            self,
            manifest: object,
            live_records: list[LiveRecord],
            changes: list[Change],
        ) -> list[Change]:
            observed_args.append((manifest, live_records, list(changes)))
            return [sidecar]

    bundle = SimpleNamespace(
        manifest_name="demo",
        order=["user.root"],
        live=sentinel_live,
        provider=_Provider(),
        k8s_eso=None,
        terraform=None,
    )
    runtime = SimpleNamespace(
        _load_plan_context=lambda _ctx, _p: bundle,
        _dispatch_plan_changes=lambda _ctx, _p, _b, *, allow_delete: ([base_noop], "manifest-obj"),  # noqa: ARG005
        OwnershipError=OwnershipError,
        CapabilityError=CapabilityError,
        EXIT_CAPABILITY=4,
        _echo_capability_error=lambda *_a: None,
        Change=Change,
        ChangeKind=ChangeKind,
        core_build_plan=build_plan,
    )
    ctx = click.Context(click.Command("plan"), obj={})
    plan = cli_build_plan(runtime, ctx, manifest_path, allow_delete=False)

    assert len(observed_args) == 1
    assert observed_args[0][0] == "manifest-obj"
    assert observed_args[0][1] is sentinel_live
    assert observed_args[0][2] == [base_noop]
    assert not plan.is_clean
    assert plan.updates == [sidecar]

    prepared = PreparedPlan.from_plan(plan)
    text, digest = serialize_prepared_plan(prepared, tenant_id="tenant-1")
    assert '"schema": "keeper-manifest.prepared-plan.v1"' in text
    assert len(digest) == 64

    # Mutating source_sha256, retention, or script_archive_record_uid changes step_digest
    # and fails plan_intent_matches.
    for mutated in (
        _sample_script_change(sha256="c" * 64),
        _sample_script_change(retention="archived_to_private_record"),
        _sample_script_change(archive_uid="Q" * 22),
    ):
        other_plan = build_plan("demo", [base_noop, mutated], ["user.root"])
        other_prepared = PreparedPlan.from_plan(other_plan)
        assert other_prepared.steps[0].step_digest != prepared.steps[0].step_digest
        assert not plan_intent_matches(prepared, other_plan)


def test_render_plan_displays_sidecar_metadata_and_json_keeps_full_sha(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        renderer_module,
        "_console",
        lambda: Console(file=io.StringIO(), width=240, force_terminal=False, record=True),
    )
    sha_full = "deadbeef" * 8
    archive_uid = "AbCdEfGhIjKlMnOpQrSt12"
    script_change = _sample_script_change(
        sha256=sha_full,
        retention="archived_to_private_record",
        archive_uid=archive_uid,
        reason="archiving prior script to private record",
    )
    attachment_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="res.host:attachment:cfg.txt",
        resource_type="pam_resource_attachment",
        title="cfg.txt",
        keeper_uid="R" * 22,
        after={"source_sha256": sha_full, "source_size": 10, "operation": "replace"},
        reason="attachment bytes changed",
    )
    folder_perm_conflict = Change(
        kind=ChangeKind.CONFLICT,
        uid_ref="sf.res:permission:ops@example.com",
        resource_type="pam_folder_permission",
        title="ops@example.com",
        keeper_uid="S" * 22,
        reason="unverified folder permission drift",
    )
    plan = Plan(
        manifest_name="sidecar-render",
        changes=[script_change, attachment_change, folder_perm_conflict],
        order=[script_change.uid_ref or "", attachment_change.uid_ref or ""],
    )

    rendered = RichRenderer().render_plan(plan)
    rendered_flat = " ".join(rendered.replace("│", " ").split())
    assert f"sha256={sha_full[:12]}" in rendered_flat
    assert sha_full not in rendered_flat
    assert "retention=archived_to_private_record" in rendered_flat
    assert f"script_archive_record_uid={archive_uid}" in rendered_flat
    assert "archiving prior script to private record" in rendered_flat
    assert "attachment bytes changed" in rendered_flat
    assert "conflict:" in rendered_flat
    assert "unverified folder permission drift" in rendered_flat

    json_dict = _plan_to_dict(plan)
    script_json = next(
        c for c in json_dict["changes"] if c["resource_type"] == "pam_rotation_script"
    )
    assert script_json["after"]["source_sha256"] == sha_full
    assert script_json["after"]["retention"] == "archived_to_private_record"
    assert script_json["after"]["script_archive_record_uid"] == archive_uid


def test_cli_build_plan_rejects_duplicate_sidecar_actionable_rows(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.yaml"
    manifest_path.write_text("version: '1'\nname: demo\n", encoding="utf-8")

    dup1 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="res.app:attachment:cfg.txt",
        resource_type="pam_resource_attachment",
        title="app: cfg.txt",
        after={"source_sha256": "a" * 64},
    )
    dup2 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="res.app:attachment:cfg.txt",
        resource_type="pam_resource_attachment",
        title="app: CFG.TXT",
        after={"source_sha256": "a" * 64},
    )

    class _Provider:
        def unsupported_capabilities(self, _manifest: object) -> list[str]:
            return []

        def plan_sidecar_reconciliations(
            self,
            _manifest: object,
            _live_records: list[LiveRecord],
            _changes: list[Change],
        ) -> list[Change]:
            return [dup1, dup2]

    bundle = SimpleNamespace(
        manifest_name="demo",
        order=[],
        live=[],
        provider=_Provider(),
        k8s_eso=None,
        terraform=None,
    )
    runtime = SimpleNamespace(
        _load_plan_context=lambda _ctx, _p: bundle,
        _dispatch_plan_changes=lambda _ctx, _p, _b, *, allow_delete: ([], "manifest-obj"),  # noqa: ARG005
        OwnershipError=OwnershipError,
        CapabilityError=CapabilityError,
        EXIT_CAPABILITY=4,
        _echo_capability_error=lambda *_a: None,
        Change=Change,
        ChangeKind=ChangeKind,
        core_build_plan=build_plan,
    )
    ctx = click.Context(click.Command("plan"), obj={})
    plan = cli_build_plan(runtime, ctx, manifest_path, allow_delete=False)
    assert not plan.is_clean
    assert plan.creates == []
    assert len(plan.conflicts) == 1
    assert "duplicate actionable plan identity" in (plan.conflicts[0].reason or "")


def test_apply_folder_permissions_rejects_duplicate_and_conflict_rows() -> None:
    from keeper_manifest.providers._commander_handlers._pam_core_apply import (
        _apply_planned_folder_permissions,
    )

    calls: list[dict[str, object]] = []

    class _Owner:
        def _share_folder_to_grantee(self, **kwargs: object) -> None:
            calls.append(kwargs)

    row1 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="sf.res:permission:ops@example.com",
        resource_type="pam_folder_permission",
        title="resources:ops@example.com",
        keeper_uid="F" * 22,
        after={
            "folder_uid": "F" * 22,
            "grantee": "ops@example.com",
            "manage_records": True,
            "manage_users": False,
        },
    )
    row2 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="sf.res:permission:OPS@example.com",
        resource_type="pam_folder_permission",
        title="resources:OPS@example.com",
        keeper_uid="F" * 22,
        after={
            "folder_uid": "F" * 22,
            "grantee": "OPS@example.com",
            "manage_records": False,
            "manage_users": False,
        },
    )
    with pytest.raises(CapabilityError, match="duplicate planned row"):
        _apply_planned_folder_permissions(_Owner(), [row1, row2], dry_run=False)
    assert calls == []

    conflict_row = Change(
        kind=ChangeKind.CONFLICT,
        uid_ref="sf.res:permission:ops@example.com",
        resource_type="pam_folder_permission",
        title="resources:ops@example.com",
        keeper_uid="F" * 22,
        reason="duplicate desired folder permission entries",
    )
    with pytest.raises(CapabilityError, match="conflicted plan row"):
        _apply_planned_folder_permissions(_Owner(), [conflict_row], dry_run=False)
    assert calls == []
