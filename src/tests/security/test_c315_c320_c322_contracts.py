"""Regression tests for C315 (ESO orphan Secret), C320/C322 (PAM workflow), and C321 (ESO native UID)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1, load_k8s_eso_manifest
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers.k8s_eso_provider import (
    OWNERSHIP_LABEL_KEY,
    OWNERSHIP_MANAGED_BY_VALUE,
    OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION,
    K8sEsoProvider,
    _manifest_identity,
    _verify_target_secrets_safe,
)
from keeper_manifest.providers.pam_workflow_argv import build_pam_workflow_apply_argvs

_VALID_UID = "AAAAAAAAAAAAAAAAAAAAAQ"


def _eso_doc(*, adopt: bool = False, uid: str = _VALID_UID) -> dict[str, Any]:
    return {
        "schema": "keeper-k8s-eso.v1",
        "eso_stores": [
            {
                "name": "store-a",
                "ks_uid": "ksm-secret",
                "namespace": "app-ns",
                "allowed_namespaces": ["app-ns"],
            }
        ],
        "external_secrets": [
            {
                "name": "es-db",
                "store_ref": "store-a",
                "target_k8s_secret": "existing-db",  # pragma: allowlist secret
                "adopt_existing_secret": adopt,
                "data": [{"keeper_uid_ref": uid, "remote_key": "password"}],
            }
        ],
    }


def test_c321_rejects_alias_keeper_uid_ref() -> None:
    with pytest.raises(SchemaError, match="pattern|canonical native"):
        load_k8s_eso_manifest(_eso_doc(uid="keeper-vault:records:rec.db"))

    ok = load_k8s_eso_manifest(_eso_doc(uid=_VALID_UID))
    assert isinstance(ok, K8sEsoManifestV1)


def test_c315_create_refuses_orphan_and_forged_markers_allows_explicit_adopt() -> None:
    manifest = load_k8s_eso_manifest(_eso_doc(adopt=False))
    plan = K8sEsoProvider.offline_plan(manifest)
    desired_by_ref = {c.uid_ref or "": c.after for c in plan.ordered()}
    es_change = next(c for c in plan.ordered() if c.resource_type == "ExternalSecret")
    identity = _manifest_identity(manifest)

    # 1. Plain orphan Secret on CREATE -> refused.
    orphan_secret = {
        ("Secret", "app-ns", "existing-db"): {
            "kind": "Secret",
            "metadata": {"name": "existing-db", "namespace": "app-ns"},
        }
    }
    with pytest.raises(CapabilityError, match="refusing to CREATE ExternalSecret"):
        _verify_target_secrets_safe(
            manifest,
            [es_change],
            desired_by_uid_ref=desired_by_ref,
            reader=lambda _ns: orphan_secret,
            live_bindings={},
        )

    # 2. Forged managed-by label + matching manifest-identity annotation on CREATE -> refused.
    forged_markers = {
        ("Secret", "app-ns", "existing-db"): {
            "kind": "Secret",
            "metadata": {
                "name": "existing-db",
                "namespace": "app-ns",
                "labels": {OWNERSHIP_LABEL_KEY: OWNERSHIP_MANAGED_BY_VALUE},
                "annotations": {OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION: identity},
            },
        }
    }
    with pytest.raises(CapabilityError, match="refusing to CREATE ExternalSecret"):
        _verify_target_secrets_safe(
            manifest,
            [es_change],
            desired_by_uid_ref=desired_by_ref,
            reader=lambda _ns: forged_markers,
            live_bindings={},
        )

    # 3. Even ownerReferences on CREATE -> refused (no live ES UID exists yet).
    pre_owner_ref = {
        ("Secret", "app-ns", "existing-db"): {
            "kind": "Secret",
            "metadata": {
                "name": "existing-db",
                "namespace": "app-ns",
                "ownerReferences": [
                    {"kind": "ExternalSecret", "name": "es-db", "uid": "stale-uid"}
                ],
            },
        }
    }
    with pytest.raises(CapabilityError, match="refusing to CREATE ExternalSecret"):
        _verify_target_secrets_safe(
            manifest,
            [es_change],
            desired_by_uid_ref=desired_by_ref,
            reader=lambda _ns: pre_owner_ref,
            live_bindings={},
        )

    # 4. Explicit adopt_existing_secret: true on CREATE -> allowed.
    adopt_manifest = load_k8s_eso_manifest(_eso_doc(adopt=True))
    adopt_plan = K8sEsoProvider.offline_plan(adopt_manifest)
    adopt_desired = {c.uid_ref or "": c.after for c in adopt_plan.ordered()}
    adopt_change = next(c for c in adopt_plan.ordered() if c.resource_type == "ExternalSecret")
    _verify_target_secrets_safe(
        adopt_manifest,
        [adopt_change],
        desired_by_uid_ref=adopt_desired,
        reader=lambda _ns: orphan_secret,
        live_bindings={},
    )


def test_c315_update_requires_exact_live_owner_reference_uid() -> None:
    manifest = load_k8s_eso_manifest(_eso_doc(adopt=False))
    plan = K8sEsoProvider.offline_plan(manifest)
    desired_by_ref = {c.uid_ref or "": c.after for c in plan.ordered()}
    create_change = next(c for c in plan.ordered() if c.resource_type == "ExternalSecret")
    update_change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref=create_change.uid_ref,
        resource_type="ExternalSecret",
        title=create_change.title,
        after=create_change.after,
        manifest_name=create_change.manifest_name,
    )
    identity = _manifest_identity(manifest)
    live_bindings = {update_change.uid_ref or "": ("es-live-uid-123", "rv-1")}

    # 1. Wrong/stale ownerReferences UID on UPDATE -> refused.
    stale_owner = {
        ("Secret", "app-ns", "existing-db"): {
            "kind": "Secret",
            "metadata": {
                "name": "existing-db",
                "namespace": "app-ns",
                "ownerReferences": [
                    {"kind": "ExternalSecret", "name": "es-db", "uid": "unrelated-stale-uid"}
                ],
            },
        }
    }
    with pytest.raises(CapabilityError, match="without matching ownerReferences UID"):
        _verify_target_secrets_safe(
            manifest,
            [update_change],
            desired_by_uid_ref=desired_by_ref,
            reader=lambda _ns: stale_owner,
            live_bindings=live_bindings,
        )

    # 2. Forged labels/annotations alone on UPDATE -> refused.
    forged_labels = {
        ("Secret", "app-ns", "existing-db"): {
            "kind": "Secret",
            "metadata": {
                "name": "existing-db",
                "namespace": "app-ns",
                "labels": {OWNERSHIP_LABEL_KEY: OWNERSHIP_MANAGED_BY_VALUE},
                "annotations": {OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION: identity},
            },
        }
    }
    with pytest.raises(CapabilityError, match="without matching ownerReferences UID"):
        _verify_target_secrets_safe(
            manifest,
            [update_change],
            desired_by_uid_ref=desired_by_ref,
            reader=lambda _ns: forged_labels,
            live_bindings=live_bindings,
        )

    # 3. Exact matching ownerReferences (kind, name, uid) on UPDATE -> allowed.
    exact_owner = {
        ("Secret", "app-ns", "existing-db"): {
            "kind": "Secret",
            "metadata": {
                "name": "existing-db",
                "namespace": "app-ns",
                "ownerReferences": [
                    {"kind": "ExternalSecret", "name": "es-db", "uid": "es-live-uid-123"}
                ],
            },
        }
    }
    _verify_target_secrets_safe(
        manifest,
        [update_change],
        desired_by_uid_ref=desired_by_ref,
        reader=lambda _ns: exact_owner,
        live_bindings=live_bindings,
    )


def _make_c320_fake_provider(
    monkeypatch: pytest.MonkeyPatch,
    *,
    create_out: str = "Workflow created",
    read_out: Any = None,
) -> Any:
    from keeper_manifest.providers._commander_handlers import _pam_core_apply as mod

    monkeypatch.setattr(mod, "_ensure_pam_workflow_config_commands_available", lambda: None)
    monkeypatch.setattr(
        mod,
        "_resolve_post_import_tuning_argvs",
        lambda *_a, **_kw: {
            "res.db": [
                ["pam", "workflow", "create", _VALID_UID, "-n", "1", "-u", "alice@example.com"]
            ]
        },
    )
    monkeypatch.setattr(mod, "_preview_post_import_tuning_argvs", lambda *_a, **_kw: [])
    monkeypatch.setattr(mod, "_db_proxy_post_import_argvs", lambda *_a, **_kw: [])
    monkeypatch.setattr(mod, "_manifest_subfolder_paths_by_ref", lambda *_a, **_kw: {})
    monkeypatch.setattr(
        mod,
        "_is_default_write_marker_fn",
        lambda *_a, **_kw: False,
    )
    monkeypatch.setattr(
        mod,
        "_index_live_records_for_title_matching",
        lambda recs: ({("pamMachine", "DB"): list(recs)}, {"DB": list(recs)}),
    )

    class _Fake(mod._PamCoreApplyMixin):
        def __init__(self) -> None:
            self.cmds: list[list[str]] = []
            self.markers: list[tuple[str, dict[str, Any]]] = []
            self._live = [
                LiveRecord(
                    keeper_uid=_VALID_UID,
                    resource_type="pamMachine",
                    title="DB",
                    owned=True,
                    marker={},
                    payload={},
                )
            ]
            self._discover_calls = 0

        def _get_manifest_source(self) -> dict[str, Any]:
            return {
                "name": "test-pam",
                "resources": [
                    {
                        "uid_ref": "res.db",
                        "type": "pamMachine",
                        "title": "DB",
                        "workflow_settings": {
                            "approvals_needed": 1,
                            "approvers": ["alice@example.com"],
                        },
                    }
                ],
            }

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
            self._discover_calls += 1
            return [] if self._discover_calls == 1 else self._live

        def _project_relationships(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {}

        def _relationship_plan(self, *_a: Any, **_kw: Any) -> list[Any]:
            return []

        def _to_pam_import_json(self, *_a: Any, **_kw: Any) -> dict[str, Any]:
            return {"resources": []}

        def _apply_resource_attachments(self, *_a: Any, **_kw: Any) -> list[Any]:
            return []

        def _apply_pam_user_saas_plugins(self, *_a: Any, **_kw: Any) -> list[Any]:
            return []

        def _apply_rotation_scripts(self, *_a: Any, **_kw: Any) -> list[Any]:
            return []

        def _apply_rotation_settings(self, *_a: Any, **_kw: Any) -> list[Any]:
            return []

        def _apply_gateway_lifecycle_changes(self, *_a: Any, **_kw: Any) -> None:
            pass

        def _all_gateways_reference_existing(self, *_a: Any, **_kw: Any) -> bool:
            return False

        def _existing_gateway_for_import_payload(self, *_a: Any, **_kw: Any) -> None:
            return None

        def _extend_config_name_for_create(self, *_a: Any, **_kw: Any) -> None:
            return None

        def _get_manifest_name(self) -> str:
            return "test-pam"

        def _get_folder_uid(self) -> str:
            return "F1"

        def _set_folder_uid(self, _uid: str) -> None:
            pass

        def _pam_scaffold_folders(self, *_a: Any, **_kw: Any) -> dict[str, str]:
            return {
                "resources_uid": "F1",
                "users_uid": "U1",
                "resources_name": "test-pam - Resources",
                "users_name": "test-pam - Users",
            }

        def _ensure_reference_project_scaffold(self, *_a: Any, **_kw: Any) -> dict[str, str]:
            return self._pam_scaffold_folders()

        def _invalidate_keeper_params(self) -> None:
            pass

        def _set_last_resolved_folder_uid(self, _uid: str) -> None:
            pass

        def _set_last_resolved_users_folder_uid(self, _uid: str) -> None:
            pass

        def _set_resolved_resources_folder_uid(self, _uid: str) -> None:
            pass

        def _resolve_project_resources_folder(self, _name: str) -> str:
            return "F1"

        def _get_last_resolved_folder_uid(self) -> str:
            return "F1"

        def _get_last_resolved_users_folder_uid(self) -> str:
            return "U1"

        def _pam_apply_manifest_shared_folder_permissions(self, **_kw: Any) -> None:
            pass

        def _get_cached_keeper_params(self) -> None:
            return None

        def _get_provider_attr(self, _name: str) -> Any:
            return None

        def _utc_timestamp(self) -> str:
            return "2026-12-26T00:00:00Z"

        def _write_marker(self, uid: str, marker: dict[str, Any]) -> None:
            self.markers.append((uid, marker))

        def _run_cmd(self, argv: list[str]) -> Any:
            self.cmds.append(list(argv))
            if argv[:2] == ["pam", "project"]:
                return f"Imported {_VALID_UID}"
            if argv[:3] == ["pam", "workflow", "create"]:
                return create_out
            if argv[:3] == ["pam", "workflow", "read"]:
                return read_out
            return ""

    return _Fake()


def _c320_plan() -> Any:
    return build_plan(
        "test-pam",
        [Change(ChangeKind.CREATE, "res.db", "pamMachine", "DB", after={"title": "DB"})],
        ["res.db"],
    )


def test_c320_workflow_failed_to_add_approvers_raises_before_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = _make_c320_fake_provider(
        monkeypatch,
        create_out="Warning: failed to add approvers alice@example.com",
    )
    with pytest.raises(CapabilityError, match="failed to configure declared approvers"):
        fake.apply_plan(_c320_plan(), dry_run=False)
    assert fake.markers == []


@pytest.mark.parametrize("bad_readback", [None, "", "   ", "not-json", '{"status": "no_workflow"}'])
def test_c320_workflow_readback_fails_closed_on_empty_or_invalid_output(
    monkeypatch: pytest.MonkeyPatch,
    bad_readback: Any,
) -> None:
    fake = _make_c320_fake_provider(monkeypatch, read_out=bad_readback)
    with pytest.raises(CapabilityError, match="C320"):
        fake.apply_plan(_c320_plan(), dry_run=False)
    assert ["pam", "workflow", "read", _VALID_UID, "--format", "json"] in fake.cmds
    assert not any(cmd[:3] == ["pam", "workflow", "view"] for cmd in fake.cmds)
    assert fake.markers == []


def test_c320_workflow_readback_missing_approver_raises_before_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_json = json.dumps(
        {
            "record_uid": _VALID_UID,
            "parameters": {"approvals_needed": 1},
            "approvers": [{"type": "user", "email": "bob@example.com"}],
        }
    )
    fake = _make_c320_fake_provider(monkeypatch, read_out=read_json)
    with pytest.raises(CapabilityError, match="missing approvers.*alice@example.com"):
        fake.apply_plan(_c320_plan(), dry_run=False)
    assert ["pam", "workflow", "read", _VALID_UID, "--format", "json"] in fake.cmds
    assert fake.markers == []


def test_c320_workflow_readback_matching_approver_succeeds_and_writes_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    read_json = json.dumps(
        {
            "record_uid": _VALID_UID,
            "parameters": {"approvals_needed": 1},
            "approvers": [{"type": "user", "email": "Alice@Example.com"}],
        }
    )
    fake = _make_c320_fake_provider(monkeypatch, read_out=read_json)
    outcomes = fake.apply_plan(_c320_plan(), dry_run=False)
    assert ["pam", "workflow", "read", _VALID_UID, "--format", "json"] in fake.cmds
    assert not any(cmd[:3] == ["pam", "workflow", "view"] for cmd in fake.cmds)
    assert len(fake.markers) == 1
    assert fake.markers[0][0] == _VALID_UID
    assert outcomes[0].details.get("marker_written") is True


def test_c322_require_mfa_without_approvers_emits_n0_and_timezone_rejected() -> None:
    resource_mfa = {
        "uid_ref": "res.db",
        "type": "pamMachine",
        "workflow_settings": {"require_mfa": True},
    }
    argvs = build_pam_workflow_apply_argvs(
        "UID1",
        resource_mfa,
        change_kind=ChangeKind.CREATE,
        manifest={"resources": [resource_mfa]},
    )
    assert argvs == [["pam", "workflow", "create", "UID1", "-n", "0", "-rm"]]

    resource_tz = {
        "uid_ref": "res.db",
        "type": "pamMachine",
        "workflow_settings": {"allowed_timezone": "UTC"},
    }
    with pytest.raises(ValueError, match="allowed_timezone is unsupported"):
        build_pam_workflow_apply_argvs(
            "UID1",
            resource_tz,
            change_kind=ChangeKind.CREATE,
            manifest={"resources": [resource_tz]},
        )
    with pytest.raises(ValueError, match="allowed_timezone is unsupported"):
        build_pam_workflow_apply_argvs(
            "UID1",
            resource_tz,
            change_kind=ChangeKind.UPDATE,
            manifest={"resources": [resource_tz]},
        )


def test_c322_pam_apply_rejects_allowed_timezone_before_writes() -> None:
    from keeper_manifest.providers._commander_handlers._pam_core_apply import _PamCoreApplyMixin

    class _Fake(_PamCoreApplyMixin):
        def __init__(self) -> None:
            self.writes: list[Any] = []

        def _get_manifest_source(self) -> dict[str, Any]:
            return {
                "name": "test-pam",
                "resources": [
                    {
                        "uid_ref": "res.db",
                        "type": "pamMachine",
                        "title": "DB",
                        "workflow_settings": {"allowed_timezone": "UTC"},
                    }
                ],
            }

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

        def _run_cmd(self, argv: list[str]) -> str:
            self.writes.append(argv)
            return ""

    fake = _Fake()
    plan = build_plan(
        "test-pam",
        [Change(ChangeKind.CREATE, "res.db", "pamMachine", "DB", after={"title": "DB"})],
        ["res.db"],
    )
    with pytest.raises(CapabilityError, match="allowed_timezone is unsupported"):
        fake.apply_plan(plan, dry_run=False)
    assert fake.writes == []
