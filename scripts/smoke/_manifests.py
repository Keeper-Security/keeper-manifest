from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

import _state
import yaml
from _scenarios import (
    _active_resources,
    _active_vault_scenario,
    _is_declarative_family,
)
from _smoke_types import PreflightError, SmokeError, SmokeRunContext, _default_context

from keeper_manifest.core.diff import ChangeKind, compute_diff
from keeper_manifest.core.graph import build_graph, execution_order
from keeper_manifest.core.manifest import load_declarative_manifest, load_manifest
from keeper_manifest.core.path_guard import atomic_write_text
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.schema import SHARING_FAMILY, validate_manifest
from keeper_manifest.core.sharing_diff import compute_sharing_diff
from keeper_manifest.core.sharing_models import SharingManifestV1
from keeper_manifest.core.vault_diff import compute_vault_diff
from keeper_manifest.core.vault_graph import vault_record_apply_order
from keeper_manifest.core.vault_models import VAULT_FAMILY, VaultManifestV1


def _write_manifest(
    sf_uid: str,
    *,
    context: SmokeRunContext | None = None,
    gateway_uid: str | None = None,
) -> Path:
    run_context = context if context is not None else _default_context()
    if _is_declarative_family():
        scenario = _active_vault_scenario()
        grantee_hint = (
            run_context.profile.target_email
            if _state._ACTIVE_SCENARIO_FAMILY == SHARING_FAMILY
            else sf_uid
        )
        document = scenario.build_manifest(run_context.title_prefix, grantee_hint)
        _preflight_manifest(document)
        return _write_temp_manifest(document, suffix=f".smoke-{scenario.name}.yaml")
    document = _base_manifest(sf_uid, context=run_context, gateway_uid=gateway_uid)
    document["resources"] = _active_resources(run_context)
    _preflight_manifest(document)
    return _write_temp_manifest(document, suffix=f".smoke-{_state._ACTIVE_SCENARIO.name}.yaml")


def _write_sharing_companion_vault_manifest(
    sf_uid: str,
    *,
    context: SmokeRunContext | None = None,
) -> Path | None:
    if _state._ACTIVE_SCENARIO_FAMILY != SHARING_FAMILY:
        return None
    run_context = context if context is not None else _default_context()
    scenario = _active_vault_scenario()
    rows = scenario.resources_factory(
        run_context.title_prefix,
        run_context.profile.target_email,
    )
    records = [
        {field: value for field, value in row.items() if field != "resource_type"}
        for row in rows
        if row.get("resource_type") == "login"
    ]
    if not records:
        return None
    document = {"schema": VAULT_FAMILY, "records": records}
    _preflight_manifest(document)
    return _write_temp_manifest(document, suffix=f".smoke-{scenario.name}-vault.yaml")


def _write_empty_manifest(
    sf_uid: str,
    *,
    context: SmokeRunContext | None = None,
    stem: str | None = None,
) -> Path:
    run_context = context if context is not None else _default_context()
    if _state._ACTIVE_SCENARIO_FAMILY == VAULT_FAMILY:
        del sf_uid
        document: dict[str, Any] = {"schema": VAULT_FAMILY, "records": []}
        _preflight_manifest(document)
        return _write_temp_manifest(
            document,
            suffix=".yaml" if stem else ".smoke-empty.yaml",
            stem=stem,
        )
    if _state._ACTIVE_SCENARIO_FAMILY == SHARING_FAMILY:
        del sf_uid
        document = {
            "schema": SHARING_FAMILY,
            "folders": [],
            "shared_folders": [],
            "share_records": [],
            "share_folders": [],
        }
        _preflight_manifest(document)
        return _write_temp_manifest(
            document,
            suffix=".yaml" if stem else ".smoke-empty.yaml",
            stem=stem,
        )
    document = _base_manifest(sf_uid, context=run_context)
    document.pop("shared_folders", None)
    document.pop("gateways", None)
    document.pop("pam_configurations", None)
    document["resources"] = []
    _preflight_manifest(document)
    return _write_temp_manifest(document, suffix=".smoke-empty.yaml")


def _base_manifest(
    sf_uid: str,
    *,
    context: SmokeRunContext | None = None,
    gateway_uid: str | None = None,
) -> dict[str, Any]:
    del sf_uid
    run_context = context if context is not None else _default_context()
    gateway_entry: dict[str, Any] = {
        "uid_ref": _state.GATEWAY_UID_REF,
        "name": run_context.profile.gateway_name,
        "mode": "reference_existing",
    }
    if gateway_uid:
        gateway_entry["keeper_uid"] = gateway_uid
    return {
        "version": "1",
        "name": run_context.project_name,
        "shared_folders": {
            "resources": {
                "uid_ref": "smoke-sf-resources",
                "manage_users": True,
                "manage_records": True,
                "can_edit": True,
                "can_share": True,
            }
        },
        "gateways": [gateway_entry],
        "pam_configurations": [
            {
                "uid_ref": _state.PAM_CONFIG_UID_REF,
                "environment": "local",
                "title": run_context.profile.pam_config_title,
                "gateway_uid_ref": _state.GATEWAY_UID_REF,
            }
        ],
    }


def _preflight_manifest(document: dict[str, Any]) -> None:
    family = validate_manifest(document)
    path = _write_temp_manifest(document, suffix=".preflight.yaml")
    try:
        if family == VAULT_FAMILY:
            manifest_typed = load_declarative_manifest(path)
            if not isinstance(manifest_typed, VaultManifestV1):
                raise PreflightError("generated vault manifest did not load as VaultManifestV1")
            order = vault_record_apply_order(manifest_typed)
            changes = compute_vault_diff(
                manifest_typed,
                [],
                manifest_name=path.stem,
                allow_delete=True,
            )
            plan = build_plan(path.stem, changes, order)
            if document.get("records") and len(plan.creates) < 1:
                raise PreflightError("generated vault manifest did not produce a create plan")
        elif family == SHARING_FAMILY:
            manifest_typed = load_declarative_manifest(path)
            if not isinstance(manifest_typed, SharingManifestV1):
                raise PreflightError("generated sharing manifest did not load as SharingManifestV1")
            order = _sharing_apply_order(manifest_typed)
            changes = compute_sharing_diff(
                manifest_typed,
                live_folders=[],
                manifest_name=path.stem,
                allow_delete=True,
                live_shared_folders=[],
                live_share_records=[],
                live_share_folders=[],
            )
            plan = build_plan(path.stem, changes, order)
            if _sharing_manifest_has_rows(document) and len(plan.creates) < 1:
                raise PreflightError("generated sharing manifest did not produce a create plan")
        else:
            manifest = load_manifest(path)
            order = execution_order(build_graph(manifest))
            changes = compute_diff(manifest, [], allow_delete=True)
            plan = build_plan(manifest.name, changes, order)
            if document.get("resources") and len(plan.creates) < 2:
                raise PreflightError("generated manifest did not produce the expected create plan")
    finally:
        path.unlink(missing_ok=True)


def _write_temp_manifest(document: dict[str, Any], *, suffix: str, stem: str | None = None) -> Path:
    if stem:
        temp_dir = Path(tempfile.mkdtemp(prefix="keeper-sdk-"))
        path = temp_dir / f"{stem}{suffix}"
    else:
        fd, raw_path = tempfile.mkstemp(prefix="keeper-sdk-", suffix=suffix)
        path = Path(raw_path)
        os.close(fd)
    atomic_write_text(path, yaml.safe_dump(document, sort_keys=False), mode=0o600)
    return path


def _sharing_manifest_has_rows(document: dict[str, Any]) -> bool:
    return any(
        document.get(key) for key in ("folders", "shared_folders", "share_records", "share_folders")
    )


def _sharing_apply_order(manifest: SharingManifestV1) -> list[str]:
    return [
        *(folder.uid_ref for folder in manifest.folders),
        *(folder.uid_ref for folder in manifest.shared_folders),
        *(share.uid_ref for share in manifest.share_records),
        *(share.uid_ref for share in manifest.share_folders),
    ]


def _assert_active_declarative_manifest(manifest: Any) -> None:
    if _state._ACTIVE_SCENARIO_FAMILY == VAULT_FAMILY:
        if not isinstance(manifest, VaultManifestV1):
            raise SmokeError("vault dispatch loaded a non-vault manifest")
        return
    if _state._ACTIVE_SCENARIO_FAMILY == SHARING_FAMILY:
        if not isinstance(manifest, SharingManifestV1):
            raise SmokeError("sharing dispatch loaded a non-sharing manifest")
        return
    raise SmokeError(f"unsupported declarative smoke family {_state._ACTIVE_SCENARIO_FAMILY}")


def _declarative_apply_order(manifest: Any) -> list[str]:
    if isinstance(manifest, VaultManifestV1):
        return vault_record_apply_order(manifest)
    if isinstance(manifest, SharingManifestV1):
        return _sharing_apply_order(manifest)
    raise SmokeError(f"unsupported declarative manifest type {type(manifest).__name__}")


def _declarative_changes(
    manifest: Any,
    live: list[Any],
    *,
    manifest_name: str,
    allow_delete: bool = False,
) -> list[Any]:
    if isinstance(manifest, VaultManifestV1):
        return compute_vault_diff(
            manifest,
            live,
            manifest_name=manifest_name,
            allow_delete=allow_delete,
        )
    if isinstance(manifest, SharingManifestV1):
        return _compute_sharing_changes(
            manifest,
            live,
            manifest_name=manifest_name,
            allow_delete=allow_delete,
        )
    raise SmokeError(f"unsupported declarative manifest type {type(manifest).__name__}")


def _sharing_live_rows_by_type(live: list[Any]) -> dict[str, list[dict[str, Any]]]:
    rows: dict[str, list[dict[str, Any]]] = {
        "sharing_folder": [],
        "sharing_shared_folder": [],
        "sharing_record_share": [],
        "sharing_share_folder": [],
    }
    for record in live:
        resource_type = getattr(record, "resource_type", "")
        if resource_type not in rows:
            continue
        rows[resource_type].append(
            {
                "keeper_uid": getattr(record, "keeper_uid", None),
                "resource_type": resource_type,
                "title": getattr(record, "title", ""),
                "payload": dict(getattr(record, "payload", {}) or {}),
                "marker": dict(getattr(record, "marker", None) or {})
                if getattr(record, "marker", None)
                else None,
            }
        )
    return rows


def _compute_sharing_changes(
    manifest: SharingManifestV1,
    live: list[Any],
    *,
    manifest_name: str,
    allow_delete: bool = False,
) -> list[Any]:
    live_by_type = _sharing_live_rows_by_type(live)
    return compute_sharing_diff(
        manifest,
        live_folders=live_by_type["sharing_folder"],
        live_shared_folders=live_by_type["sharing_shared_folder"],
        live_share_records=live_by_type["sharing_record_share"],
        live_share_folders=live_by_type["sharing_share_folder"],
        manifest_name=manifest_name,
        allow_delete=allow_delete,
    )


def _verify_sharing_plan_clean(
    manifest: SharingManifestV1,
    live: list[Any],
    *,
    manifest_name: str,
) -> None:
    changes = _compute_sharing_changes(manifest, live, manifest_name=manifest_name)
    blocking = [
        change
        for change in changes
        if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.CONFLICT)
    ]
    if blocking:
        summary = [(change.kind.value, change.title, change.reason) for change in blocking]
        raise SmokeError(f"sharing verifier found drift/conflict rows: {summary}")
