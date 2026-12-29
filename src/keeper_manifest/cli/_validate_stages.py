"""Validation stage dataclasses, helpers, online runners, and family validators."""

# ruff: noqa: F403,F405
from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click

from keeper_manifest.cli.main import *  # noqa: F403
from keeper_manifest.cli.main import (
    EXIT_CAPABILITY,
    EXIT_GENERIC,
    EXIT_REF,
    EXIT_SCHEMA,
)
from keeper_manifest.core import (
    MSP_FAMILY,
    VAULT_MANIFEST_FAMILY,
    Manifest,
    build_graph,
    build_vault_graph,
    compute_diff,
    dump_manifest,
    load_msp_manifest,
    msp_apply_order,
    redact,
)
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.domains.enterprise.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.domains.enterprise.models_enterprise import (
    ENTERPRISE_FAMILY,
    load_enterprise_manifest,
)
from keeper_manifest.core.domains.jit.models_jit import load_jit_manifest
from keeper_manifest.core.domains.msp.msp_diff import compute_msp_diff
from keeper_manifest.core.domains.pam.models_rotation import RotationPolicyManifestV1
from keeper_manifest.core.domains.vault.vault_diff import compute_vault_diff
from keeper_manifest.core.enterprise_graph import build_enterprise_graph, enterprise_apply_order
from keeper_manifest.core.errors import (
    CapabilityError,
    ManifestError,
    OwnershipError,
    RefError,
    SchemaError,
    UnsupportedFamilyError,
)
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.manifest import read_manifest_document
from keeper_manifest.core.preview import assert_preview_keys_allowed
from keeper_manifest.core.schema import (
    JIT_ACCESS_FAMILY,
    PAM_FAMILY,
    ROTATION_POLICY_FAMILY,
    SHARING_FAMILY,
    validate_manifest,
)
from keeper_manifest.core.sharing_graph import sharing_apply_order
from keeper_manifest.core.sharing_models import load_sharing_manifest


def _cmd_validate_mod() -> Any:
    return importlib.import_module("keeper_manifest.cli.cmd_validate")


def _make_provider(*args: Any, **kwargs: Any) -> Any:
    return _cmd_validate_mod()._make_provider(*args, **kwargs)


def CommanderCliProvider(*args: Any, **kwargs: Any) -> Any:  # type: ignore[no-redef]
    return _cmd_validate_mod().CommanderCliProvider(*args, **kwargs)


@dataclass(frozen=True)
class _PamOnlineSummary:
    pam_live: list[LiveRecord]
    online_suffix: str
    create_count: int
    update_count: int
    delete_count: int
    conflict_count: int


@dataclass(frozen=True)
class _VaultOnlineSummary:
    live: list[LiveRecord]
    online_suffix: str
    create_count: int
    update_count: int
    delete_count: int
    conflict_count: int


@dataclass(frozen=True)
class _ValidateInputs:
    ctx: click.Context
    manifest_path: Path
    document: dict[str, Any]
    family: str
    emit_canonical: bool
    as_json: bool
    online: bool


_ONLINE_SUPPORTED_NON_PAM_FAMILIES: frozenset[str] = frozenset(
    {
        VAULT_MANIFEST_FAMILY,
        MSP_FAMILY,
        ENTERPRISE_FAMILY,
        ROTATION_POLICY_FAMILY,
    }
)


def _canonical_yaml_dump(document: dict[str, Any]) -> str:
    import yaml

    return yaml.safe_dump(document, sort_keys=False, allow_unicode=True)


def _emit_canonical_text(
    document: dict[str, Any],
    *,
    emit_canonical: bool,
    as_json: bool,
) -> None:
    if emit_canonical and not as_json:
        km_output.emit_terminal_raw(_canonical_yaml_dump(document))


def _attach_canonical_yaml(payload: dict[str, Any], document: dict[str, Any]) -> None:
    payload["canonical_yaml"] = _canonical_yaml_dump(document)


def _diff_counts_basic(changes: Iterable[Any]) -> tuple[int, int, int, int]:
    create_count = sum(1 for change in changes if change.kind.value == "create")
    update_count = sum(1 for change in changes if change.kind.value == "update")
    delete_count = sum(1 for change in changes if change.kind.value == "delete")
    conflict_count = sum(1 for change in changes if change.kind.value == "conflict")
    return create_count, update_count, delete_count, conflict_count


def _diff_counts_extended(changes: Iterable[Any]) -> tuple[int, int, int, int, int, int]:
    create_count, update_count, delete_count, conflict_count = _diff_counts_basic(changes)
    noop_count = sum(1 for change in changes if change.kind.value == "noop")
    skip_count = sum(1 for change in changes if change.kind.value == "skip")
    return create_count, update_count, delete_count, conflict_count, noop_count, skip_count


def _exit_if_online_binding_stages_failed(*, stage4_failed: bool, stage5_failed: bool) -> None:
    if stage4_failed or stage5_failed:
        sys.exit(EXIT_CAPABILITY)


def _emit_validate_error(kind: str, message: str, exit_code: int, *, as_json: bool = False) -> None:
    if as_json:
        km_output.emit_json(
            {
                "valid": False,
                "ok": False,
                "error_kind": kind,
                "error": message,
                "errors": [message],
                "exit_code": exit_code,
            },
            indent=2,
        )
    else:
        km_output.emit_err(f"{kind}: {message}")
    sys.exit(exit_code)


def _prepare_validate_manifest_path(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    *,
    as_json: bool = False,
) -> Path:
    try:
        manifest_path, _manifest_workdir, _temp_path = _cmd_validate_mod()._prepare_manifest_source(
            ctx,
            manifest_path,
            include_paths,
        )
    except SchemaError as exc:
        _emit_validate_error("validation failed", str(exc), EXIT_SCHEMA, as_json=as_json)
    except ManifestError as exc:
        _emit_validate_error("manifest error", str(exc), EXIT_GENERIC, as_json=as_json)
    if manifest_path is None:
        _emit_validate_error(
            "manifest error", "manifest path is required", EXIT_GENERIC, as_json=as_json
        )
        raise SystemExit(EXIT_GENERIC)
    return manifest_path


def _load_validated_family(
    ctx: click.Context,
    manifest_path: Path,
    *,
    as_json: bool = False,
) -> tuple[dict[str, Any], str]:
    try:
        document = ctx.obj.get("_merged_manifest_document")
        if not isinstance(document, dict):
            document = read_manifest_document(manifest_path)
        family = validate_manifest(document)
    except SchemaError as exc:
        _emit_validate_error("validation failed", str(exc), EXIT_SCHEMA, as_json=as_json)
    except RefError as exc:
        _emit_validate_error("reference error", str(exc), EXIT_REF, as_json=as_json)
    except CapabilityError as exc:
        _emit_validate_error("capability error", redact(str(exc)), EXIT_CAPABILITY, as_json=as_json)
    except UnsupportedFamilyError as exc:
        _emit_validate_error("capability error", redact(str(exc)), EXIT_CAPABILITY, as_json=as_json)
    except ManifestError as exc:
        _emit_validate_error("manifest error", str(exc), EXIT_GENERIC, as_json=as_json)
    return document, family


def _reject_unsupported_online_non_pam(family: str) -> None:
    if family in _ONLINE_SUPPORTED_NON_PAM_FAMILIES:
        return
    click.echo(
        "`--online` is supported for pam-environment.v1, keeper-vault.v1, "
        "msp-environment.v1, keeper-enterprise.v1, and rotation-policy.v1 only.",
        err=True,
    )
    sys.exit(EXIT_CAPABILITY)


def _pam_stage4_gateway_check(
    manifest: Manifest,
    pam_live: list[LiveRecord] | None = None,
    *,
    as_json: bool = False,
) -> Any:
    direct_online_call = pam_live is None
    if pam_live is None:
        provider = CommanderCliProvider()
        discovered_records: list[LiveRecord] = []
        if hasattr(provider, "discover_gateways") and callable(provider.discover_gateways):
            for row in provider.discover_gateways() or []:
                if isinstance(row, LiveRecord):
                    discovered_records.append(row)
                elif isinstance(row, dict):
                    uid = str(
                        row.get("keeper_uid") or row.get("gateway_uid") or row.get("uid") or ""
                    )
                    name = str(row.get("title") or row.get("name") or "")
                    discovered_records.append(
                        LiveRecord(
                            keeper_uid=uid,
                            title=name,
                            resource_type="gateway",
                            folder_uid=None,
                            payload=dict(row),
                            marker=None,
                        )
                    )
        elif hasattr(provider, "discover") and callable(provider.discover):
            discovered_records = list(provider.discover() or [])
        pam_live = discovered_records

    stage4_failed = False
    missing_gateways: list[str] = []
    live_gateway_names = {record.title for record in pam_live if record.resource_type == "gateway"}
    live_gateway_uids = {
        record.keeper_uid for record in pam_live if record.resource_type == "gateway"
    }
    for gateway in manifest.gateways:
        if gateway.mode != "reference_existing":
            continue
        # keeper_uid bypasses cross-enterprise name lookup (BUG-34 fix).
        if gateway.keeper_uid and gateway.keeper_uid in live_gateway_uids:
            continue
        if gateway.keeper_uid:
            # Known UID but not in live list - cross-enterprise gateway; skip stage-4 check.
            continue
        if gateway.name in live_gateway_names:
            continue
        if not as_json and not direct_online_call:
            km_output.emit_err(f"stage 4: gateway '{gateway.name}' not found in tenant")
        missing_gateways.append(gateway.name)
        stage4_failed = True
    if direct_online_call:
        msg = (
            "ok"
            if not stage4_failed
            else f"stage 4: gateway '{missing_gateways[0]}' not found in tenant"
        )
        return (not stage4_failed, msg)
    return stage4_failed


def _run_pam_online_validation(
    inputs: _ValidateInputs,
    manifest: Manifest,
) -> _PamOnlineSummary:
    provider = _make_provider(inputs.ctx, inputs.manifest_path, pam=manifest, vault=None)
    try:
        pam_live = provider.discover()
    except CapabilityError as exc:
        km_output.emit_err(f"discovery failed: {redact(str(exc))}")
        sys.exit(EXIT_CAPABILITY)

    pam_gaps: list[str] = getattr(provider, "unsupported_capabilities", lambda _m: [])(manifest)
    stage4_failed = False
    if pam_gaps:
        if not inputs.as_json:
            click.echo("capability gaps (will appear as plan conflicts):", err=True)
            for reason in pam_gaps:
                km_output.emit_err(f"  - {reason}")
        stage4_failed = True

    stage4_failed = stage4_failed or _pam_stage4_gateway_check(
        manifest,
        pam_live,
        as_json=inputs.as_json,
    )

    try:
        changes = compute_diff(manifest, pam_live, adopt=False)
    except OwnershipError as exc:
        km_output.emit_err(f"ownership error: {exc}")
        sys.exit(EXIT_CAPABILITY)

    create_count, update_count, delete_count, conflict_count = _diff_counts_basic(changes)
    if not inputs.as_json:
        km_output.emit_terminal(
            "stage 5: "
            f"{create_count} create, "
            f"{update_count} update, "
            f"{delete_count} delete-candidates, "
            f"{conflict_count} conflicts"
        )

    pam_binding_issues: list[str] = getattr(provider, "check_tenant_bindings", lambda _m: [])(
        manifest
    )
    stage5_failed = bool(pam_binding_issues)
    if pam_binding_issues and not inputs.as_json:
        click.echo("stage 5: tenant binding failures:", err=True)
        for issue in pam_binding_issues:
            km_output.emit_err(f"  - {issue}")

    _exit_if_online_binding_stages_failed(
        stage4_failed=stage4_failed,
        stage5_failed=stage5_failed,
    )
    return _PamOnlineSummary(
        pam_live=pam_live,
        online_suffix=f"; online: {len(pam_live)} live records",
        create_count=create_count,
        update_count=update_count,
        delete_count=delete_count,
        conflict_count=conflict_count,
    )


def _run_vault_online_validation(
    inputs: _ValidateInputs,
    vm: Any,
) -> _VaultOnlineSummary:
    if inputs.ctx.obj.get("provider") != "commander":
        click.echo(
            "`keeper-vault.v1` --online requires --provider commander "
            "(tenant discover + diff smoke).",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    folder_uid = inputs.ctx.obj.get("folder_uid") or os.environ.get("KEEPER_DECLARATIVE_FOLDER")
    if not folder_uid:
        click.echo(
            "vault --online requires --folder-uid or KEEPER_DECLARATIVE_FOLDER.",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    manifest_source = vm.model_dump(mode="python", exclude_none=True, by_alias=True)
    provider = CommanderCliProvider(folder_uid=folder_uid, manifest_source=manifest_source)
    try:
        live = provider.discover()
    except CapabilityError as exc:
        km_output.emit_err(f"discovery failed: {redact(str(exc))}")
        sys.exit(EXIT_CAPABILITY)

    stage4_failed = False
    gaps: list[str] = getattr(provider, "unsupported_capabilities", lambda _m: [])(vm)
    if gaps:
        stage4_failed = True
        if not inputs.as_json:
            click.echo("capability gaps (will appear as plan conflicts):", err=True)
            for reason in gaps:
                km_output.emit_err(f"  - {reason}")

    try:
        from keeper_manifest.cli._dispatch.plan_runner import observe_vault_trash

        live_records, live_record_type_defs = _cmd_validate_mod()._vault_live_inputs(live)
        trash_observation = observe_vault_trash(provider, is_mock=False)
        changes = compute_vault_diff(
            vm,
            live_records,
            manifest_name=inputs.manifest_path.stem,
            adopt=False,
            live_record_type_defs=live_record_type_defs,
            trash_observation=trash_observation,
        )
    except OwnershipError as exc:
        km_output.emit_err(f"ownership error: {exc}")
        sys.exit(EXIT_CAPABILITY)

    create_count, update_count, delete_count, conflict_count = _diff_counts_basic(changes)
    if not inputs.as_json:
        km_output.emit_terminal(
            "stage 5: "
            f"{create_count} create, "
            f"{update_count} update, "
            f"{delete_count} delete-candidates, "
            f"{conflict_count} conflicts"
        )

    binding_issues: list[str] = getattr(provider, "check_tenant_bindings", lambda _m: [])(vm)
    stage5_failed = bool(binding_issues)
    if binding_issues and not inputs.as_json:
        click.echo("stage 5: tenant binding failures:", err=True)
        for issue in binding_issues:
            km_output.emit_err(f"  - {issue}")

    _exit_if_online_binding_stages_failed(
        stage4_failed=stage4_failed,
        stage5_failed=stage5_failed,
    )
    return _VaultOnlineSummary(
        live=live,
        online_suffix=f"; online: {len(live)} live records",
        create_count=create_count,
        update_count=update_count,
        delete_count=delete_count,
        conflict_count=conflict_count,
    )


def _validate_vault_family(inputs: _ValidateInputs) -> None:
    from keeper_manifest.core.vault_models import load_vault_manifest

    document = inputs.document
    vm = load_vault_manifest(document)
    try:
        build_vault_graph(vm)
    except RefError as exc:
        km_output.emit_err(f"reference error: {exc}")
        sys.exit(EXIT_REF)
    uid_n = len(vm.iter_uid_refs())

    live: list[LiveRecord] | None = None
    online_suffix = ""
    create_count = update_count = delete_count = conflict_count = 0

    if inputs.online:
        online_summary = _run_vault_online_validation(inputs, vm)
        live = online_summary.live
        online_suffix = online_summary.online_suffix
        create_count = online_summary.create_count
        update_count = online_summary.update_count
        delete_count = online_summary.delete_count
        conflict_count = online_summary.conflict_count

    _emit_canonical_text(
        document,
        emit_canonical=inputs.emit_canonical,
        as_json=inputs.as_json,
    )
    if inputs.as_json:
        vpayload: dict[str, Any] = {
            "ok": True,
            "family": inputs.family,
            "mode": "vault_online" if inputs.online else "vault_offline",
            "manifest_path": str(inputs.manifest_path.resolve()),
            "stages_completed": [
                "json_schema",
                "semantic_rules",
                "typed_model",
                "uid_ref_graph",
            ],
            "uid_ref_count": uid_n,
            "online": inputs.online,
        }
        if inputs.online and live is not None:
            vpayload["stages_completed"].extend(
                ["tenant_capability", "tenant_bindings", "diff_smoke"]
            )
            vpayload["live_record_count"] = len(live)
            vpayload["stage5_summary"] = {
                "create": create_count,
                "update": update_count,
                "delete": delete_count,
                "conflict": conflict_count,
            }
        if inputs.emit_canonical:
            _attach_canonical_yaml(vpayload, document)
        km_output.emit_json(vpayload, indent=2)
    else:
        msg = f"ok: vault ({uid_n} uid_refs)"
        if online_suffix:
            msg += online_suffix
        km_output.emit_terminal(msg)


def _validate_enterprise_family(inputs: _ValidateInputs) -> None:
    document = inputs.document
    try:
        enterprise_manifest = load_enterprise_manifest(document)
        build_enterprise_graph(enterprise_manifest)
        order = enterprise_apply_order(enterprise_manifest)
    except SchemaError as exc:
        km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    except RefError as exc:
        km_output.emit_err(f"reference error: {exc}")
        sys.exit(EXIT_REF)

    live_enterprise: dict[str, Any] | None = None
    online_suffix = ""
    create_count = update_count = delete_count = conflict_count = 0
    noop_count = skip_count = 0

    if inputs.online:
        if inputs.ctx.obj.get("provider") != "commander":
            click.echo(
                "`keeper-enterprise.v1` --online requires --provider commander "
                "(Commander CLI enterprise-info discover + diff smoke).",
                err=True,
            )
            sys.exit(EXIT_CAPABILITY)
        provider = CommanderCliProvider()
        try:
            live_enterprise = provider.discover_enterprise()
        except CapabilityError as exc:
            km_output.emit_err(f"discovery failed: {redact(str(exc))}")
            sys.exit(EXIT_CAPABILITY)

        changes = compute_enterprise_diff(
            enterprise_manifest,
            live_enterprise,
            manifest_name=inputs.manifest_path.stem,
        )
        (
            create_count,
            update_count,
            delete_count,
            conflict_count,
            noop_count,
            skip_count,
        ) = _diff_counts_extended(changes)
        if not inputs.as_json:
            km_output.emit_terminal(
                "stage 5: "
                f"{create_count} create, "
                f"{update_count} update, "
                f"{delete_count} delete-candidates, "
                f"{conflict_count} conflicts, "
                f"{noop_count} noop, "
                f"{skip_count} skip"
            )
        live_obj_count = _cmd_validate_mod()._enterprise_live_object_count(live_enterprise)
        online_suffix = f"; online: {live_obj_count} enterprise objects"

    _emit_canonical_text(
        document,
        emit_canonical=inputs.emit_canonical,
        as_json=inputs.as_json,
    )
    if inputs.as_json:
        epayload: dict[str, Any] = {
            "ok": True,
            "family": inputs.family,
            "mode": "enterprise_online" if inputs.online else "enterprise_offline",
            "manifest_path": str(inputs.manifest_path.resolve()),
            "stages_completed": [
                "json_schema",
                "semantic_rules",
                "typed_model",
                "uid_ref_graph",
            ],
            "uid_ref_count": len(enterprise_manifest.iter_uid_refs()),
            "online": inputs.online,
        }
        if inputs.online and live_enterprise is not None:
            epayload["stages_completed"].append("diff_smoke")
            epayload["live_enterprise_object_count"] = (
                _cmd_validate_mod()._enterprise_live_object_count(live_enterprise)
            )
            epayload["stage5_summary"] = {
                "create": create_count,
                "update": update_count,
                "delete": delete_count,
                "conflict": conflict_count,
                "noop": noop_count,
                "skip": skip_count,
            }
        if inputs.emit_canonical:
            _attach_canonical_yaml(epayload, document)
        km_output.emit_json(epayload, indent=2)
    else:
        km_output.emit_terminal(f"ok: {ENTERPRISE_FAMILY} ({len(order)} uid_refs){online_suffix}")


def _validate_msp_family(inputs: _ValidateInputs) -> None:
    document = inputs.document
    try:
        msp_manifest = load_msp_manifest(document)
        order = msp_apply_order(msp_manifest)
    except SchemaError as exc:
        km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    except RefError as exc:
        km_output.emit_err(f"reference error: {exc}")
        sys.exit(EXIT_REF)

    live_msp: list[dict[str, Any]] | None = None
    online_suffix = ""
    create_count = update_count = delete_count = conflict_count = 0
    noop_count = skip_count = 0

    if inputs.online:
        provider = _make_provider(inputs.ctx, inputs.manifest_path, msp=msp_manifest)
        try:
            live_msp = provider.discover_managed_companies()
        except CapabilityError as exc:
            km_output.emit_err(f"discovery failed: {redact(str(exc))}")
            sys.exit(EXIT_CAPABILITY)

        changes = compute_msp_diff(msp_manifest, live_msp)
        (
            create_count,
            update_count,
            delete_count,
            conflict_count,
            noop_count,
            skip_count,
        ) = _diff_counts_extended(changes)
        if not inputs.as_json:
            km_output.emit_terminal(
                "stage 5: "
                f"{create_count} create, "
                f"{update_count} update, "
                f"{delete_count} delete-candidates, "
                f"{conflict_count} conflicts, "
                f"{noop_count} noop, "
                f"{skip_count} skip"
            )
        online_suffix = f"; online: {len(live_msp)} live managed_companies"

    _emit_canonical_text(
        document,
        emit_canonical=inputs.emit_canonical,
        as_json=inputs.as_json,
    )
    if inputs.as_json:
        mpayload: dict[str, Any] = {
            "ok": True,
            "family": inputs.family,
            "mode": "msp_online" if inputs.online else "msp_offline",
            "manifest_name": msp_manifest.name,
            "manifest_path": str(inputs.manifest_path.resolve()),
            "stages_completed": [
                "json_schema",
                "semantic_rules",
                "typed_model",
                "managed_company_graph",
            ],
            "managed_company_count": len(order),
            "online": inputs.online,
        }
        if inputs.online and live_msp is not None:
            mpayload["stages_completed"].append("diff_smoke")
            mpayload["live_managed_company_count"] = len(live_msp)
            mpayload["stage5_summary"] = {
                "create": create_count,
                "update": update_count,
                "delete": delete_count,
                "conflict": conflict_count,
                "noop": noop_count,
                "skip": skip_count,
            }
        if inputs.emit_canonical:
            _attach_canonical_yaml(mpayload, document)
        km_output.emit_json(mpayload, indent=2)
    else:
        km_output.emit_terminal(f"ok: {MSP_FAMILY} ({len(order)} managed_companies){online_suffix}")


def _validate_sharing_family(inputs: _ValidateInputs) -> None:
    document = inputs.document
    try:
        sharing_manifest = load_sharing_manifest(document)
        order = sharing_apply_order(sharing_manifest)
    except SchemaError as exc:
        km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    except RefError as exc:
        km_output.emit_err(f"reference error: {exc}")
        sys.exit(EXIT_REF)
    uid_n = len(order)
    _emit_canonical_text(
        document,
        emit_canonical=inputs.emit_canonical,
        as_json=inputs.as_json,
    )
    if inputs.as_json:
        spayload: dict[str, Any] = {
            "ok": True,
            "family": inputs.family,
            "mode": "sharing_offline",
            "manifest_path": str(inputs.manifest_path.resolve()),
            "stages_completed": [
                "json_schema",
                "semantic_rules",
                "typed_model",
                "uid_ref_graph",
            ],
            "uid_ref_count": uid_n,
            "online": False,
        }
        if inputs.emit_canonical:
            _attach_canonical_yaml(spayload, document)
        km_output.emit_json(spayload, indent=2)
    else:
        km_output.emit_terminal(f"ok: {SHARING_FAMILY} ({uid_n} uid_refs); online stages skipped.")


def _validate_rotation_policy_family(inputs: _ValidateInputs) -> None:
    document = inputs.document
    try:
        rotation_manifest = RotationPolicyManifestV1.model_validate(document)
    except (ValueError, TypeError) as exc:
        km_output.emit_err(f"validation failed: typed validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)

    order = _cmd_validate_mod()._rotation_policy_apply_order(rotation_manifest)
    online_suffix = ""
    live_rotation: list[LiveRecord] | None = None
    missing_targets: list[str] = []
    if inputs.online:
        if inputs.ctx.obj.get("provider") != "commander":
            click.echo(
                "`rotation-policy.v1` --online requires --provider commander "
                "(tenant discover + target binding smoke).",
                err=True,
            )
            sys.exit(EXIT_CAPABILITY)
        provider = _make_provider(inputs.ctx, inputs.manifest_path, rotation=rotation_manifest)
        try:
            live_rotation = provider.discover()
        except CapabilityError as exc:
            km_output.emit_err(f"discovery failed: {redact(str(exc))}")
            sys.exit(EXIT_CAPABILITY)
        missing_targets = _cmd_validate_mod()._rotation_policy_missing_targets(
            rotation_manifest, live_rotation
        )
        if missing_targets and not inputs.as_json:
            click.echo("stage 5: rotation target binding failures:", err=True)
            for target in missing_targets:
                km_output.emit_err(f"  - target '{target}' not found in tenant records")
        online_suffix = f"; online: {len(live_rotation)} live records"
        if missing_targets:
            sys.exit(EXIT_CAPABILITY)

    _emit_canonical_text(
        document,
        emit_canonical=inputs.emit_canonical,
        as_json=inputs.as_json,
    )
    if inputs.as_json:
        rpayload: dict[str, Any] = {
            "ok": True,
            "family": inputs.family,
            "mode": "rotation_policy_online" if inputs.online else "rotation_policy_offline",
            "manifest_name": rotation_manifest.name,
            "manifest_path": str(inputs.manifest_path.resolve()),
            "stages_completed": ["json_schema", "semantic_rules", "typed_model"],
            "target_count": len(order),
            "online": inputs.online,
        }
        if inputs.online and live_rotation is not None:
            rpayload["stages_completed"].extend(["tenant_bindings", "diff_smoke"])
            rpayload["live_record_count"] = len(live_rotation)
            rpayload["stage5_summary"] = {
                "update": len(order),
                "missing": len(missing_targets),
            }
        if inputs.emit_canonical:
            _attach_canonical_yaml(rpayload, document)
        km_output.emit_json(rpayload, indent=2)
    else:
        km_output.emit_terminal(
            f"ok: {ROTATION_POLICY_FAMILY} ({len(order)} targets){online_suffix}"
        )


def _validate_jit_access_family(inputs: _ValidateInputs) -> None:
    document = inputs.document
    try:
        jit_manifest = load_jit_manifest(document)
    except SchemaError as exc:
        km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    order = _cmd_validate_mod()._jit_apply_order(jit_manifest)
    _emit_canonical_text(
        document,
        emit_canonical=inputs.emit_canonical,
        as_json=inputs.as_json,
    )
    if inputs.as_json:
        jpayload: dict[str, Any] = {
            "ok": True,
            "family": inputs.family,
            "mode": "jit_access_offline",
            "manifest_name": jit_manifest.name,
            "manifest_path": str(inputs.manifest_path.resolve()),
            "stages_completed": [
                "json_schema",
                "semantic_rules",
                "typed_model",
                "uid_ref_graph",
            ],
            "target_count": len(order),
            "online": bool(inputs.online),
        }
        if inputs.emit_canonical:
            _attach_canonical_yaml(jpayload, document)
        km_output.emit_json(jpayload, indent=2)
    else:
        km_output.emit_terminal(f"ok: {JIT_ACCESS_FAMILY} ({len(order)} targets)")


def _validate_schema_only_family(inputs: _ValidateInputs) -> None:
    from keeper_manifest.core.manifest import load_declarative_manifest_document

    document = inputs.document
    family = inputs.family
    try:
        load_declarative_manifest_document(document)
    except SchemaError as exc:
        km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    _emit_canonical_text(
        document,
        emit_canonical=inputs.emit_canonical,
        as_json=inputs.as_json,
    )
    if inputs.as_json:
        payload: dict[str, Any] = {
            "ok": True,
            "family": family,
            "mode": "schema_only",
            "manifest_path": str(inputs.manifest_path.resolve()),
            "stages_completed": ["json_schema", "semantic_rules", "typed_model"],
        }
        if inputs.emit_canonical:
            _attach_canonical_yaml(payload, document)
        km_output.emit_json(payload, indent=2)
    else:
        km_output.emit_terminal(
            f"ok: schema-valid ({family}); uid_ref graph + online stages skipped "
            f"(PAM-only until docs/PAM_PARITY_PROGRAM.md provider slices land)."
        )


def _validate_pam_family(inputs: _ValidateInputs) -> None:
    document = inputs.document
    try:
        assert_preview_keys_allowed(document)
        manifest = Manifest.model_validate(document)
    except SchemaError as exc:
        km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)

    try:
        build_graph(manifest)
    except RefError as exc:
        km_output.emit_err(f"reference error: {exc}")
        sys.exit(EXIT_REF)

    online_suffix = ""
    pam_live: list[LiveRecord] | None = None
    create_count = update_count = delete_count = conflict_count = 0
    if inputs.online:
        online_summary = _run_pam_online_validation(inputs, manifest)
        pam_live = online_summary.pam_live
        online_suffix = online_summary.online_suffix
        create_count = online_summary.create_count
        update_count = online_summary.update_count
        delete_count = online_summary.delete_count
        conflict_count = online_summary.conflict_count

    uid_n = len(manifest.iter_uid_refs())
    if inputs.as_json:
        payload: dict[str, Any] = {
            "ok": True,
            "family": PAM_FAMILY,
            "mode": "pam_full",
            "manifest_name": manifest.name,
            "uid_ref_count": uid_n,
            "stages_completed": ["json_schema", "semantic_rules", "typed_model", "uid_ref_graph"],
        }
        if inputs.online:
            assert pam_live is not None
            payload["stages_completed"].extend(
                ["tenant_capability", "tenant_bindings", "diff_smoke"]
            )
            payload["online"] = True
            payload["live_record_count"] = len(pam_live)
            payload["stage5_summary"] = {
                "create": create_count,
                "update": update_count,
                "delete": delete_count,
                "conflict": conflict_count,
            }
        else:
            payload["online"] = False
        if inputs.emit_canonical:
            payload["canonical_yaml"] = dump_manifest(manifest, fmt="yaml")
        km_output.emit_json(payload, indent=2)
    else:
        km_output.emit_terminal(f"ok: {manifest.name} ({uid_n} uid_refs){online_suffix}")
        if inputs.emit_canonical:
            km_output.emit_terminal_raw(dump_manifest(manifest, fmt="yaml"))


_VALIDATE_NON_PAM_HANDLERS: dict[str, Callable[[_ValidateInputs], None]] = {
    VAULT_MANIFEST_FAMILY: _validate_vault_family,
    ENTERPRISE_FAMILY: _validate_enterprise_family,
    MSP_FAMILY: _validate_msp_family,
    SHARING_FAMILY: _validate_sharing_family,
    ROTATION_POLICY_FAMILY: _validate_rotation_policy_family,
    JIT_ACCESS_FAMILY: _validate_jit_access_family,
}


def _run_non_pam_validate(inputs: _ValidateInputs) -> None:
    if inputs.online:
        _reject_unsupported_online_non_pam(inputs.family)
    handler = _VALIDATE_NON_PAM_HANDLERS.get(inputs.family)
    if handler is not None:
        handler(inputs)
        return
    _validate_schema_only_family(inputs)


__all__ = [
    "_ONLINE_SUPPORTED_NON_PAM_FAMILIES",
    "_VALIDATE_NON_PAM_HANDLERS",
    "_PamOnlineSummary",
    "_ValidateInputs",
    "_VaultOnlineSummary",
    "_attach_canonical_yaml",
    "_canonical_yaml_dump",
    "_diff_counts_basic",
    "_diff_counts_extended",
    "_emit_canonical_text",
    "_exit_if_online_binding_stages_failed",
    "_load_validated_family",
    "_pam_stage4_gateway_check",
    "_prepare_validate_manifest_path",
    "_reject_unsupported_online_non_pam",
    "_run_non_pam_validate",
    "_run_pam_online_validation",
    "_run_vault_online_validation",
    "_validate_enterprise_family",
    "_validate_jit_access_family",
    "_validate_msp_family",
    "_validate_pam_family",
    "_validate_rotation_policy_family",
    "_validate_schema_only_family",
    "_validate_sharing_family",
    "_validate_vault_family",
]
