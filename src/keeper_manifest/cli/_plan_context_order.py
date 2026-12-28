"""Manifest slot unpacking and execution order builders for CLI plan context."""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import click

from keeper_manifest.cli.family_plan_builders import _jit_apply_order, _rotation_policy_apply_order
from keeper_manifest.cli.output import _echo_capability_error
from keeper_manifest.core import (
    IDENTITY_FAMILY,
    K8S_ESO_FAMILY,
    SIEM_FAMILY,
    CapabilityError,
    IdentityManifestV1,
    K8sEsoManifestV1,
    Manifest,
    ManifestError,
    MspManifestV1,
    RefError,
    SchemaError,
    UnsupportedFamilyError,
    build_graph,
    execution_order,
    load_declarative_manifest,
    msp_apply_order,
    redact,
    vault_record_apply_order,
)
from keeper_manifest.core.domains.ai.models_agent_kit import AgentKitManifestV1
from keeper_manifest.core.domains.ai.models_agent_memory_policy import AgentMemoryPolicyManifest
from keeper_manifest.core.domains.ai.models_agentic_skill_policy import AgenticSkillPolicyManifest
from keeper_manifest.core.domains.ai.models_ai_act import AiActProfileManifestV1
from keeper_manifest.core.domains.ai.models_ai_agent import AiAgentManifest
from keeper_manifest.core.domains.ai.models_ai_policy import AiPolicyManifestV1
from keeper_manifest.core.domains.ai.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.domains.ai.models_nhi import NhiAgentManifest
from keeper_manifest.core.domains.automation.models_automator import AutomatorManifestV1
from keeper_manifest.core.domains.compliance.models_cmmc import CmmcProfileManifestV1
from keeper_manifest.core.domains.compliance.models_compliance import ComplianceBundleManifestV1
from keeper_manifest.core.domains.compliance.models_cspm import CspmRemediationManifestV1
from keeper_manifest.core.domains.compliance.models_dora import DoraProfileManifestV1
from keeper_manifest.core.domains.compliance.models_evidence_stream import (
    ContinuousEvidenceStreamManifestV1,
)
from keeper_manifest.core.domains.compliance.models_pqc import PqcPolicyManifestV1
from keeper_manifest.core.domains.compliance.models_trust_chain import TrustChainManifestV1
from keeper_manifest.core.domains.enterprise.models_device_approval import DeviceApprovalManifestV1
from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1
from keeper_manifest.core.domains.enterprise.models_enterprise_api_key import (
    EnterpriseApiKeyManifestV1,
)
from keeper_manifest.core.domains.enterprise.models_scim import ScimManifestV1
from keeper_manifest.core.domains.enterprise.scim_diff import scim_apply_order
from keeper_manifest.core.domains.integrations.models_email import (
    EMAIL_FAMILY,
    OutboundEmailManifestV1,
)
from keeper_manifest.core.domains.integrations.models_integrations_events import EventsManifestV1
from keeper_manifest.core.domains.integrations.models_itsm_gate import ItsmApprovalGateManifestV1
from keeper_manifest.core.domains.integrations.models_mcp import McpSecretsBindingManifestV1
from keeper_manifest.core.domains.integrations.models_mcp_allowlist import McpAllowlistManifest
from keeper_manifest.core.domains.integrations.models_siem import SiemManifestV1
from keeper_manifest.core.domains.integrations.models_slack_gate import SlackApprovalGateManifestV1
from keeper_manifest.core.domains.jit.models_cloud_jit import CloudJitManifestV1
from keeper_manifest.core.domains.jit.models_jit import JitManifestV1
from keeper_manifest.core.domains.ksm.models_ksm import KSM_FAMILY, KsmManifestV1
from keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.domains.pam.models_connection_profile import (
    PamConnectionProfileManifestV1,
)
from keeper_manifest.core.domains.pam.models_db_access import DbAccessPolicyManifestV1
from keeper_manifest.core.domains.pam.models_epm import (
    EPM_FAMILY,
    EPM_POLICY_FAMILY,
    EpmManifestV1,
    EpmPolicyManifestV1,
)
from keeper_manifest.core.domains.pam.models_gateway_ha import GatewayHaManifestV1
from keeper_manifest.core.domains.pam.models_pipeline_env import PipelineEphemeralManifestV1
from keeper_manifest.core.domains.pam.models_privileged_access import PrivilegedAccessManifestV1
from keeper_manifest.core.domains.pam.models_rotation import RotationPolicyManifestV1
from keeper_manifest.core.domains.pam.models_saas_rotation import SaaSRotationManifestV1
from keeper_manifest.core.domains.pam.models_secret_scanner import SecretScannerBridgeManifestV1
from keeper_manifest.core.domains.pam.models_secrets_sync import SecretsSyncManifestV1
from keeper_manifest.core.domains.pam.models_tunnel import TunnelManifestV1
from keeper_manifest.core.domains.policy.models_policy import PolicyManifestV1, policy_apply_order
from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
    KEEPER_MANIFEST_SPEC_FAMILY,
    KeeperManifestSpecManifestV1,
)
from keeper_manifest.core.domains.spiffe.models_spiffe import SpiffeBindingManifestV1
from keeper_manifest.core.domains.vault.models_keeper_drive import KeeperDriveManifestV1
from keeper_manifest.core.domains.workflow.models_workflow import WorkflowManifestV1
from keeper_manifest.core.domains.workflow.models_workflow_gate import WorkflowGateManifestV1
from keeper_manifest.core.enterprise_graph import build_enterprise_graph, enterprise_apply_order
from keeper_manifest.core.ksm_graph import ksm_apply_order
from keeper_manifest.core.manifest import load_declarative_manifest_document, read_manifest_document
from keeper_manifest.core.models_terraform import TERRAFORM_FAMILY, TerraformIntegrationManifestV1
from keeper_manifest.core.schema import ROTATION_POLICY_FAMILY, validate_manifest
from keeper_manifest.core.sharing_graph import sharing_apply_order
from keeper_manifest.core.sharing_models import SharingManifestV1
from keeper_manifest.core.vault_models import VaultManifestV1

EXIT_GENERIC = 1
EXIT_SCHEMA = 2
EXIT_REF = 3
EXIT_CAPABILITY = 5

try:
    from keeper_manifest.core.domains.pam.models_pam_extended import (
        PAM_EXTENDED_FAMILY,
        PamExtendedManifestV1,
    )
except ImportError:
    PAM_EXTENDED_FAMILY = "keeper-pam-extended.v1"  # type: ignore[assignment]

    class PamExtendedManifestV1:  # type: ignore[no-redef]
        """Stub for stripped private module."""


@dataclass
class _PlanManifestSlots:
    """Unpacked manifest family slots produced from a typed declarative load."""

    pam: Manifest | None = None
    vault: VaultManifestV1 | None = None
    sharing: SharingManifestV1 | None = None
    msp: MspManifestV1 | None = None
    identity: IdentityManifestV1 | None = None
    ksm: KsmManifestV1 | None = None
    pam_extended: PamExtendedManifestV1 | None = None
    epm: EpmManifestV1 | None = None
    terraform: TerraformIntegrationManifestV1 | None = None
    k8s_eso: K8sEsoManifestV1 | None = None
    siem: SiemManifestV1 | None = None
    events: EventsManifestV1 | None = None
    epm_policy: EpmPolicyManifestV1 | None = None
    rotation: RotationPolicyManifestV1 | None = None
    jit: JitManifestV1 | None = None
    scim: ScimManifestV1 | None = None
    enterprise: EnterpriseManifestV1 | None = None
    enterprise_api_key: EnterpriseApiKeyManifestV1 | None = None
    privileged_access: PrivilegedAccessManifestV1 | None = None
    nhi: NhiAgentManifest | None = None
    ai_agent: AiAgentManifest | None = None
    agentic_skill_policy: AgenticSkillPolicyManifest | None = None
    agent_memory_policy: AgentMemoryPolicyManifest | None = None
    mcp_allowlist: McpAllowlistManifest | None = None
    workflow: WorkflowManifestV1 | None = None
    saas_rotation: SaaSRotationManifestV1 | None = None
    secrets_sync: SecretsSyncManifestV1 | None = None
    email: OutboundEmailManifestV1 | None = None
    ai_act: AiActProfileManifestV1 | None = None
    ai_policy: AiPolicyManifestV1 | None = None
    ai_token: AiTokenManifestV1 | None = None
    cmmc: CmmcProfileManifestV1 | None = None
    dora: DoraProfileManifestV1 | None = None
    pqc: PqcPolicyManifestV1 | None = None
    itsm_gate: ItsmApprovalGateManifestV1 | None = None
    slack_gate: SlackApprovalGateManifestV1 | None = None
    mcp_binding: McpSecretsBindingManifestV1 | None = None
    spiffe: SpiffeBindingManifestV1 | None = None
    workflow_gate: WorkflowGateManifestV1 | None = None
    trust_chain: TrustChainManifestV1 | None = None
    connection_profile_m: PamConnectionProfileManifestV1 | None = None
    db_access: DbAccessPolicyManifestV1 | None = None
    gateway_ha: GatewayHaManifestV1 | None = None
    tunnel_m: TunnelManifestV1 | None = None
    pipeline_env: PipelineEphemeralManifestV1 | None = None
    cloud_jit: CloudJitManifestV1 | None = None
    compliance_m: ComplianceBundleManifestV1 | None = None
    cspm: CspmRemediationManifestV1 | None = None
    evidence_stream: ContinuousEvidenceStreamManifestV1 | None = None
    secret_scanner: SecretScannerBridgeManifestV1 | None = None
    device_approval: DeviceApprovalManifestV1 | None = None
    automator: AutomatorManifestV1 | None = None
    keeper_drive_m: KeeperDriveManifestV1 | None = None
    agent_kit_m: AgentKitManifestV1 | None = None
    policy: PolicyManifestV1 | None = None
    admin_bootstrap: MspTargetAdminBootstrapManifestV1 | None = None
    manifest_spec_m: KeeperManifestSpecManifestV1 | None = None


def _plan_manifest_slot_loader(
    field_name: str,
) -> Callable[[Any], _PlanManifestSlots]:
    def _load(manifest: Any) -> _PlanManifestSlots:
        return _PlanManifestSlots(**{field_name: manifest})

    return _load


_MANIFEST_SLOT_LOADERS: dict[type[Any], Callable[[Any], _PlanManifestSlots]] = {
    Manifest: _plan_manifest_slot_loader("pam"),
    VaultManifestV1: _plan_manifest_slot_loader("vault"),
    SharingManifestV1: _plan_manifest_slot_loader("sharing"),
    MspManifestV1: _plan_manifest_slot_loader("msp"),
    IdentityManifestV1: _plan_manifest_slot_loader("identity"),
    KsmManifestV1: _plan_manifest_slot_loader("ksm"),
    PamExtendedManifestV1: _plan_manifest_slot_loader("pam_extended"),
    EpmManifestV1: _plan_manifest_slot_loader("epm"),
    TerraformIntegrationManifestV1: _plan_manifest_slot_loader("terraform"),
    K8sEsoManifestV1: _plan_manifest_slot_loader("k8s_eso"),
    SiemManifestV1: _plan_manifest_slot_loader("siem"),
    EventsManifestV1: _plan_manifest_slot_loader("events"),
    EpmPolicyManifestV1: _plan_manifest_slot_loader("epm_policy"),
    RotationPolicyManifestV1: _plan_manifest_slot_loader("rotation"),
    JitManifestV1: _plan_manifest_slot_loader("jit"),
    ScimManifestV1: _plan_manifest_slot_loader("scim"),
    EnterpriseManifestV1: _plan_manifest_slot_loader("enterprise"),
    EnterpriseApiKeyManifestV1: _plan_manifest_slot_loader("enterprise_api_key"),
    PrivilegedAccessManifestV1: _plan_manifest_slot_loader("privileged_access"),
    NhiAgentManifest: _plan_manifest_slot_loader("nhi"),
    AiAgentManifest: _plan_manifest_slot_loader("ai_agent"),
    AgenticSkillPolicyManifest: _plan_manifest_slot_loader("agentic_skill_policy"),
    AgentMemoryPolicyManifest: _plan_manifest_slot_loader("agent_memory_policy"),
    McpAllowlistManifest: _plan_manifest_slot_loader("mcp_allowlist"),
    WorkflowManifestV1: _plan_manifest_slot_loader("workflow"),
    SaaSRotationManifestV1: _plan_manifest_slot_loader("saas_rotation"),
    SecretsSyncManifestV1: _plan_manifest_slot_loader("secrets_sync"),
    OutboundEmailManifestV1: _plan_manifest_slot_loader("email"),
    AiActProfileManifestV1: _plan_manifest_slot_loader("ai_act"),
    AiPolicyManifestV1: _plan_manifest_slot_loader("ai_policy"),
    AiTokenManifestV1: _plan_manifest_slot_loader("ai_token"),
    CmmcProfileManifestV1: _plan_manifest_slot_loader("cmmc"),
    DoraProfileManifestV1: _plan_manifest_slot_loader("dora"),
    PqcPolicyManifestV1: _plan_manifest_slot_loader("pqc"),
    ItsmApprovalGateManifestV1: _plan_manifest_slot_loader("itsm_gate"),
    SlackApprovalGateManifestV1: _plan_manifest_slot_loader("slack_gate"),
    McpSecretsBindingManifestV1: _plan_manifest_slot_loader("mcp_binding"),
    SpiffeBindingManifestV1: _plan_manifest_slot_loader("spiffe"),
    WorkflowGateManifestV1: _plan_manifest_slot_loader("workflow_gate"),
    TrustChainManifestV1: _plan_manifest_slot_loader("trust_chain"),
    PamConnectionProfileManifestV1: _plan_manifest_slot_loader("connection_profile_m"),
    DbAccessPolicyManifestV1: _plan_manifest_slot_loader("db_access"),
    GatewayHaManifestV1: _plan_manifest_slot_loader("gateway_ha"),
    TunnelManifestV1: _plan_manifest_slot_loader("tunnel_m"),
    PipelineEphemeralManifestV1: _plan_manifest_slot_loader("pipeline_env"),
    CloudJitManifestV1: _plan_manifest_slot_loader("cloud_jit"),
    ComplianceBundleManifestV1: _plan_manifest_slot_loader("compliance_m"),
    CspmRemediationManifestV1: _plan_manifest_slot_loader("cspm"),
    ContinuousEvidenceStreamManifestV1: _plan_manifest_slot_loader("evidence_stream"),
    SecretScannerBridgeManifestV1: _plan_manifest_slot_loader("secret_scanner"),
    DeviceApprovalManifestV1: _plan_manifest_slot_loader("device_approval"),
    AutomatorManifestV1: _plan_manifest_slot_loader("automator"),
    KeeperDriveManifestV1: _plan_manifest_slot_loader("keeper_drive_m"),
    AgentKitManifestV1: _plan_manifest_slot_loader("agent_kit_m"),
    PolicyManifestV1: _plan_manifest_slot_loader("policy"),
    MspTargetAdminBootstrapManifestV1: _plan_manifest_slot_loader("admin_bootstrap"),
    KeeperManifestSpecManifestV1: _plan_manifest_slot_loader("manifest_spec_m"),
}


def _unpack_typed_manifest(typed: Any) -> _PlanManifestSlots:
    loader = _MANIFEST_SLOT_LOADERS.get(type(typed))
    if loader is None:
        return _PlanManifestSlots()
    return loader(typed)


def _read_plan_lock_intents(
    ctx: click.Context,
    manifest_path: Path,
    *,
    use_merged_document: bool,
) -> dict[str, Any] | None:
    try:
        if use_merged_document:
            lock_intents = ctx.obj.get("_merged_lock_intents") or {}
            ctx.obj["_lock_intents"] = lock_intents
            merged_doc = ctx.obj.get("_merged_manifest_document")
            return merged_doc if isinstance(merged_doc, dict) else None
        from keeper_manifest.core.manifest import read_manifest_document_with_locks

        doc, lock_intents = read_manifest_document_with_locks(manifest_path)
        ctx.obj["_lock_intents"] = lock_intents
        return doc
    except SchemaError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        if ctx.obj.get("_plan_json_output"):
            km_output.emit_json(
                {
                    "ok": False,
                    "valid": False,
                    "error_kind": "schema_error",
                    "error": str(exc),
                    "exit_code": EXIT_SCHEMA,
                },
                indent=2,
            )
        else:
            km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    except ManifestError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"manifest error: {exc}")
        sys.exit(EXIT_GENERIC)


def _load_plan_typed_manifest(
    ctx: click.Context,
    manifest_path: Path,
    *,
    use_merged_document: bool,
    merged_document: dict[str, Any] | None,
) -> Any:
    try:
        state_registry = ctx.obj.get("_apply_state_registry") if isinstance(ctx.obj, dict) else None
        if use_merged_document:
            assert merged_document is not None
            doc = (
                state_registry.resolve_manifest_refs(merged_document)
                if state_registry is not None and len(state_registry) > 0
                else merged_document
            )
            return load_declarative_manifest_document(doc)
        if state_registry is not None and len(state_registry) > 0:
            doc = read_manifest_document(manifest_path)
            return load_declarative_manifest_document(state_registry.resolve_manifest_refs(doc))
        return load_declarative_manifest(manifest_path)
    except SchemaError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        if ctx.obj.get("_plan_json_output"):
            km_output.emit_json(
                {
                    "ok": False,
                    "valid": False,
                    "error_kind": "schema_error",
                    "error": str(exc),
                    "exit_code": EXIT_SCHEMA,
                },
                indent=2,
            )
        else:
            km_output.emit_err(f"validation failed: {exc}")
        sys.exit(EXIT_SCHEMA)
    except RefError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"reference error: {exc}")
        sys.exit(EXIT_REF)
    except CapabilityError as exc:
        _echo_capability_error("capability error", exc)
        sys.exit(EXIT_CAPABILITY)
    except UnsupportedFamilyError as exc:
        return _load_plan_typed_manifest_unsupported_fallback(
            ctx,
            manifest_path,
            use_merged_document=use_merged_document,
            merged_document=merged_document,
            exc=exc,
        )
    except ManifestError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"manifest error: {exc}")
        sys.exit(EXIT_GENERIC)


def _load_plan_typed_manifest_unsupported_fallback(
    ctx: click.Context,
    manifest_path: Path,
    *,
    use_merged_document: bool,
    merged_document: dict[str, Any] | None,
    exc: UnsupportedFamilyError,
) -> Any:
    try:
        document = merged_document if use_merged_document else read_manifest_document(manifest_path)
        assert isinstance(document, dict)
        family = validate_manifest(document)
    except (SchemaError, RefError, CapabilityError, ManifestError) as fallback_exc:
        if isinstance(fallback_exc, CapabilityError):
            _echo_capability_error("capability error", fallback_exc)
        else:
            from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

            km_output.emit_err(f"capability error: {redact(str(fallback_exc))}")
        sys.exit(EXIT_CAPABILITY)
    if family == ROTATION_POLICY_FAMILY:
        try:
            return RotationPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as rotation_exc:
            from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

            km_output.emit_err(f"validation failed: typed validation failed: {rotation_exc}")
            sys.exit(EXIT_SCHEMA)
    if family == EPM_POLICY_FAMILY:
        try:
            return EpmPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as epm_policy_exc:
            from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

            km_output.emit_err(f"validation failed: typed validation failed: {epm_policy_exc}")
            sys.exit(EXIT_SCHEMA)
    _echo_capability_error("capability error", exc)
    sys.exit(EXIT_CAPABILITY)


def _resolve_plan_manifest_name(
    first: _PlanManifestSlots | str,
    second: Path | _PlanManifestSlots,
    raw: Mapping[str, Any] | None = None,
    manifest_path: Path | None = None,
) -> str:
    if isinstance(first, str) and isinstance(second, _PlanManifestSlots):
        family = first
        slots = second
        path_obj = manifest_path or Path(family)
        for attr, resolver in _PLAN_MANIFEST_NAME_RESOLVERS:
            value = getattr(slots, attr)
            if value is not None:
                return resolver(value, path_obj)
        if isinstance(raw, Mapping):
            raw_name = raw.get("name")
            if isinstance(raw_name, str) and raw_name.strip():
                return raw_name.strip()
            meta = raw.get("metadata")
            if isinstance(meta, Mapping):
                meta_name = meta.get("name")
                if isinstance(meta_name, str) and meta_name.strip():
                    return meta_name.strip()
        if manifest_path is not None and manifest_path.stem:
            return manifest_path.stem
        return family

    slots_obj = cast(_PlanManifestSlots, first)
    path_arg = second if isinstance(second, Path) else Path(str(second))
    for attr, resolver in _PLAN_MANIFEST_NAME_RESOLVERS:
        value = getattr(slots_obj, attr)
        if value is not None:
            return resolver(value, path_arg)
    return path_arg.stem


def _manifest_name_from_stem(_manifest: Any, manifest_path: Path) -> str:
    return manifest_path.stem


def _manifest_name_siem(manifest: SiemManifestV1, _manifest_path: Path) -> str:
    return manifest.name or SIEM_FAMILY


def _manifest_name_email(manifest: OutboundEmailManifestV1, _manifest_path: Path) -> str:
    return manifest.name or EMAIL_FAMILY


def _manifest_name_manifest_spec(
    manifest: KeeperManifestSpecManifestV1, _manifest_path: Path
) -> str:
    return manifest.name or KEEPER_MANIFEST_SPEC_FAMILY


_PLAN_MANIFEST_NAME_RESOLVERS: list[tuple[str, Callable[[Any, Path], str]]] = [
    ("pam", lambda m, _p: m.name),
    ("msp", lambda m, _p: m.name),
    ("rotation", lambda m, _p: m.name),
    ("jit", lambda m, _p: m.name),
    ("identity", lambda _m, _p: IDENTITY_FAMILY),
    ("events", lambda m, _p: m.name),
    ("pam_extended", lambda _m, _p: PAM_EXTENDED_FAMILY),
    ("epm", lambda _m, _p: EPM_FAMILY),
    ("terraform", lambda _m, _p: TERRAFORM_FAMILY),
    ("k8s_eso", lambda _m, _p: K8S_ESO_FAMILY),
    ("siem", _manifest_name_siem),
    ("scim", lambda m, _p: m.name),
    ("workflow", lambda _m, _p: "keeper-workflow"),
    ("saas_rotation", lambda _m, _p: "keeper-saas-rotation"),
    ("secrets_sync", lambda _m, _p: "keeper-secrets-sync"),
    ("email", _manifest_name_email),
    ("epm_policy", lambda _m, _p: EPM_POLICY_FAMILY),
    ("ai_act", _manifest_name_from_stem),
    ("ai_policy", _manifest_name_from_stem),
    ("ai_token", _manifest_name_from_stem),
    ("cmmc", _manifest_name_from_stem),
    ("dora", _manifest_name_from_stem),
    ("pqc", _manifest_name_from_stem),
    ("itsm_gate", _manifest_name_from_stem),
    ("slack_gate", _manifest_name_from_stem),
    ("mcp_binding", _manifest_name_from_stem),
    ("spiffe", _manifest_name_from_stem),
    ("workflow_gate", _manifest_name_from_stem),
    ("trust_chain", _manifest_name_from_stem),
    ("connection_profile_m", _manifest_name_from_stem),
    ("db_access", _manifest_name_from_stem),
    ("gateway_ha", _manifest_name_from_stem),
    ("tunnel_m", _manifest_name_from_stem),
    ("pipeline_env", _manifest_name_from_stem),
    ("cloud_jit", _manifest_name_from_stem),
    ("compliance_m", _manifest_name_from_stem),
    ("cspm", _manifest_name_from_stem),
    ("evidence_stream", _manifest_name_from_stem),
    ("secret_scanner", _manifest_name_from_stem),
    ("device_approval", _manifest_name_from_stem),
    ("automator", _manifest_name_from_stem),
    ("keeper_drive_m", _manifest_name_from_stem),
    ("agent_kit_m", _manifest_name_from_stem),
    ("policy", lambda m, _p: m.name),
    ("agentic_skill_policy", lambda m, _p: m.name),
    ("agent_memory_policy", lambda m, _p: m.name),
    ("mcp_allowlist", lambda m, _p: m.name),
    ("admin_bootstrap", lambda _m, _p: MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY),
    ("manifest_spec_m", _manifest_name_manifest_spec),
    ("enterprise", lambda m, p: m.name or p.stem),
    ("enterprise_api_key", _manifest_name_from_stem),
]


def _plan_order_keeper_drive(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    from keeper_manifest.core.domains.vault.keeper_drive_diff import _sort_folders_parent_first

    manifest = slots.keeper_drive_m
    if manifest is None:
        return []
    folders = _sort_folders_parent_first(list(manifest.folders))
    return (
        [str(f.uid_ref) for f in folders]
        + [str(fl.uid_ref) for fl in manifest.files]
        + [str(sh.uid_ref) for sh in manifest.shares]
    )


def _plan_order_empty(_ctx: click.Context, _slots: _PlanManifestSlots) -> list[str]:
    return []


def _plan_order_pam(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.pam is not None
    graph = build_graph(slots.pam)
    return execution_order(graph)


def _plan_order_vault(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.vault is not None
    return vault_record_apply_order(slots.vault)


def _plan_order_msp(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.msp is not None
    return msp_apply_order(slots.msp)


def _plan_order_sharing(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.sharing is not None
    return sharing_apply_order(slots.sharing)


def _plan_order_rotation(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.rotation is not None
    return _rotation_policy_apply_order(slots.rotation)


def _plan_order_jit(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.jit is not None
    return _jit_apply_order(slots.jit)


def _plan_order_scim(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.scim is not None
    return scim_apply_order(slots.scim)


def _plan_order_enterprise(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.enterprise is not None
    build_enterprise_graph(slots.enterprise)
    return enterprise_apply_order(slots.enterprise)


def _plan_order_enterprise_api_key(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.enterprise_api_key is not None
    return [row.uid_ref for row in slots.enterprise_api_key.api_keys]


def _plan_order_identity(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.identity is not None
    order = [domain.name for domain in slots.identity.domains]
    order.extend(uid_ref for uid_ref, _kind in slots.identity.iter_uid_refs())
    if slots.identity.outbound_email is not None:
        order.append("outbound_email")
    return order


def _plan_order_ksm(ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.ksm is not None
    provider_name = ctx.obj.get("provider", "mock")
    if provider_name == "service":
        raise CapabilityError(
            reason=(f"{KSM_FAMILY} plan/apply is not implemented for {provider_name} provider"),
            next_action=(
                "use `--provider commander` for supported KSM app lifecycle rows "
                "or `--provider mock` for full offline simulation"
            ),
        )
    return ksm_apply_order(slots.ksm)


def _plan_order_uid_ref_iter(
    _ctx: click.Context, slots: _PlanManifestSlots, attr: str
) -> list[str]:
    manifest = getattr(slots, attr)
    assert manifest is not None
    return [uid_ref for uid_ref, _kind in manifest.iter_uid_refs()]


def _plan_order_events(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    return _plan_order_uid_ref_iter(_ctx, slots, "events")


def _plan_order_pam_extended(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.pam_extended is not None
    return [uid_ref for uid_ref, _kind in slots.pam_extended.iter_object_refs()]


def _plan_order_epm(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.epm is not None
    order = [uid_ref for uid_ref, _kind in slots.epm.iter_uid_refs()]
    if slots.epm.audit_config is not None:
        order.append("audit_config")
    return order


def _plan_order_epm_policy(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.epm_policy is not None
    order = [f"default_policies:{category}" for category in slots.epm_policy.default_policies]
    order.extend(
        str(getattr(policy, "uid_ref", None) or policy.name) for policy in slots.epm_policy.policies
    )
    return order


def _plan_order_terraform(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.terraform is not None
    return [
        f"{row.keeper_manifest_family}:{row.tf_resource_type}"
        for row in slots.terraform.resource_mappings
    ]


def _plan_order_workflow(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.workflow is not None
    return [
        c.uid_ref
        for c in slots.workflow.workflows + slots.workflow.approvers + slots.workflow.requests
        if c.uid_ref
    ]


def _plan_order_saas_rotation(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.saas_rotation is not None
    return [
        c.uid_ref
        for c in (list(slots.saas_rotation.rotations) + list(slots.saas_rotation.bindings))
        if c.uid_ref
    ]


def _plan_order_secrets_sync(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.secrets_sync is not None
    return [c.uid_ref for c in slots.secrets_sync.sync_configs if c.uid_ref]


def _plan_order_device_approval(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.device_approval is not None
    return [entry.uid_ref for entry in slots.device_approval.approvals]


def _plan_order_automator(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.automator is not None
    return [entry.uid_ref for entry in slots.automator.automators]


def _plan_order_policy(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.policy is not None
    return policy_apply_order(slots.policy)


def _plan_order_admin_bootstrap(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.admin_bootstrap is not None
    return [row.uid_ref for row in slots.admin_bootstrap.admin_bootstraps]


def _plan_order_manifest_spec(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    assert slots.manifest_spec_m is not None
    return [entry.uid_ref for entry in slots.manifest_spec_m.specs]


def _plan_order_k8s_eso(_ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    from keeper_manifest.providers.k8s_eso_provider import k8s_eso_apply_order  # noqa: PLC0415

    assert slots.k8s_eso is not None
    return k8s_eso_apply_order(slots.k8s_eso)


_PLAN_ORDER_BUILDERS: list[tuple[str, Callable[[click.Context, _PlanManifestSlots], list[str]]]] = [
    ("pam", _plan_order_pam),
    ("vault", _plan_order_vault),
    ("msp", _plan_order_msp),
    ("sharing", _plan_order_sharing),
    ("rotation", _plan_order_rotation),
    ("jit", _plan_order_jit),
    ("scim", _plan_order_scim),
    ("enterprise", _plan_order_enterprise),
    ("enterprise_api_key", _plan_order_enterprise_api_key),
    ("identity", _plan_order_identity),
    ("ksm", _plan_order_ksm),
    ("events", _plan_order_events),
    ("pam_extended", _plan_order_pam_extended),
    ("epm", _plan_order_epm),
    ("epm_policy", _plan_order_epm_policy),
    ("terraform", _plan_order_terraform),
    ("k8s_eso", _plan_order_k8s_eso),
    ("siem", lambda ctx, s: _plan_order_uid_ref_iter(ctx, s, "siem")),
    ("email", lambda ctx, s: _plan_order_uid_ref_iter(ctx, s, "email")),
    ("privileged_access", lambda ctx, s: _plan_order_uid_ref_iter(ctx, s, "privileged_access")),
    ("nhi", lambda ctx, s: _plan_order_uid_ref_iter(ctx, s, "nhi")),
    ("ai_agent", lambda ctx, s: _plan_order_uid_ref_iter(ctx, s, "ai_agent")),
    (
        "agentic_skill_policy",
        lambda ctx, s: _plan_order_uid_ref_iter(ctx, s, "agentic_skill_policy"),
    ),
    ("agent_memory_policy", lambda ctx, s: _plan_order_uid_ref_iter(ctx, s, "agent_memory_policy")),
    ("mcp_allowlist", lambda ctx, s: _plan_order_uid_ref_iter(ctx, s, "mcp_allowlist")),
    ("workflow", _plan_order_workflow),
    ("saas_rotation", _plan_order_saas_rotation),
    ("secrets_sync", _plan_order_secrets_sync),
    ("ai_act", _plan_order_empty),
    ("ai_policy", _plan_order_empty),
    ("ai_token", _plan_order_empty),
    ("cmmc", _plan_order_empty),
    ("dora", _plan_order_empty),
    ("pqc", _plan_order_empty),
    ("itsm_gate", _plan_order_empty),
    ("slack_gate", _plan_order_empty),
    ("mcp_binding", _plan_order_empty),
    ("spiffe", _plan_order_empty),
    ("workflow_gate", _plan_order_empty),
    ("trust_chain", _plan_order_empty),
    ("connection_profile_m", _plan_order_empty),
    ("db_access", _plan_order_empty),
    ("gateway_ha", _plan_order_empty),
    ("tunnel_m", _plan_order_empty),
    ("pipeline_env", _plan_order_empty),
    ("cloud_jit", _plan_order_empty),
    ("compliance_m", _plan_order_empty),
    ("cspm", _plan_order_empty),
    ("evidence_stream", _plan_order_empty),
    ("secret_scanner", _plan_order_empty),
    ("device_approval", _plan_order_device_approval),
    ("automator", _plan_order_automator),
    ("keeper_drive_m", _plan_order_keeper_drive),
    ("agent_kit_m", _plan_order_empty),
    ("policy", _plan_order_policy),
    ("admin_bootstrap", _plan_order_admin_bootstrap),
    ("manifest_spec_m", _plan_order_manifest_spec),
]


def _build_plan_execution_order(ctx: click.Context, slots: _PlanManifestSlots) -> list[str]:
    for attr, builder in _PLAN_ORDER_BUILDERS:
        if getattr(slots, attr) is not None:
            return builder(ctx, slots)
    raise CapabilityError(
        "plan is not supported for this manifest family; "
        "use `keeper-manifest validate` to check schema only",
        next_action="keeper-manifest validate <path>",
    )


__all__ = [
    "_MANIFEST_SLOT_LOADERS",
    "_PLAN_MANIFEST_NAME_RESOLVERS",
    "_PLAN_ORDER_BUILDERS",
    "_PlanManifestSlots",
    "_build_plan_execution_order",
    "_load_plan_typed_manifest",
    "_load_plan_typed_manifest_unsupported_fallback",
    "_manifest_name_email",
    "_manifest_name_from_stem",
    "_manifest_name_manifest_spec",
    "_manifest_name_siem",
    "_plan_manifest_slot_loader",
    "_plan_order_admin_bootstrap",
    "_plan_order_automator",
    "_plan_order_device_approval",
    "_plan_order_empty",
    "_plan_order_enterprise",
    "_plan_order_enterprise_api_key",
    "_plan_order_epm",
    "_plan_order_epm_policy",
    "_plan_order_events",
    "_plan_order_identity",
    "_plan_order_jit",
    "_plan_order_k8s_eso",
    "_plan_order_ksm",
    "_plan_order_manifest_spec",
    "_plan_order_msp",
    "_plan_order_pam",
    "_plan_order_pam_extended",
    "_plan_order_policy",
    "_plan_order_rotation",
    "_plan_order_saas_rotation",
    "_plan_order_scim",
    "_plan_order_secrets_sync",
    "_plan_order_sharing",
    "_plan_order_terraform",
    "_plan_order_uid_ref_iter",
    "_plan_order_vault",
    "_plan_order_workflow",
    "_read_plan_lock_intents",
    "_resolve_plan_manifest_name",
    "_unpack_typed_manifest",
]
