# ruff: noqa: F401
"""Plan-context loading and provider construction for CLI plan/apply paths."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import click

from keeper_manifest.cli._plan_context_helpers import (
    _GENERIC_LIVE_SKIP_SLOT_ATTRS,
    _MANIFEST_SLOT_LOADERS,
    _PLAN_LIVE_DISCOVERY_BUILDERS,
    _PLAN_MANIFEST_NAME_RESOLVERS,
    _PLAN_ORDER_BUILDERS,
    _build_plan_execution_order,
    _discover_optional_plan_state,
    _discover_plan_enterprise_api_keys,
    _discover_plan_enterprise_state,
    _discover_plan_epm_policy_state,
    _discover_plan_ksm_state,
    _discover_plan_live_state,
    _discover_plan_msp_state,
    _discover_plan_siem_alerts,
    _discover_plan_workflow_gates,
    _epm_policy_live_rules_from_snapshot,
    _live_discover_admin_bootstrap,
    _live_discover_enterprise,
    _live_discover_enterprise_api_keys,
    _live_discover_epm_policy,
    _live_discover_gateway_ha,
    _live_discover_generic,
    _live_discover_ksm,
    _live_discover_msp,
    _live_discover_siem,
    _live_discover_workflow_gates,
    _load_admin_bootstrap_context,
    _load_plan_typed_manifest,
    _load_plan_typed_manifest_unsupported_fallback,
    _manifest_name_email,
    _manifest_name_from_stem,
    _manifest_name_manifest_spec,
    _manifest_name_siem,
    _plan_live_optional_handler,
    _plan_manifest_slot_loader,
    _plan_order_admin_bootstrap,
    _plan_order_automator,
    _plan_order_device_approval,
    _plan_order_empty,
    _plan_order_enterprise,
    _plan_order_enterprise_api_key,
    _plan_order_epm,
    _plan_order_epm_policy,
    _plan_order_events,
    _plan_order_identity,
    _plan_order_jit,
    _plan_order_k8s_eso,
    _plan_order_ksm,
    _plan_order_manifest_spec,
    _plan_order_msp,
    _plan_order_pam,
    _plan_order_pam_extended,
    _plan_order_policy,
    _plan_order_rotation,
    _plan_order_saas_rotation,
    _plan_order_scim,
    _plan_order_secrets_sync,
    _plan_order_sharing,
    _plan_order_terraform,
    _plan_order_uid_ref_iter,
    _plan_order_vault,
    _plan_order_workflow,
    _PlanLiveDiscoveryHandler,
    _PlanLiveState,
    _PlanManifestSlots,
    _read_plan_lock_intents,
    _resolve_plan_manifest_name,
    _serialise_first_manifest,
    _should_discover_generic_live,
    _slots_to_provider_kwargs,
    _unpack_typed_manifest,
    _vault_live_inputs,
)
from keeper_manifest.cli.family_plan_builders import _jit_apply_order, _rotation_policy_apply_order
from keeper_manifest.cli.msp_adoption import (
    _mock_adopt_managed_companies,
)
from keeper_manifest.cli.output import _echo_capability_error
from keeper_manifest.core import (
    IDENTITY_FAMILY,
    K8S_ESO_FAMILY,
    SIEM_FAMILY,
    CapabilityError,
    Change,
    ChangeKind,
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
from keeper_manifest.core.capabilities import (
    DISPATCH_ATTR_TO_FAMILY,
    KNOWN_PROVIDERS,
    require_static_family_support,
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
    ENTERPRISE_API_KEY_FAMILY,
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
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.ksm_graph import ksm_apply_order
from keeper_manifest.core.manifest import load_declarative_manifest_document, read_manifest_document
from keeper_manifest.core.models_terraform import TERRAFORM_FAMILY, TerraformIntegrationManifestV1
from keeper_manifest.core.schema import ROTATION_POLICY_FAMILY, validate_manifest
from keeper_manifest.core.sharing_graph import sharing_apply_order
from keeper_manifest.core.sharing_models import SharingManifestV1
from keeper_manifest.core.vault_models import VaultManifestV1
from keeper_manifest.providers import (
    CommanderCliProvider,
    CommanderServiceProvider,
    KsmMockProvider,
    MockProvider,
)
from keeper_manifest.providers.ai_policy_provider import AiPolicyProvider
from keeper_manifest.providers.ai_token_provider import AiTokenProvider
from keeper_manifest.providers.k8s_eso_provider import k8s_eso_apply_order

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


if not hasattr(MockProvider, "adopt_managed_companies"):
    setattr(MockProvider, "adopt_managed_companies", _mock_adopt_managed_companies)


@dataclass
class PlanLoadBundle:
    """Result of loading a manifest for plan/diff/apply.

    Field naming convention: most manifest fields use the family-derived name directly
    (e.g. ``vault``, ``sharing``, ``enterprise``). Fields that collide with Python
    builtins or that were added after the first cohort use a ``_m`` suffix
    (``connection_profile_m``, ``tunnel_m``, ``compliance_m``, ``keeper_drive_m``,
    ``agent_kit_m``). New fields should prefer the direct name unless there is a
    collision; ``_m`` is intentional legacy, not a mistake.
    """

    pam: Manifest | None
    vault: VaultManifestV1 | None
    sharing: SharingManifestV1 | None
    msp: MspManifestV1 | None
    identity: IdentityManifestV1 | None
    ksm: KsmManifestV1 | None
    pam_extended: PamExtendedManifestV1 | None
    epm: EpmManifestV1 | None
    terraform: TerraformIntegrationManifestV1 | None
    k8s_eso: K8sEsoManifestV1 | None
    siem: SiemManifestV1 | None
    rotation: RotationPolicyManifestV1 | None
    jit: JitManifestV1 | None
    scim: ScimManifestV1 | None
    enterprise: EnterpriseManifestV1 | None
    enterprise_api_key: EnterpriseApiKeyManifestV1 | None
    privileged_access: PrivilegedAccessManifestV1 | None
    nhi: NhiAgentManifest | None
    ai_agent: AiAgentManifest | None
    agentic_skill_policy: AgenticSkillPolicyManifest | None
    agent_memory_policy: AgentMemoryPolicyManifest | None
    mcp_allowlist: McpAllowlistManifest | None
    workflow: WorkflowManifestV1 | None
    saas_rotation: SaaSRotationManifestV1 | None
    secrets_sync: SecretsSyncManifestV1 | None
    email: OutboundEmailManifestV1 | None
    epm_policy: EpmPolicyManifestV1 | None
    manifest_name: str
    order: list[str]
    live: list[LiveRecord]
    live_msp: list[dict[str, Any]]
    live_ksm: dict[str, list[dict[str, Any]]]
    live_record_type_defs: list[dict[str, Any]]
    live_enterprise: dict[str, Any] | None
    live_enterprise_api_keys: Any
    live_identity_configuration: dict[str, Any]
    live_events_configuration: dict[str, Any]
    live_rotation_policies: dict[str, Any]
    live_policies: dict[str, Any]
    live_saas_rotation: dict[str, Any]
    live_secrets_sync: dict[str, Any]
    live_email_configs: dict[str, Any]
    live_scim_endpoints: dict[str, Any]
    live_tunnel_configs: dict[str, Any]
    live_connection_profiles: dict[str, Any]
    live_gateway_ha: dict[str, Any] | None
    live_privileged_access: dict[str, Any]
    live_pam_extended: dict[str, Any]
    live_keeper_drive: dict[str, Any]
    live_workflows: dict[str, Any]
    live_workflow_gates: dict[str, Any]
    live_siem_alerts: dict[str, Any]
    live_epm_policies: dict[str, Any]
    live_epm_policy_rules: dict[str, Any]
    live_epm_policy_conflicts: list[Change]
    provider: Any
    events: EventsManifestV1 | None
    ai_act: AiActProfileManifestV1 | None
    ai_policy: AiPolicyManifestV1 | None
    ai_token: AiTokenManifestV1 | None
    cmmc: CmmcProfileManifestV1 | None
    dora: DoraProfileManifestV1 | None
    pqc: PqcPolicyManifestV1 | None
    itsm_gate: ItsmApprovalGateManifestV1 | None
    slack_gate: SlackApprovalGateManifestV1 | None
    mcp_binding: McpSecretsBindingManifestV1 | None
    spiffe: SpiffeBindingManifestV1 | None
    workflow_gate: WorkflowGateManifestV1 | None
    trust_chain: TrustChainManifestV1 | None
    connection_profile_m: PamConnectionProfileManifestV1 | None
    db_access: DbAccessPolicyManifestV1 | None
    gateway_ha: GatewayHaManifestV1 | None
    tunnel_m: TunnelManifestV1 | None
    pipeline_env: PipelineEphemeralManifestV1 | None
    cloud_jit: CloudJitManifestV1 | None
    compliance_m: ComplianceBundleManifestV1 | None
    cspm: CspmRemediationManifestV1 | None
    evidence_stream: ContinuousEvidenceStreamManifestV1 | None
    secret_scanner: SecretScannerBridgeManifestV1 | None
    device_approval: DeviceApprovalManifestV1 | None
    automator: AutomatorManifestV1 | None
    keeper_drive_m: KeeperDriveManifestV1 | None
    agent_kit_m: AgentKitManifestV1 | None
    policy: PolicyManifestV1 | None
    admin_bootstrap: MspTargetAdminBootstrapManifestV1 | None = None
    live_admin_bootstrap_users: list[dict[str, Any]] = field(default_factory=list)
    family_live_state: dict[str, Any] = field(default_factory=dict)
    live_gateway_ha_observation: Any = None


def _same_manifest_path(candidate: Path, base: Path) -> bool:
    """Compare manifest paths lexically before touching the filesystem."""
    if candidate == base:
        return True
    cand_norm = os.path.normpath(os.path.abspath(os.fspath(candidate)))
    base_norm = os.path.normpath(os.path.abspath(os.fspath(base)))
    if cand_norm == base_norm:
        return True
    return candidate.resolve() == base.resolve()


def _load_plan_context(
    ctx: click.Context,
    manifest_path: Path,
    *,
    make_provider: Callable[..., Any] | None = None,
) -> PlanLoadBundle:
    merged_base_path = ctx.obj.get("_merged_manifest_base_path")
    merged_document = ctx.obj.get("_merged_manifest_document")
    use_merged_document = (
        isinstance(merged_document, dict)
        and isinstance(merged_base_path, Path)
        and _same_manifest_path(manifest_path, merged_base_path)
    )
    snapshot_doc = _read_plan_lock_intents(
        ctx, manifest_path, use_merged_document=use_merged_document
    )
    effective_doc = (
        merged_document
        if use_merged_document and isinstance(merged_document, dict)
        else snapshot_doc
    )
    typed = _load_plan_typed_manifest(
        ctx,
        manifest_path,
        use_merged_document=use_merged_document or isinstance(effective_doc, dict),
        merged_document=effective_doc if isinstance(effective_doc, dict) else None,
    )
    slots = _unpack_typed_manifest(typed)
    manifest_name = _resolve_plan_manifest_name(slots, manifest_path)
    try:
        order = _build_plan_execution_order(ctx, slots)
    except RefError as exc:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(f"reference error: {exc}")
        sys.exit(EXIT_REF)
    except CapabilityError as exc:
        _echo_capability_error("capability error", exc)
        sys.exit(EXIT_CAPABILITY)

    provider_name = str(ctx.obj.get("provider", "mock"))
    if provider_name != "mock":
        try:
            runtime_profile = None
            for slot_attr, family_id in DISPATCH_ATTR_TO_FAMILY.items():
                slot_val = getattr(slots, slot_attr, None)
                if slot_val is None:
                    continue
                require_static_family_support(provider_name, family_id, "plan")
                if provider_name == "commander":
                    if runtime_profile is None:
                        from keeper_manifest.providers import commander_version  # noqa: PLC0415

                        runtime_profile = commander_version.build_commander_capability_profile(
                            provider="commander"
                        )
                    decision = runtime_profile.evaluate_family(
                        family_id,
                        "plan",
                        manifest=slot_val,
                    )
                    if not decision.supported:
                        raise CapabilityError(
                            reason=(
                                decision.reason or f"provider 'commander' cannot plan {family_id}"
                            ),
                            next_action=(
                                decision.next_action or "install keepercommander>=18.0.0,<19"
                            ),
                        )
        except CapabilityError as exc:
            _echo_capability_error("capability error", exc)
            sys.exit(EXIT_CAPABILITY)

    provider_factory = _make_provider if make_provider is None else make_provider
    provider = provider_factory(ctx, manifest_path, **_slots_to_provider_kwargs(slots))
    live_state = _discover_plan_live_state(ctx, provider, slots, manifest_name=manifest_name)
    from keeper_manifest.cli._dispatch.live_state import discover_family_states

    try:
        family_live_state = discover_family_states(
            provider,
            slots,
            provider_name=str(ctx.obj.get("provider", "mock")),
            manifest_name=manifest_name,
        )
    except CapabilityError as exc:
        _echo_capability_error("capability error", exc)
        sys.exit(EXIT_CAPABILITY)

    return PlanLoadBundle(
        pam=slots.pam,
        vault=slots.vault,
        sharing=slots.sharing,
        msp=slots.msp,
        identity=slots.identity,
        ksm=slots.ksm,
        pam_extended=slots.pam_extended,
        epm=slots.epm,
        terraform=slots.terraform,
        k8s_eso=slots.k8s_eso,
        siem=slots.siem,
        rotation=slots.rotation,
        jit=slots.jit,
        scim=slots.scim,
        enterprise=slots.enterprise,
        enterprise_api_key=slots.enterprise_api_key,
        privileged_access=slots.privileged_access,
        nhi=slots.nhi,
        ai_agent=slots.ai_agent,
        agentic_skill_policy=slots.agentic_skill_policy,
        agent_memory_policy=slots.agent_memory_policy,
        mcp_allowlist=slots.mcp_allowlist,
        workflow=slots.workflow,
        saas_rotation=slots.saas_rotation,
        secrets_sync=slots.secrets_sync,
        email=slots.email,
        epm_policy=slots.epm_policy,
        ai_act=slots.ai_act,
        ai_policy=slots.ai_policy,
        ai_token=slots.ai_token,
        cmmc=slots.cmmc,
        dora=slots.dora,
        pqc=slots.pqc,
        itsm_gate=slots.itsm_gate,
        slack_gate=slots.slack_gate,
        mcp_binding=slots.mcp_binding,
        spiffe=slots.spiffe,
        workflow_gate=slots.workflow_gate,
        trust_chain=slots.trust_chain,
        connection_profile_m=slots.connection_profile_m,
        db_access=slots.db_access,
        gateway_ha=slots.gateway_ha,
        tunnel_m=slots.tunnel_m,
        pipeline_env=slots.pipeline_env,
        cloud_jit=slots.cloud_jit,
        compliance_m=slots.compliance_m,
        cspm=slots.cspm,
        evidence_stream=slots.evidence_stream,
        secret_scanner=slots.secret_scanner,
        device_approval=slots.device_approval,
        automator=slots.automator,
        keeper_drive_m=slots.keeper_drive_m,
        agent_kit_m=slots.agent_kit_m,
        policy=slots.policy,
        manifest_name=manifest_name,
        order=order,
        live=live_state.live,
        live_msp=live_state.live_msp,
        live_ksm=live_state.live_ksm,
        live_record_type_defs=live_state.live_record_type_defs,
        live_enterprise=live_state.live_enterprise,
        live_enterprise_api_keys=live_state.live_enterprise_api_keys,
        live_identity_configuration=live_state.live_identity_configuration,
        live_events_configuration=live_state.live_events_configuration,
        live_rotation_policies=live_state.live_rotation_policies,
        live_policies=live_state.live_policies,
        live_saas_rotation=live_state.live_saas_rotation,
        live_secrets_sync=live_state.live_secrets_sync,
        live_email_configs=live_state.live_email_configs,
        live_scim_endpoints=live_state.live_scim_endpoints,
        live_tunnel_configs=live_state.live_tunnel_configs,
        live_connection_profiles=live_state.live_connection_profiles,
        live_gateway_ha=live_state.live_gateway_ha,
        live_privileged_access=live_state.live_privileged_access,
        live_pam_extended=live_state.live_pam_extended,
        live_keeper_drive=live_state.live_keeper_drive,
        live_workflows=live_state.live_workflows,
        live_workflow_gates=live_state.live_workflow_gates,
        live_siem_alerts=live_state.live_siem_alerts,
        live_epm_policies=live_state.live_epm_policies,
        live_epm_policy_rules=live_state.live_epm_policy_rules,
        live_epm_policy_conflicts=live_state.live_epm_policy_conflicts,
        provider=provider,
        events=slots.events,
        admin_bootstrap=slots.admin_bootstrap,
        live_admin_bootstrap_users=live_state.live_admin_bootstrap_users,
        family_live_state=family_live_state,
        live_gateway_ha_observation=live_state.live_gateway_ha_observation,
    )


def _first_manifest_target_mc(
    candidates: tuple[tuple[str, Any, bool], ...],
) -> str | None:
    for _name, value, _as_dict in candidates:
        if value is None:
            continue
        raw_target_mc = getattr(value, "target_mc", None)
        if raw_target_mc not in (None, ""):
            return str(raw_target_mc)
    return None


def _make_provider(
    ctx: click.Context,
    manifest_path: Path,
    *,
    pam: Manifest | None = None,
    vault: VaultManifestV1 | None = None,
    sharing: SharingManifestV1 | None = None,
    msp: MspManifestV1 | None = None,
    identity: IdentityManifestV1 | None = None,
    events: EventsManifestV1 | None = None,
    ksm: KsmManifestV1 | None = None,
    enterprise: EnterpriseManifestV1 | None = None,
    enterprise_api_key: EnterpriseApiKeyManifestV1 | None = None,
    rotation: RotationPolicyManifestV1 | None = None,
    jit: JitManifestV1 | None = None,
    scim: ScimManifestV1 | None = None,
    privileged_access: PrivilegedAccessManifestV1 | None = None,
    nhi: NhiAgentManifest | None = None,
    ai_agent: AiAgentManifest | None = None,
    workflow: WorkflowManifestV1 | None = None,
    saas_rotation: SaaSRotationManifestV1 | None = None,
    secrets_sync: SecretsSyncManifestV1 | None = None,
    email: OutboundEmailManifestV1 | None = None,
    ai_act: AiActProfileManifestV1 | None = None,
    ai_policy: AiPolicyManifestV1 | None = None,
    ai_token: AiTokenManifestV1 | None = None,
    cmmc: CmmcProfileManifestV1 | None = None,
    dora: DoraProfileManifestV1 | None = None,
    pqc: PqcPolicyManifestV1 | None = None,
    itsm_gate: ItsmApprovalGateManifestV1 | None = None,
    slack_gate: SlackApprovalGateManifestV1 | None = None,
    mcp_binding: McpSecretsBindingManifestV1 | None = None,
    spiffe: SpiffeBindingManifestV1 | None = None,
    workflow_gate: WorkflowGateManifestV1 | None = None,
    trust_chain: TrustChainManifestV1 | None = None,
    connection_profile_m: PamConnectionProfileManifestV1 | None = None,
    db_access: DbAccessPolicyManifestV1 | None = None,
    gateway_ha: GatewayHaManifestV1 | None = None,
    tunnel_m: TunnelManifestV1 | None = None,
    pipeline_env: PipelineEphemeralManifestV1 | None = None,
    cloud_jit: CloudJitManifestV1 | None = None,
    compliance_m: ComplianceBundleManifestV1 | None = None,
    cspm: CspmRemediationManifestV1 | None = None,
    evidence_stream: ContinuousEvidenceStreamManifestV1 | None = None,
    secret_scanner: SecretScannerBridgeManifestV1 | None = None,
    device_approval: DeviceApprovalManifestV1 | None = None,
    automator: AutomatorManifestV1 | None = None,
    keeper_drive_m: KeeperDriveManifestV1 | None = None,
    agent_kit_m: AgentKitManifestV1 | None = None,
    policy: PolicyManifestV1 | None = None,
    pam_extended: PamExtendedManifestV1 | None = None,
    epm: EpmManifestV1 | None = None,
    epm_policy: EpmPolicyManifestV1 | None = None,
    siem: SiemManifestV1 | None = None,
    agentic_skill_policy: AgenticSkillPolicyManifest | None = None,
    agent_memory_policy: AgentMemoryPolicyManifest | None = None,
    mcp_allowlist: McpAllowlistManifest | None = None,
    admin_bootstrap: MspTargetAdminBootstrapManifestV1 | None = None,
    manifest_spec_m: KeeperManifestSpecManifestV1 | None = None,
    terraform: TerraformIntegrationManifestV1 | None = None,
    k8s_eso: K8sEsoManifestV1 | None = None,
) -> Any:
    provider_name = ctx.obj.get("provider", "mock")
    folder_uid = ctx.obj.get("folder_uid")
    if pam is not None:
        manifest_name = pam.name
    elif msp is not None:
        manifest_name = msp.name
    elif rotation is not None:
        manifest_name = rotation.name
    elif jit is not None:
        manifest_name = jit.name
    elif identity is not None:
        manifest_name = IDENTITY_FAMILY
    elif events is not None:
        manifest_name = events.name
    elif scim is not None:
        manifest_name = scim.name
    elif workflow is not None:
        manifest_name = "keeper-workflow"
    elif saas_rotation is not None:
        manifest_name = "keeper-saas-rotation"
    elif secrets_sync is not None:
        manifest_name = "keeper-secrets-sync"
    elif email is not None:
        manifest_name = email.name or EMAIL_FAMILY
    elif policy is not None:
        manifest_name = policy.name
    elif enterprise is not None:
        manifest_name = enterprise.name or manifest_path.stem
    else:
        manifest_name = manifest_path.stem
    if provider_name == "mock" and ksm is not None:
        return ctx.obj.setdefault("_ksm_provider_instance", KsmMockProvider(manifest_name))
    if provider_name == "mock":
        return ctx.obj.setdefault("_provider_instance", MockProvider(manifest_name))
    if provider_name == "commander" and ai_policy is not None:
        return AiPolicyProvider(
            manifest_name=manifest_name,
            manifest_source=ai_policy.model_dump(mode="json", exclude_none=True, by_alias=True),
        )
    if provider_name == "commander" and ai_token is not None:
        return AiTokenProvider(
            manifest_name=manifest_name,
            manifest_source=ai_token.model_dump(mode="json", exclude_none=True, by_alias=True),
        )

    # For commander/service providers we serialise the first non-None manifest
    # back to a dict that the provider hands to its REST/CLI client. Centralising
    # this dispatch in _serialise_first_manifest() prevents the historical
    # "two near-identical 30-elif blocks" pattern from drifting out of sync,
    # which was the silent root of the empty-manifest_source fallback bug.
    candidates: tuple[tuple[str, Any, bool], ...] = (
        ("pam", pam, False),
        ("vault", vault, True),
        ("sharing", sharing, True),
        ("msp", msp, True),
        ("identity", identity, True),
        ("events", events, True),
        ("ksm", ksm, True),
        ("enterprise", enterprise, True),
        ("enterprise_api_key", enterprise_api_key, True),
        ("rotation", rotation, True),
        ("jit", jit, True),
        ("scim", scim, True),
        ("privileged_access", privileged_access, True),
        ("nhi", nhi, True),
        ("ai_agent", ai_agent, True),
        ("workflow", workflow, True),
        ("saas_rotation", saas_rotation, True),
        ("secrets_sync", secrets_sync, True),
        ("email", email, True),
        ("device_approval", device_approval, True),
        ("automator", automator, True),
        ("gateway_ha", gateway_ha, True),
        ("tunnel_m", tunnel_m, True),
        ("policy", policy, False),  # PolicyManifestV1.to_dict()
        ("pam_extended", pam_extended, True),
        ("epm", epm, True),
        ("epm_policy", epm_policy, True),
        ("siem", siem, True),
        ("agentic_skill_policy", agentic_skill_policy, True),
        ("agent_memory_policy", agent_memory_policy, True),
        ("mcp_allowlist", mcp_allowlist, True),
        ("ai_act", ai_act, True),
        ("ai_policy", ai_policy, True),
        ("ai_token", ai_token, True),
        ("cmmc", cmmc, True),
        ("dora", dora, True),
        ("pqc", pqc, True),
        ("itsm_gate", itsm_gate, True),
        ("slack_gate", slack_gate, True),
        ("mcp_binding", mcp_binding, True),
        ("spiffe", spiffe, True),
        ("workflow_gate", workflow_gate, True),
        ("trust_chain", trust_chain, True),
        ("connection_profile_m", connection_profile_m, True),
        ("db_access", db_access, True),
        ("pipeline_env", pipeline_env, True),
        ("cloud_jit", cloud_jit, True),
        ("compliance_m", compliance_m, True),
        ("cspm", cspm, True),
        ("evidence_stream", evidence_stream, True),
        ("secret_scanner", secret_scanner, True),
        ("keeper_drive_m", keeper_drive_m, True),
        ("agent_kit_m", agent_kit_m, True),
        ("admin_bootstrap", admin_bootstrap, True),
        ("manifest_spec_m", manifest_spec_m, True),
        ("terraform", terraform, True),
        ("k8s_eso", k8s_eso, True),
    )
    manifest_source = _serialise_first_manifest(
        manifest_path=manifest_path,
        candidates=candidates,
    )

    effective_folder_uid = folder_uid or os.environ.get("KEEPER_DECLARATIVE_FOLDER")
    if provider_name == "commander":
        effective_target_mc = _first_manifest_target_mc(candidates)
        reusable = (
            ctx.obj.get("_reusable_commander_provider") if isinstance(ctx.obj, Mapping) else None
        )
        if isinstance(reusable, tuple) and len(reusable) == 2:
            cached_provider, binding = reusable
            if (
                cached_provider is not None
                and isinstance(binding, Mapping)
                and binding.get("provider_name") == "commander"
                and binding.get("account_binding_verified") is True
                and binding.get("manifest_path") == manifest_path
                and binding.get("folder_uid") == effective_folder_uid
                and binding.get("target_mc") == effective_target_mc
                and getattr(cached_provider, "_folder_uid", effective_folder_uid)
                == effective_folder_uid
            ):
                if hasattr(cached_provider, "_manifest_source"):
                    cached_provider._manifest_source = manifest_source
                if (
                    enterprise is not None
                    and manifest_name
                    and hasattr(cached_provider, "_manifest_name")
                    and not getattr(cached_provider, "_manifest_name", None)
                ):
                    try:
                        cached_provider._manifest_name = manifest_name
                    except Exception:  # noqa: BLE001 - read-only custom test provider stub
                        pass
                return cached_provider
        provider = CommanderCliProvider(
            folder_uid=effective_folder_uid,
            manifest_source=manifest_source,
        )
        if (
            enterprise is not None
            and manifest_name
            and hasattr(provider, "_manifest_name")
            and not getattr(provider, "_manifest_name", None)
        ):
            try:
                provider._manifest_name = manifest_name
            except Exception:  # noqa: BLE001 - read-only custom test provider stub
                pass
        return provider
    if provider_name == "service":
        return CommanderServiceProvider(
            base_url=os.environ.get("KEEPER_SERVICE_URL", "http://localhost:4020"),
            api_key=os.environ.get("KEEPER_SERVICE_API_KEY"),
            timeout=int(os.environ.get("KEEPER_SERVICE_TIMEOUT", "300")),
            manifest_source=manifest_source,
            folder_uid=folder_uid or os.environ.get("KEEPER_DECLARATIVE_FOLDER"),
        )
    raise click.ClickException(f"unknown provider '{provider_name}'")
