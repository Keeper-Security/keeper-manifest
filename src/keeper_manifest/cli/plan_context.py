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

from keeper_manifest.cli.family_plan_builders import _jit_apply_order, _rotation_policy_apply_order
from keeper_manifest.cli.msp_adoption import (
    _commander_adopt_managed_companies,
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
from keeper_manifest.core.enterprise_graph import build_enterprise_graph, enterprise_apply_order
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.ksm_graph import ksm_apply_order
from keeper_manifest.core.manifest import load_declarative_manifest_document, read_manifest_document
from keeper_manifest.core.models_agent_kit import AgentKitManifestV1
from keeper_manifest.core.models_agent_memory_policy import AgentMemoryPolicyManifest
from keeper_manifest.core.models_agentic_skill_policy import AgenticSkillPolicyManifest
from keeper_manifest.core.models_ai_act import AiActProfileManifestV1
from keeper_manifest.core.models_ai_agent import AiAgentManifest
from keeper_manifest.core.models_ai_policy import AiPolicyManifestV1
from keeper_manifest.core.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.models_automator import AutomatorManifestV1
from keeper_manifest.core.models_cloud_jit import CloudJitManifestV1
from keeper_manifest.core.models_cmmc import CmmcProfileManifestV1
from keeper_manifest.core.models_compliance import ComplianceBundleManifestV1
from keeper_manifest.core.models_connection_profile import PamConnectionProfileManifestV1
from keeper_manifest.core.models_cspm import CspmRemediationManifestV1
from keeper_manifest.core.models_db_access import DbAccessPolicyManifestV1
from keeper_manifest.core.models_device_approval import DeviceApprovalManifestV1
from keeper_manifest.core.models_dora import DoraProfileManifestV1
from keeper_manifest.core.models_email import EMAIL_FAMILY, OutboundEmailManifestV1
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1
from keeper_manifest.core.models_enterprise_api_key import (
    ENTERPRISE_API_KEY_FAMILY,
    EnterpriseApiKeyManifestV1,
)
from keeper_manifest.core.models_epm import (
    EPM_FAMILY,
    EPM_POLICY_FAMILY,
    EpmManifestV1,
    EpmPolicyManifestV1,
)
from keeper_manifest.core.models_evidence_stream import ContinuousEvidenceStreamManifestV1
from keeper_manifest.core.models_gateway_ha import GatewayHaManifestV1
from keeper_manifest.core.models_integrations_events import EventsManifestV1
from keeper_manifest.core.models_itsm_gate import ItsmApprovalGateManifestV1
from keeper_manifest.core.models_jit import JitManifestV1
from keeper_manifest.core.models_keeper_drive import KeeperDriveManifestV1
from keeper_manifest.core.models_keeper_manifest_spec import (
    KEEPER_MANIFEST_SPEC_FAMILY,
    KeeperManifestSpecManifestV1,
)
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1
from keeper_manifest.core.models_mcp import McpSecretsBindingManifestV1
from keeper_manifest.core.models_mcp_allowlist import McpAllowlistManifest
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.models_nhi import NhiAgentManifest
from keeper_manifest.core.models_pipeline_env import PipelineEphemeralManifestV1
from keeper_manifest.core.models_policy import PolicyManifestV1, policy_apply_order
from keeper_manifest.core.models_pqc import PqcPolicyManifestV1
from keeper_manifest.core.models_privileged_access import PrivilegedAccessManifestV1
from keeper_manifest.core.models_rotation import RotationPolicyManifestV1
from keeper_manifest.core.models_saas_rotation import SaaSRotationManifestV1
from keeper_manifest.core.models_scim import ScimManifestV1
from keeper_manifest.core.models_secret_scanner import SecretScannerBridgeManifestV1
from keeper_manifest.core.models_secrets_sync import SecretsSyncManifestV1
from keeper_manifest.core.models_siem import SiemManifestV1
from keeper_manifest.core.models_slack_gate import SlackApprovalGateManifestV1
from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1
from keeper_manifest.core.models_terraform import TERRAFORM_FAMILY, TerraformIntegrationManifestV1
from keeper_manifest.core.models_trust_chain import TrustChainManifestV1
from keeper_manifest.core.models_tunnel import TunnelManifestV1
from keeper_manifest.core.models_workflow import WorkflowManifestV1
from keeper_manifest.core.models_workflow_gate import WorkflowGateManifestV1
from keeper_manifest.core.schema import ROTATION_POLICY_FAMILY, validate_manifest
from keeper_manifest.core.scim_diff import scim_apply_order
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
    from keeper_manifest.core.models_pam_extended import (
        PAM_EXTENDED_FAMILY,
        PamExtendedManifestV1,
    )
except ImportError:
    PAM_EXTENDED_FAMILY = "keeper-pam-extended.v1"  # type: ignore[assignment]

    class PamExtendedManifestV1:  # type: ignore[no-redef]
        """Stub for stripped private module."""


if not hasattr(MockProvider, "adopt_managed_companies"):
    setattr(MockProvider, "adopt_managed_companies", _mock_adopt_managed_companies)
if not hasattr(CommanderCliProvider, "adopt_managed_companies"):
    setattr(CommanderCliProvider, "adopt_managed_companies", _commander_adopt_managed_companies)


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
    live_gateway_ha: dict[str, Any]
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


def _load_admin_bootstrap_context(
    ctx: click.Context,
    provider: Any,
    admin_bootstrap: MspTargetAdminBootstrapManifestV1,
) -> list[dict[str, Any]]:
    # Plan-time discover for msp-target-admin-bootstrap.v1 lives on the
    # _MspTargetAdminBootstrapMixin (CommanderCliProvider) and also on
    # MockProvider's shim wrapper. We delegate to discover_enterprise_for_target_mc
    # via the mixin helper so the live snapshot reflects the target MC
    # tenant (Phase E framing) - see
    # keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py.
    discover_bootstrap_manifest = getattr(provider, "discover_msp_target_admin_bootstrap", None)
    discover_bootstrap_users = getattr(provider, "discover_target_admin_bootstrap_users", None)
    if discover_bootstrap_manifest is None and discover_bootstrap_users is None:
        click.echo(
            f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
            f"has no {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY} discovery support",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    try:
        if discover_bootstrap_manifest is not None:
            return discover_bootstrap_manifest(admin_bootstrap)
        assert discover_bootstrap_users is not None
        return discover_bootstrap_users(admin_bootstrap.target_mc)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_optional_plan_state(
    provider: Any,
    method_name: str,
    manifest: Any,
) -> dict[str, Any]:
    discover = getattr(provider, method_name, None)
    if discover is None:
        return {}
    try:
        snapshot = discover(manifest)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)
    return dict(snapshot or {})


def _epm_policy_live_rules_from_snapshot(
    snapshot: Mapping[str, Any],
    manifest: EpmPolicyManifestV1,
    *,
    manifest_name: str,
) -> tuple[dict[str, Any], list[Change]]:
    rows = snapshot.get("policies") or []
    if not isinstance(rows, list):
        return {}, []

    desired_by_name = {
        policy.name: policy.model_dump(mode="python", exclude_unset=True)
        for policy in manifest.policies
    }
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        name = row.get("name") or row.get("policy_name")
        uid_ref = row.get("uid_ref") or name
        key = str(name if name in desired_by_name else uid_ref)
        desired = desired_by_name.get(str(name), {})
        payload: dict[str, Any] = {}
        for desired_field in desired:
            value = row.get(desired_field)
            if value is not None:
                payload[desired_field] = value
        if not payload:
            payload = {
                key: value
                for key, value in row.items()
                if key not in {"uid_ref", "keeper_uid", "policy_uid"}
            }
        grouped.setdefault(key, []).append(payload)

    live: dict[str, Any] = {}
    conflicts: list[Change] = []
    for key, values in grouped.items():
        if len(values) == 1:
            live[key] = values[0]
            continue
        conflicts.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=key,
                resource_type="epm_policy_rule",
                title=key,
                before={"key": key, "count": len(values)},
                reason=f"duplicate live EPM policy key: {key}",
                manifest_name=manifest_name,
            )
        )
    return live, conflicts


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


@dataclass
class _PlanLiveState:
    live: list[LiveRecord] = field(default_factory=list)
    live_msp: list[dict[str, Any]] = field(default_factory=list)
    live_ksm: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    live_record_type_defs: list[dict[str, Any]] = field(default_factory=list)
    live_enterprise: dict[str, Any] | None = None
    live_enterprise_api_keys: Any = field(default_factory=lambda: {"api_keys": []})
    live_identity_configuration: dict[str, Any] = field(default_factory=dict)
    live_events_configuration: dict[str, Any] = field(default_factory=dict)
    live_rotation_policies: dict[str, Any] = field(default_factory=dict)
    live_policies: dict[str, Any] = field(default_factory=dict)
    live_saas_rotation: dict[str, Any] = field(default_factory=dict)
    live_secrets_sync: dict[str, Any] = field(default_factory=dict)
    live_email_configs: dict[str, Any] = field(default_factory=dict)
    live_scim_endpoints: dict[str, Any] = field(default_factory=dict)
    live_tunnel_configs: dict[str, Any] = field(default_factory=dict)
    live_connection_profiles: dict[str, Any] = field(default_factory=dict)
    live_gateway_ha: dict[str, Any] = field(default_factory=dict)
    live_privileged_access: dict[str, Any] = field(default_factory=dict)
    live_pam_extended: dict[str, Any] = field(default_factory=dict)
    live_keeper_drive: dict[str, Any] = field(default_factory=dict)
    live_workflows: dict[str, Any] = field(default_factory=dict)
    live_workflow_gates: dict[str, Any] = field(default_factory=dict)
    live_siem_alerts: dict[str, Any] = field(default_factory=dict)
    live_epm_policies: dict[str, Any] = field(default_factory=dict)
    live_epm_policy_rules: dict[str, Any] = field(default_factory=dict)
    live_epm_policy_conflicts: list[Change] = field(default_factory=list)
    live_admin_bootstrap_users: list[dict[str, Any]] = field(default_factory=list)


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
) -> None:
    try:
        if use_merged_document:
            lock_intents = ctx.obj.get("_merged_lock_intents") or {}
        else:
            from keeper_manifest.core.manifest import read_manifest_document_with_locks

            _doc, lock_intents = read_manifest_document_with_locks(manifest_path)
        ctx.obj["_lock_intents"] = lock_intents
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)
    except ManifestError as exc:
        click.echo(f"manifest error: {exc}", err=True)
        sys.exit(EXIT_GENERIC)


def _load_plan_typed_manifest(
    ctx: click.Context,
    manifest_path: Path,
    *,
    use_merged_document: bool,
    merged_document: dict[str, Any] | None,
) -> Any:
    try:
        if use_merged_document:
            assert merged_document is not None
            return load_declarative_manifest_document(merged_document)
        return load_declarative_manifest(manifest_path)
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)
    except RefError as exc:
        click.echo(f"reference error: {exc}", err=True)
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
        click.echo(f"manifest error: {exc}", err=True)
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
            click.echo(f"capability error: {redact(str(fallback_exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)
    if family == ROTATION_POLICY_FAMILY:
        try:
            return RotationPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as rotation_exc:
            click.echo(f"validation failed: typed validation failed: {rotation_exc}", err=True)
            sys.exit(EXIT_SCHEMA)
    if family == EPM_POLICY_FAMILY:
        try:
            return EpmPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as epm_policy_exc:
            click.echo(
                f"validation failed: typed validation failed: {epm_policy_exc}",
                err=True,
            )
            sys.exit(EXIT_SCHEMA)
    _echo_capability_error("capability error", exc)
    sys.exit(EXIT_CAPABILITY)


def _resolve_plan_manifest_name(slots: _PlanManifestSlots, manifest_path: Path) -> str:
    for attr, resolver in _PLAN_MANIFEST_NAME_RESOLVERS:
        value = getattr(slots, attr)
        if value is not None:
            return resolver(value, manifest_path)
    return manifest_path.stem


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
    ("enterprise_api_key", _manifest_name_from_stem),
]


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
    ("keeper_drive_m", _plan_order_empty),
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


def _discover_plan_ksm_state(ctx: click.Context, provider: Any) -> dict[str, list[dict[str, Any]]]:
    try:
        discover_ksm_state = provider.discover_ksm_state
    except AttributeError:
        click.echo(
            f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} has no KSM discovery support",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    try:
        return discover_ksm_state()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_msp_state(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> list[dict[str, Any]]:
    assert slots.msp is not None
    try:
        discover_msp = getattr(provider, "discover_msp", None)
        if discover_msp is not None:
            return list(discover_msp(slots.msp) or [])
        return provider.discover_managed_companies()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_enterprise_state(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> dict[str, Any] | None:
    assert slots.enterprise is not None
    try:
        discover_ent = provider.discover_enterprise
    except AttributeError:
        click.echo(
            f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
            "has no keeper-enterprise.v1 discovery support",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    framed_discover = getattr(provider, "discover_enterprise_for_target_mc", None)
    try:
        if framed_discover is not None and slots.enterprise.target_mc is not None:
            return framed_discover(slots.enterprise.target_mc)
        return discover_ent()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_enterprise_api_keys(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> Any:
    discover_api_keys = getattr(provider, "discover_enterprise_api_keys", None)
    if discover_api_keys is None:
        if ctx.obj.get("provider", "mock") != "mock":
            click.echo(
                f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
                f"has no {ENTERPRISE_API_KEY_FAMILY} discovery support",
                err=True,
            )
            sys.exit(EXIT_CAPABILITY)
        return {"api_keys": []}
    try:
        return {"api_keys": discover_api_keys()}
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_workflow_gates(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> dict[str, Any]:
    assert slots.workflow_gate is not None
    discover_workflow_gates = getattr(provider, "discover_workflow_gates", None)
    if discover_workflow_gates is None:
        if ctx.obj.get("provider", "mock") != "mock":
            click.echo(
                f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
                "has no workflow-gate.v1 discovery support",
                err=True,
            )
            sys.exit(EXIT_CAPABILITY)
        return {}
    try:
        return discover_workflow_gates(slots.workflow_gate)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_siem_alerts(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> dict[str, Any]:
    assert slots.siem is not None
    discover_siem_alerts = getattr(provider, "discover_siem_alerts", None)
    if discover_siem_alerts is None:
        return {}
    try:
        return discover_siem_alerts(slots.siem)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_epm_policy_state(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    *,
    manifest_name: str,
) -> tuple[dict[str, Any], dict[str, Any], list[Change]]:
    assert slots.epm_policy is not None
    live_epm_policies = _discover_optional_plan_state(
        provider,
        "discover_epm_policies",
        slots.epm_policy,
    )
    live_epm_policy_rules, live_epm_policy_conflicts = _epm_policy_live_rules_from_snapshot(
        live_epm_policies,
        slots.epm_policy,
        manifest_name=manifest_name,
    )
    return live_epm_policies, live_epm_policy_rules, live_epm_policy_conflicts


_GENERIC_LIVE_SKIP_SLOT_ATTRS: tuple[str, ...] = (
    "sharing",
    "pam_extended",
    "privileged_access",
    "nhi",
    "ai_agent",
    "agentic_skill_policy",
    "agent_memory_policy",
    "mcp_allowlist",
    "rotation",
    "jit",
    "scim",
    "saas_rotation",
    "secrets_sync",
    "email",
    "tunnel_m",
    "epm",
    "epm_policy",
    "policy",
    "enterprise_api_key",
    "device_approval",
    "automator",
)


def _should_discover_generic_live(slots: _PlanManifestSlots) -> bool:
    return all(getattr(slots, attr) is None for attr in _GENERIC_LIVE_SKIP_SLOT_ATTRS)


_PlanLiveDiscoveryHandler = Callable[
    [click.Context, Any, _PlanManifestSlots, _PlanLiveState, str], None
]


def _plan_live_optional_handler(
    slot_attr: str,
    state_field: str,
    discover_method: str,
) -> _PlanLiveDiscoveryHandler:
    def _handler(
        _ctx: click.Context,
        provider: Any,
        slots: _PlanManifestSlots,
        state: _PlanLiveState,
        _manifest_name: str,
    ) -> None:
        manifest = getattr(slots, slot_attr)
        assert manifest is not None
        setattr(
            state,
            state_field,
            _discover_optional_plan_state(provider, discover_method, manifest),
        )

    return _handler


def _live_discover_admin_bootstrap(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    assert slots.admin_bootstrap is not None
    state.live_admin_bootstrap_users = _load_admin_bootstrap_context(
        ctx, provider, slots.admin_bootstrap
    )


def _live_discover_ksm(
    ctx: click.Context,
    provider: Any,
    _slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_ksm = _discover_plan_ksm_state(ctx, provider)


def _live_discover_msp(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_msp = _discover_plan_msp_state(ctx, provider, slots)


def _live_discover_enterprise(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_enterprise = _discover_plan_enterprise_state(ctx, provider, slots)


def _live_discover_enterprise_api_keys(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_enterprise_api_keys = _discover_plan_enterprise_api_keys(ctx, provider, slots)


def _live_discover_epm_policy(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    manifest_name: str,
) -> None:
    (
        state.live_epm_policies,
        state.live_epm_policy_rules,
        state.live_epm_policy_conflicts,
    ) = _discover_plan_epm_policy_state(ctx, provider, slots, manifest_name=manifest_name)


def _live_discover_workflow_gates(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_workflow_gates = _discover_plan_workflow_gates(ctx, provider, slots)


def _live_discover_siem(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_siem_alerts = _discover_plan_siem_alerts(ctx, provider, slots)


def _live_discover_generic(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    try:
        state.live = provider.discover()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)
    if slots.vault is not None:
        state.live, state.live_record_type_defs = _vault_live_inputs(state.live)


_PLAN_LIVE_DISCOVERY_BUILDERS: list[tuple[str, _PlanLiveDiscoveryHandler]] = [
    ("admin_bootstrap", _live_discover_admin_bootstrap),
    (
        "identity",
        _plan_live_optional_handler(
            "identity", "live_identity_configuration", "discover_identity_configuration"
        ),
    ),
    (
        "events",
        _plan_live_optional_handler(
            "events", "live_events_configuration", "discover_events_configuration"
        ),
    ),
    ("ksm", _live_discover_ksm),
    (
        "pam_extended",
        _plan_live_optional_handler("pam_extended", "live_pam_extended", "discover_pam_extended"),
    ),
    ("msp", _live_discover_msp),
    ("enterprise", _live_discover_enterprise),
    ("enterprise_api_key", _live_discover_enterprise_api_keys),
    (
        "workflow",
        _plan_live_optional_handler("workflow", "live_workflows", "discover_workflows"),
    ),
    (
        "epm",
        _plan_live_optional_handler("epm", "live_epm_policies", "discover_epm_policies"),
    ),
    ("epm_policy", _live_discover_epm_policy),
    ("workflow_gate", _live_discover_workflow_gates),
    ("siem", _live_discover_siem),
    (
        "rotation",
        _plan_live_optional_handler(
            "rotation", "live_rotation_policies", "discover_rotation_policies"
        ),
    ),
    (
        "policy",
        _plan_live_optional_handler("policy", "live_policies", "discover_policies"),
    ),
    (
        "saas_rotation",
        _plan_live_optional_handler(
            "saas_rotation", "live_saas_rotation", "discover_saas_rotation"
        ),
    ),
    (
        "secrets_sync",
        _plan_live_optional_handler("secrets_sync", "live_secrets_sync", "discover_secrets_sync"),
    ),
    (
        "email",
        _plan_live_optional_handler("email", "live_email_configs", "discover_email_configs"),
    ),
    (
        "scim",
        _plan_live_optional_handler("scim", "live_scim_endpoints", "discover_scim_endpoints"),
    ),
    (
        "tunnel_m",
        _plan_live_optional_handler("tunnel_m", "live_tunnel_configs", "discover_tunnel_configs"),
    ),
    (
        "connection_profile_m",
        _plan_live_optional_handler(
            "connection_profile_m",
            "live_connection_profiles",
            "discover_connection_profile_m",
        ),
    ),
    (
        "gateway_ha",
        _plan_live_optional_handler("gateway_ha", "live_gateway_ha", "discover_gateway_ha"),
    ),
    (
        "privileged_access",
        _plan_live_optional_handler(
            "privileged_access", "live_privileged_access", "discover_privileged_access"
        ),
    ),
    (
        "keeper_drive_m",
        _plan_live_optional_handler("keeper_drive_m", "live_keeper_drive", "discover_keeper_drive"),
    ),
]


def _discover_plan_live_state(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    *,
    manifest_name: str,
) -> _PlanLiveState:
    state = _PlanLiveState()
    for attr, handler in _PLAN_LIVE_DISCOVERY_BUILDERS:
        if getattr(slots, attr) is not None:
            handler(ctx, provider, slots, state, manifest_name)
            return state
    if _should_discover_generic_live(slots):
        _live_discover_generic(ctx, provider, slots, state, manifest_name)
    return state


def _slots_to_provider_kwargs(slots: _PlanManifestSlots) -> dict[str, Any]:
    return {
        "pam": slots.pam,
        "vault": slots.vault,
        "sharing": slots.sharing,
        "msp": slots.msp,
        "identity": slots.identity,
        "events": slots.events,
        "ksm": slots.ksm,
        "rotation": slots.rotation,
        "jit": slots.jit,
        "scim": slots.scim,
        "enterprise": slots.enterprise,
        "enterprise_api_key": slots.enterprise_api_key,
        "privileged_access": slots.privileged_access,
        "nhi": slots.nhi,
        "ai_agent": slots.ai_agent,
        "workflow": slots.workflow,
        "saas_rotation": slots.saas_rotation,
        "secrets_sync": slots.secrets_sync,
        "email": slots.email,
        "ai_act": slots.ai_act,
        "ai_policy": slots.ai_policy,
        "ai_token": slots.ai_token,
        "cmmc": slots.cmmc,
        "dora": slots.dora,
        "pqc": slots.pqc,
        "itsm_gate": slots.itsm_gate,
        "slack_gate": slots.slack_gate,
        "mcp_binding": slots.mcp_binding,
        "spiffe": slots.spiffe,
        "workflow_gate": slots.workflow_gate,
        "trust_chain": slots.trust_chain,
        "connection_profile_m": slots.connection_profile_m,
        "db_access": slots.db_access,
        "gateway_ha": slots.gateway_ha,
        "tunnel_m": slots.tunnel_m,
        "pipeline_env": slots.pipeline_env,
        "cloud_jit": slots.cloud_jit,
        "compliance_m": slots.compliance_m,
        "cspm": slots.cspm,
        "evidence_stream": slots.evidence_stream,
        "secret_scanner": slots.secret_scanner,
        "device_approval": slots.device_approval,
        "automator": slots.automator,
        "keeper_drive_m": slots.keeper_drive_m,
        "agent_kit_m": slots.agent_kit_m,
        "policy": slots.policy,
    }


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
        and manifest_path.resolve() == merged_base_path.resolve()
    )
    _read_plan_lock_intents(ctx, manifest_path, use_merged_document=use_merged_document)
    typed = _load_plan_typed_manifest(
        ctx,
        manifest_path,
        use_merged_document=use_merged_document,
        merged_document=merged_document if isinstance(merged_document, dict) else None,
    )
    slots = _unpack_typed_manifest(typed)
    manifest_name = _resolve_plan_manifest_name(slots, manifest_path)
    try:
        order = _build_plan_execution_order(ctx, slots)
    except RefError as exc:
        click.echo(f"reference error: {exc}", err=True)
        sys.exit(EXIT_REF)
    except CapabilityError as exc:
        _echo_capability_error("capability error", exc)
        sys.exit(EXIT_CAPABILITY)

    provider_factory = _make_provider if make_provider is None else make_provider
    provider = provider_factory(ctx, manifest_path, **_slots_to_provider_kwargs(slots))
    live_state = _discover_plan_live_state(ctx, provider, slots, manifest_name=manifest_name)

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
    )


def _vault_live_inputs(live: list[LiveRecord]) -> tuple[list[LiveRecord], list[dict[str, Any]]]:
    records: list[LiveRecord] = []
    record_type_defs: list[dict[str, Any]] = []
    for record in live:
        if record.resource_type == "record_type":
            record_type_defs.append(
                {
                    "keeper_uid": record.keeper_uid,
                    "title": record.title,
                    "resource_type": record.resource_type,
                    "payload": dict(record.payload),
                    "marker": dict(record.marker) if record.marker else None,
                }
            )
            continue
        records.append(record)
    return records, record_type_defs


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
    manifest_source = _serialise_first_manifest(
        manifest_path=manifest_path,
        candidates=(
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
        ),
    )

    if provider_name == "commander":
        return CommanderCliProvider(
            folder_uid=folder_uid or os.environ.get("KEEPER_DECLARATIVE_FOLDER"),
            manifest_source=manifest_source,
        )
    if provider_name == "service":
        return CommanderServiceProvider(
            base_url=os.environ.get("KEEPER_SERVICE_URL", "http://localhost:4020"),
            api_key=os.environ.get("KEEPER_SERVICE_API_KEY"),
            timeout=int(os.environ.get("KEEPER_SERVICE_TIMEOUT", "300")),
            manifest_source=manifest_source,
        )
    raise click.ClickException(f"unknown provider '{provider_name}'")


def _serialise_first_manifest(
    *,
    manifest_path: Path,
    candidates: tuple[tuple[str, Any, bool], ...],
) -> dict[str, Any]:
    """Return ``model_dump`` of the first non-None manifest in *candidates*.

    Each tuple is ``(name, manifest_or_None, use_by_alias)``.  ``policy`` is
    a ``PolicyManifestV1`` and uses ``to_dict()`` rather than ``model_dump``;
    every other entry uses Pydantic's ``model_dump(mode="python", exclude_none=True)``.

    For ``ksm`` we additionally inject ``name = manifest_path.stem`` if absent
    (CommanderCliProvider needs an addressable name on the wire).

    Returns ``{}`` when no candidate matches - the apply path's
    ``unsupported_capabilities`` hook then surfaces a CONFLICT row, so an
    empty source never silently round-trips through the generic PAM apply.
    """
    for name, manifest, use_by_alias in candidates:
        if manifest is None:
            continue
        if name == "policy":
            return cast("dict[str, Any]", manifest.to_dict())
        kwargs: dict[str, Any] = {"mode": "python", "exclude_none": True}
        if use_by_alias:
            kwargs["by_alias"] = True
        dumped = cast("dict[str, Any]", manifest.model_dump(**kwargs))
        if name == "ksm":
            dumped.setdefault("name", manifest_path.stem)
        return dumped
    return {}
