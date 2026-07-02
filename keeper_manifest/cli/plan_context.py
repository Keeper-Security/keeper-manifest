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
    # tenant (Phase E framing) — see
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
    try:
        if use_merged_document:
            typed = load_declarative_manifest_document(merged_document)
        else:
            typed = load_declarative_manifest(manifest_path)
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
        try:
            document = (
                merged_document if use_merged_document else read_manifest_document(manifest_path)
            )
            family = validate_manifest(document)
        except (SchemaError, RefError, CapabilityError, ManifestError) as fallback_exc:
            if isinstance(fallback_exc, CapabilityError):
                _echo_capability_error("capability error", fallback_exc)
            else:
                click.echo(f"capability error: {redact(str(fallback_exc))}", err=True)
            sys.exit(EXIT_CAPABILITY)
        if family == ROTATION_POLICY_FAMILY:
            try:
                typed = RotationPolicyManifestV1.model_validate(document)
            except (ValueError, TypeError) as rotation_exc:
                click.echo(f"validation failed: typed validation failed: {rotation_exc}", err=True)
                sys.exit(EXIT_SCHEMA)
        elif family == EPM_POLICY_FAMILY:
            try:
                typed = EpmPolicyManifestV1.model_validate(document)
            except (ValueError, TypeError) as epm_policy_exc:
                click.echo(
                    f"validation failed: typed validation failed: {epm_policy_exc}",
                    err=True,
                )
                sys.exit(EXIT_SCHEMA)
        else:
            _echo_capability_error("capability error", exc)
            sys.exit(EXIT_CAPABILITY)
    except ManifestError as exc:
        click.echo(f"manifest error: {exc}", err=True)
        sys.exit(EXIT_GENERIC)

    pam = vault = sharing = msp = identity = ksm = pam_extended = epm = None
    terraform = k8s_eso = siem = events = epm_policy = rotation = jit = None
    scim = enterprise = enterprise_api_key = privileged_access = nhi = None
    ai_agent = agentic_skill_policy = agent_memory_policy = mcp_allowlist = None
    workflow = saas_rotation = ai_act = ai_policy = ai_token = cmmc = None
    secrets_sync = email = None
    dora = pqc = itsm_gate = slack_gate = mcp_binding = spiffe = None
    workflow_gate = trust_chain = connection_profile_m = db_access = None
    gateway_ha = tunnel_m = pipeline_env = cloud_jit = compliance_m = None
    cspm = evidence_stream = secret_scanner = device_approval = automator = None
    keeper_drive_m = agent_kit_m = policy = admin_bootstrap = manifest_spec_m = None

    match typed:
        case Manifest() as pam_manifest:
            pam = pam_manifest
        case VaultManifestV1() as vault_manifest:
            vault = vault_manifest
        case SharingManifestV1() as sharing_manifest:
            sharing = sharing_manifest
        case MspManifestV1() as msp_manifest:
            msp = msp_manifest
        case IdentityManifestV1() as identity_manifest:
            identity = identity_manifest
        case KsmManifestV1() as ksm_manifest:
            ksm = ksm_manifest
        case PamExtendedManifestV1() as pam_extended_manifest:
            pam_extended = pam_extended_manifest
        case EpmManifestV1() as epm_manifest:
            epm = epm_manifest
        case TerraformIntegrationManifestV1() as terraform_manifest:
            terraform = terraform_manifest
        case K8sEsoManifestV1() as k8s_eso_manifest:
            k8s_eso = k8s_eso_manifest
        case SiemManifestV1() as siem_manifest:
            siem = siem_manifest
        case EventsManifestV1() as events_manifest:
            events = events_manifest
        case EpmPolicyManifestV1() as epm_policy_manifest:
            epm_policy = epm_policy_manifest
        case RotationPolicyManifestV1() as rotation_manifest:
            rotation = rotation_manifest
        case JitManifestV1() as jit_manifest:
            jit = jit_manifest
        case ScimManifestV1() as scim_manifest:
            scim = scim_manifest
        case EnterpriseManifestV1() as enterprise_manifest:
            enterprise = enterprise_manifest
        case EnterpriseApiKeyManifestV1() as enterprise_api_key_manifest:
            enterprise_api_key = enterprise_api_key_manifest
        case PrivilegedAccessManifestV1() as privileged_access_manifest:
            privileged_access = privileged_access_manifest
        case NhiAgentManifest() as nhi_manifest:
            nhi = nhi_manifest
        case AiAgentManifest() as ai_agent_manifest:
            ai_agent = ai_agent_manifest
        case AgenticSkillPolicyManifest() as agentic_skill_policy_manifest:
            agentic_skill_policy = agentic_skill_policy_manifest
        case AgentMemoryPolicyManifest() as agent_memory_policy_manifest:
            agent_memory_policy = agent_memory_policy_manifest
        case McpAllowlistManifest() as mcp_allowlist_manifest:
            mcp_allowlist = mcp_allowlist_manifest
        case WorkflowManifestV1() as workflow_manifest:
            workflow = workflow_manifest
        case SaaSRotationManifestV1() as saas_rotation_manifest:
            saas_rotation = saas_rotation_manifest
        case SecretsSyncManifestV1() as secrets_sync_manifest:
            secrets_sync = secrets_sync_manifest
        case OutboundEmailManifestV1() as email_manifest:
            email = email_manifest
        case AiActProfileManifestV1() as ai_act_manifest:
            ai_act = ai_act_manifest
        case AiPolicyManifestV1() as ai_policy_manifest:
            ai_policy = ai_policy_manifest
        case AiTokenManifestV1() as ai_token_manifest:
            ai_token = ai_token_manifest
        case CmmcProfileManifestV1() as cmmc_manifest:
            cmmc = cmmc_manifest
        case DoraProfileManifestV1() as dora_manifest:
            dora = dora_manifest
        case PqcPolicyManifestV1() as pqc_manifest:
            pqc = pqc_manifest
        case ItsmApprovalGateManifestV1() as itsm_gate_manifest:
            itsm_gate = itsm_gate_manifest
        case SlackApprovalGateManifestV1() as slack_gate_manifest:
            slack_gate = slack_gate_manifest
        case McpSecretsBindingManifestV1() as mcp_binding_manifest:
            mcp_binding = mcp_binding_manifest
        case SpiffeBindingManifestV1() as spiffe_manifest:
            spiffe = spiffe_manifest
        case WorkflowGateManifestV1() as workflow_gate_manifest:
            workflow_gate = workflow_gate_manifest
        case TrustChainManifestV1() as trust_chain_manifest:
            trust_chain = trust_chain_manifest
        case PamConnectionProfileManifestV1() as connection_profile_manifest:
            connection_profile_m = connection_profile_manifest
        case DbAccessPolicyManifestV1() as db_access_manifest:
            db_access = db_access_manifest
        case GatewayHaManifestV1() as gateway_ha_manifest:
            gateway_ha = gateway_ha_manifest
        case TunnelManifestV1() as tunnel_manifest:
            tunnel_m = tunnel_manifest
        case PipelineEphemeralManifestV1() as pipeline_env_manifest:
            pipeline_env = pipeline_env_manifest
        case CloudJitManifestV1() as cloud_jit_manifest:
            cloud_jit = cloud_jit_manifest
        case ComplianceBundleManifestV1() as compliance_manifest:
            compliance_m = compliance_manifest
        case CspmRemediationManifestV1() as cspm_manifest:
            cspm = cspm_manifest
        case ContinuousEvidenceStreamManifestV1() as evidence_stream_manifest:
            evidence_stream = evidence_stream_manifest
        case SecretScannerBridgeManifestV1() as secret_scanner_manifest:
            secret_scanner = secret_scanner_manifest
        case DeviceApprovalManifestV1() as device_approval_manifest:
            device_approval = device_approval_manifest
        case AutomatorManifestV1() as automator_manifest:
            automator = automator_manifest
        case KeeperDriveManifestV1() as keeper_drive_manifest:
            keeper_drive_m = keeper_drive_manifest
        case AgentKitManifestV1() as agent_kit_manifest:
            agent_kit_m = agent_kit_manifest
        case PolicyManifestV1() as policy_manifest:
            policy = policy_manifest
        case MspTargetAdminBootstrapManifestV1() as admin_bootstrap_manifest:
            admin_bootstrap = admin_bootstrap_manifest
        case KeeperManifestSpecManifestV1() as manifest_spec_manifest:
            manifest_spec_m = manifest_spec_manifest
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
    elif pam_extended is not None:
        manifest_name = PAM_EXTENDED_FAMILY
    elif epm is not None:
        manifest_name = EPM_FAMILY
    elif terraform is not None:
        manifest_name = TERRAFORM_FAMILY
    elif k8s_eso is not None:
        manifest_name = K8S_ESO_FAMILY
    elif siem is not None:
        manifest_name = siem.name or SIEM_FAMILY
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
    elif epm_policy is not None:
        manifest_name = EPM_POLICY_FAMILY
    elif ai_act is not None:
        manifest_name = manifest_path.stem
    elif ai_policy is not None:
        manifest_name = manifest_path.stem
    elif ai_token is not None:
        manifest_name = manifest_path.stem
    elif cmmc is not None:
        manifest_name = manifest_path.stem
    elif dora is not None:
        manifest_name = manifest_path.stem
    elif pqc is not None:
        manifest_name = manifest_path.stem
    elif itsm_gate is not None:
        manifest_name = manifest_path.stem
    elif slack_gate is not None:
        manifest_name = manifest_path.stem
    elif mcp_binding is not None:
        manifest_name = manifest_path.stem
    elif spiffe is not None:
        manifest_name = manifest_path.stem
    elif workflow_gate is not None:
        manifest_name = manifest_path.stem
    elif trust_chain is not None:
        manifest_name = manifest_path.stem
    elif connection_profile_m is not None:
        manifest_name = manifest_path.stem
    elif db_access is not None:
        manifest_name = manifest_path.stem
    elif gateway_ha is not None:
        manifest_name = manifest_path.stem
    elif tunnel_m is not None:
        manifest_name = manifest_path.stem
    elif pipeline_env is not None:
        manifest_name = manifest_path.stem
    elif cloud_jit is not None:
        manifest_name = manifest_path.stem
    elif compliance_m is not None:
        manifest_name = manifest_path.stem
    elif cspm is not None:
        manifest_name = manifest_path.stem
    elif evidence_stream is not None:
        manifest_name = manifest_path.stem
    elif secret_scanner is not None:
        manifest_name = manifest_path.stem
    elif device_approval is not None:
        manifest_name = manifest_path.stem
    elif automator is not None:
        manifest_name = manifest_path.stem
    elif keeper_drive_m is not None:
        manifest_name = manifest_path.stem
    elif agent_kit_m is not None:
        manifest_name = manifest_path.stem
    elif policy is not None:
        manifest_name = policy.name
    elif agentic_skill_policy is not None:
        manifest_name = agentic_skill_policy.name
    elif agent_memory_policy is not None:
        manifest_name = agent_memory_policy.name
    elif mcp_allowlist is not None:
        manifest_name = mcp_allowlist.name
    elif admin_bootstrap is not None:
        manifest_name = MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY
    elif manifest_spec_m is not None:
        manifest_name = manifest_spec_m.name or KEEPER_MANIFEST_SPEC_FAMILY
    elif enterprise_api_key is not None:
        manifest_name = manifest_path.stem
    else:
        manifest_name = manifest_path.stem

    try:
        if pam is not None:
            graph = build_graph(pam)
            order = execution_order(graph)
        elif vault is not None:
            assert vault is not None
            order = vault_record_apply_order(vault)
        elif msp is not None:
            order = msp_apply_order(msp)
        elif sharing is not None:
            order = sharing_apply_order(sharing)
        elif rotation is not None:
            order = _rotation_policy_apply_order(rotation)
        elif jit is not None:
            order = _jit_apply_order(jit)
        elif scim is not None:
            order = scim_apply_order(scim)
        elif enterprise is not None:
            build_enterprise_graph(enterprise)
            order = enterprise_apply_order(enterprise)
        elif enterprise_api_key is not None:
            order = [row.uid_ref for row in enterprise_api_key.api_keys]
        elif identity is not None:
            order = [domain.name for domain in identity.domains]
            order.extend(uid_ref for uid_ref, _kind in identity.iter_uid_refs())
            if identity.outbound_email is not None:
                order.append("outbound_email")
        elif ksm is not None:
            provider_name = ctx.obj.get("provider", "mock")
            if provider_name == "service":
                raise CapabilityError(
                    reason=(
                        f"{KSM_FAMILY} plan/apply is not implemented for {provider_name} provider"
                    ),
                    next_action=(
                        "use `--provider commander` for supported KSM app lifecycle rows "
                        "or `--provider mock` for full offline simulation"
                    ),
                )
            order = ksm_apply_order(ksm)
        elif events is not None:
            order = [uid_ref for uid_ref, _kind in events.iter_uid_refs()]
        elif pam_extended is not None:
            order = [uid_ref for uid_ref, _kind in pam_extended.iter_object_refs()]
        elif epm is not None:
            order = [uid_ref for uid_ref, _kind in epm.iter_uid_refs()]
            if epm.audit_config is not None:
                order.append("audit_config")
        elif epm_policy is not None:
            order = [f"default_policies:{category}" for category in epm_policy.default_policies]
            order.extend(
                str(getattr(policy, "uid_ref", None) or policy.name)
                for policy in epm_policy.policies
            )
        elif terraform is not None:
            order = [
                f"{row.keeper_manifest_family}:{row.tf_resource_type}"
                for row in terraform.resource_mappings
            ]
        elif k8s_eso is not None:
            order = k8s_eso_apply_order(k8s_eso)
        elif siem is not None:
            order = [uid_ref for uid_ref, _kind in siem.iter_uid_refs()]
        elif privileged_access is not None:
            order = [uid_ref for uid_ref, _kind in privileged_access.iter_uid_refs()]
        elif nhi is not None:
            order = [uid_ref for uid_ref, _kind in nhi.iter_uid_refs()]
        elif ai_agent is not None:
            order = [uid_ref for uid_ref, _kind in ai_agent.iter_uid_refs()]
        elif agentic_skill_policy is not None:
            order = [uid_ref for uid_ref, _kind in agentic_skill_policy.iter_uid_refs()]
        elif agent_memory_policy is not None:
            order = [uid_ref for uid_ref, _kind in agent_memory_policy.iter_uid_refs()]
        elif mcp_allowlist is not None:
            order = [uid_ref for uid_ref, _kind in mcp_allowlist.iter_uid_refs()]
        elif workflow is not None:
            order = [
                c.uid_ref
                for c in workflow.workflows + workflow.approvers + workflow.requests
                if c.uid_ref
            ]
        elif saas_rotation is not None:
            order = [
                c.uid_ref
                for c in (list(saas_rotation.rotations) + list(saas_rotation.bindings))
                if c.uid_ref
            ]
        elif secrets_sync is not None:
            order = [c.uid_ref for c in secrets_sync.sync_configs if c.uid_ref]
        elif ai_act is not None:
            order = []
        elif ai_policy is not None:
            order = []
        elif ai_token is not None:
            order = []
        elif cmmc is not None:
            order = []
        elif dora is not None:
            order = []
        elif pqc is not None:
            order = []
        elif itsm_gate is not None:
            order = []
        elif slack_gate is not None:
            order = []
        elif mcp_binding is not None:
            order = []
        elif spiffe is not None:
            order = []
        elif workflow_gate is not None:
            order = []
        elif trust_chain is not None:
            order = []
        elif connection_profile_m is not None:
            order = []
        elif db_access is not None:
            order = []
        elif gateway_ha is not None:
            order = []
        elif tunnel_m is not None:
            order = []
        elif pipeline_env is not None:
            order = []
        elif cloud_jit is not None:
            order = []
        elif compliance_m is not None:
            order = []
        elif cspm is not None:
            order = []
        elif evidence_stream is not None:
            order = []
        elif secret_scanner is not None:
            order = []
        elif device_approval is not None:
            order = [entry.uid_ref for entry in device_approval.approvals]
        elif automator is not None:
            order = [entry.uid_ref for entry in automator.automators]
        elif keeper_drive_m is not None:
            order = []
        elif agent_kit_m is not None:
            order = []
        elif policy is not None:
            order = policy_apply_order(policy)
        elif admin_bootstrap is not None:
            order = [row.uid_ref for row in admin_bootstrap.admin_bootstraps]
        elif manifest_spec_m is not None:
            order = [entry.uid_ref for entry in manifest_spec_m.specs]
        else:
            raise CapabilityError(
                "plan is not supported for this manifest family; "
                "use `keeper-manifest validate` to check schema only",
                next_action="keeper-manifest validate <path>",
            )
    except RefError as exc:
        click.echo(f"reference error: {exc}", err=True)
        sys.exit(EXIT_REF)
    except CapabilityError as exc:
        _echo_capability_error("capability error", exc)
        sys.exit(EXIT_CAPABILITY)

    provider_factory = _make_provider if make_provider is None else make_provider
    provider = provider_factory(
        ctx,
        manifest_path,
        pam=pam,
        vault=vault,
        sharing=sharing,
        msp=msp,
        identity=identity,
        events=events,
        ksm=ksm,
        rotation=rotation,
        jit=jit,
        scim=scim,
        enterprise=enterprise,
        enterprise_api_key=enterprise_api_key,
        privileged_access=privileged_access,
        nhi=nhi,
        ai_agent=ai_agent,
        workflow=workflow,
        saas_rotation=saas_rotation,
        secrets_sync=secrets_sync,
        email=email,
        ai_act=ai_act,
        ai_policy=ai_policy,
        ai_token=ai_token,
        cmmc=cmmc,
        dora=dora,
        pqc=pqc,
        itsm_gate=itsm_gate,
        slack_gate=slack_gate,
        mcp_binding=mcp_binding,
        spiffe=spiffe,
        workflow_gate=workflow_gate,
        trust_chain=trust_chain,
        connection_profile_m=connection_profile_m,
        db_access=db_access,
        gateway_ha=gateway_ha,
        tunnel_m=tunnel_m,
        pipeline_env=pipeline_env,
        cloud_jit=cloud_jit,
        compliance_m=compliance_m,
        cspm=cspm,
        evidence_stream=evidence_stream,
        secret_scanner=secret_scanner,
        device_approval=device_approval,
        automator=automator,
        keeper_drive_m=keeper_drive_m,
        agent_kit_m=agent_kit_m,
        policy=policy,
    )
    live_record_type_defs: list[dict[str, Any]] = []
    live: list[LiveRecord] = []
    live_msp: list[dict[str, Any]] = []
    live_ksm: dict[str, list[dict[str, Any]]] = {}
    live_enterprise: dict[str, Any] | None = None
    live_enterprise_api_keys: Any = {"api_keys": []}
    live_identity_configuration: dict[str, Any] = {}
    live_events_configuration: dict[str, Any] = {}
    live_rotation_policies: dict[str, Any] = {}
    live_policies: dict[str, Any] = {}
    live_saas_rotation: dict[str, Any] = {}
    live_secrets_sync: dict[str, Any] = {}
    live_email_configs: dict[str, Any] = {}
    live_scim_endpoints: dict[str, Any] = {}
    live_tunnel_configs: dict[str, Any] = {}
    live_connection_profiles: dict[str, Any] = {}
    live_gateway_ha: dict[str, Any] = {}
    live_privileged_access: dict[str, Any] = {}
    live_pam_extended: dict[str, Any] = {}
    live_keeper_drive: dict[str, Any] = {}
    live_workflows: dict[str, Any] = {}
    live_workflow_gates: dict[str, Any] = {}
    live_siem_alerts: dict[str, Any] = {}
    live_epm_policies: dict[str, Any] = {}
    live_epm_policy_rules: dict[str, Any] = {}
    live_epm_policy_conflicts: list[Change] = []
    live_admin_bootstrap_users: list[dict[str, Any]] = []
    if admin_bootstrap is not None:
        live_admin_bootstrap_users = _load_admin_bootstrap_context(ctx, provider, admin_bootstrap)
    elif identity is not None:
        live_identity_configuration = _discover_optional_plan_state(
            provider,
            "discover_identity_configuration",
            identity,
        )
    elif events is not None:
        live_events_configuration = _discover_optional_plan_state(
            provider,
            "discover_events_configuration",
            events,
        )
    elif ksm is not None:
        try:
            discover_ksm_state = provider.discover_ksm_state
        except AttributeError:
            click.echo(
                f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} has no KSM discovery support",
                err=True,
            )
            sys.exit(EXIT_CAPABILITY)
        try:
            live_ksm = discover_ksm_state()
        except CapabilityError as exc:
            _echo_capability_error("discovery failed", exc)
            sys.exit(EXIT_CAPABILITY)
    elif pam_extended is not None:
        live_pam_extended = _discover_optional_plan_state(
            provider,
            "discover_pam_extended",
            pam_extended,
        )
    elif msp is not None:
        try:
            discover_msp = getattr(provider, "discover_msp", None)
            if discover_msp is not None:
                live_msp = list(discover_msp(msp) or [])
            else:
                live_msp = provider.discover_managed_companies()
        except CapabilityError as exc:
            _echo_capability_error("discovery failed", exc)
            sys.exit(EXIT_CAPABILITY)
    elif enterprise is not None:
        try:
            discover_ent = provider.discover_enterprise
        except AttributeError:
            click.echo(
                f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
                "has no keeper-enterprise.v1 discovery support",
                err=True,
            )
            sys.exit(EXIT_CAPABILITY)
        # When the manifest pins a target_mc, plan-time discover must run inside
        # ``_with_mc_context`` so the resulting live snapshot reflects the
        # managed-company tenant, not the MSP-parent session scope.
        # Providers without target_mc framing support fall through to the
        # un-wrapped legacy call and are responsible for raising
        # ``CapabilityError`` if ``target_mc`` is meaningful for them.
        framed_discover = getattr(provider, "discover_enterprise_for_target_mc", None)
        try:
            if framed_discover is not None and enterprise.target_mc is not None:
                live_enterprise = framed_discover(enterprise.target_mc)
            else:
                live_enterprise = discover_ent()
        except CapabilityError as exc:
            _echo_capability_error("discovery failed", exc)
            sys.exit(EXIT_CAPABILITY)
    elif enterprise_api_key is not None:
        discover_api_keys = getattr(provider, "discover_enterprise_api_keys", None)
        if discover_api_keys is None:
            if ctx.obj.get("provider", "mock") != "mock":
                click.echo(
                    f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
                    f"has no {ENTERPRISE_API_KEY_FAMILY} discovery support",
                    err=True,
                )
                sys.exit(EXIT_CAPABILITY)
        else:
            try:
                live_enterprise_api_keys = {"api_keys": discover_api_keys()}
            except CapabilityError as exc:
                _echo_capability_error("discovery failed", exc)
                sys.exit(EXIT_CAPABILITY)
    elif workflow is not None:
        live_workflows = _discover_optional_plan_state(
            provider,
            "discover_workflows",
            workflow,
        )
    elif epm is not None:
        live_epm_policies = _discover_optional_plan_state(
            provider,
            "discover_epm_policies",
            epm,
        )
    elif epm_policy is not None:
        live_epm_policies = _discover_optional_plan_state(
            provider,
            "discover_epm_policies",
            epm_policy,
        )
        live_epm_policy_rules, live_epm_policy_conflicts = _epm_policy_live_rules_from_snapshot(
            live_epm_policies,
            epm_policy,
            manifest_name=manifest_name,
        )
    elif workflow_gate is not None:
        discover_workflow_gates = getattr(provider, "discover_workflow_gates", None)
        if discover_workflow_gates is None:
            if ctx.obj.get("provider", "mock") != "mock":
                click.echo(
                    f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
                    "has no workflow-gate.v1 discovery support",
                    err=True,
                )
                sys.exit(EXIT_CAPABILITY)
        else:
            try:
                live_workflow_gates = discover_workflow_gates(workflow_gate)
            except CapabilityError as exc:
                _echo_capability_error("discovery failed", exc)
                sys.exit(EXIT_CAPABILITY)
    elif siem is not None:
        discover_siem_alerts = getattr(provider, "discover_siem_alerts", None)
        if discover_siem_alerts is not None:
            try:
                live_siem_alerts = discover_siem_alerts(siem)
            except CapabilityError as exc:
                _echo_capability_error("discovery failed", exc)
                sys.exit(EXIT_CAPABILITY)
    elif rotation is not None:
        live_rotation_policies = _discover_optional_plan_state(
            provider,
            "discover_rotation_policies",
            rotation,
        )
    elif policy is not None:
        live_policies = _discover_optional_plan_state(provider, "discover_policies", policy)
    elif saas_rotation is not None:
        live_saas_rotation = _discover_optional_plan_state(
            provider,
            "discover_saas_rotation",
            saas_rotation,
        )
    elif secrets_sync is not None:
        live_secrets_sync = _discover_optional_plan_state(
            provider,
            "discover_secrets_sync",
            secrets_sync,
        )
    elif email is not None:
        live_email_configs = _discover_optional_plan_state(
            provider,
            "discover_email_configs",
            email,
        )
    elif scim is not None:
        live_scim_endpoints = _discover_optional_plan_state(
            provider,
            "discover_scim_endpoints",
            scim,
        )
    elif tunnel_m is not None:
        live_tunnel_configs = _discover_optional_plan_state(
            provider,
            "discover_tunnel_configs",
            tunnel_m,
        )
    elif connection_profile_m is not None:
        live_connection_profiles = _discover_optional_plan_state(
            provider,
            "discover_connection_profile_m",
            connection_profile_m,
        )
    elif gateway_ha is not None:
        live_gateway_ha = _discover_optional_plan_state(
            provider,
            "discover_gateway_ha",
            gateway_ha,
        )
    elif privileged_access is not None:
        live_privileged_access = _discover_optional_plan_state(
            provider,
            "discover_privileged_access",
            privileged_access,
        )
    elif keeper_drive_m is not None:
        live_keeper_drive = _discover_optional_plan_state(
            provider,
            "discover_keeper_drive",
            keeper_drive_m,
        )
    elif (
        sharing is None
        and pam_extended is None
        and privileged_access is None
        and nhi is None
        and ai_agent is None
        and agentic_skill_policy is None
        and agent_memory_policy is None
        and mcp_allowlist is None
        and rotation is None
        and jit is None
        and scim is None
        and saas_rotation is None
        and secrets_sync is None
        and email is None
        and tunnel_m is None
        and epm is None
        and epm_policy is None
        and policy is None
        and enterprise_api_key is None
        and device_approval is None
        and automator is None
    ):
        try:
            live = provider.discover()
        except CapabilityError as exc:
            _echo_capability_error("discovery failed", exc)
            sys.exit(EXIT_CAPABILITY)
        if vault is not None:
            live, live_record_type_defs = _vault_live_inputs(live)

    return PlanLoadBundle(
        pam=pam,
        vault=vault,
        sharing=sharing,
        msp=msp,
        identity=identity,
        ksm=ksm,
        pam_extended=pam_extended,
        epm=epm,
        terraform=terraform,
        k8s_eso=k8s_eso,
        siem=siem,
        rotation=rotation,
        jit=jit,
        scim=scim,
        enterprise=enterprise,
        enterprise_api_key=enterprise_api_key,
        privileged_access=privileged_access,
        nhi=nhi,
        ai_agent=ai_agent,
        agentic_skill_policy=agentic_skill_policy,
        agent_memory_policy=agent_memory_policy,
        mcp_allowlist=mcp_allowlist,
        workflow=workflow,
        saas_rotation=saas_rotation,
        secrets_sync=secrets_sync,
        email=email,
        epm_policy=epm_policy,
        ai_act=ai_act,
        ai_policy=ai_policy,
        ai_token=ai_token,
        cmmc=cmmc,
        dora=dora,
        pqc=pqc,
        itsm_gate=itsm_gate,
        slack_gate=slack_gate,
        mcp_binding=mcp_binding,
        spiffe=spiffe,
        workflow_gate=workflow_gate,
        trust_chain=trust_chain,
        connection_profile_m=connection_profile_m,
        db_access=db_access,
        gateway_ha=gateway_ha,
        tunnel_m=tunnel_m,
        pipeline_env=pipeline_env,
        cloud_jit=cloud_jit,
        compliance_m=compliance_m,
        cspm=cspm,
        evidence_stream=evidence_stream,
        secret_scanner=secret_scanner,
        device_approval=device_approval,
        automator=automator,
        keeper_drive_m=keeper_drive_m,
        agent_kit_m=agent_kit_m,
        policy=policy,
        manifest_name=manifest_name,
        order=order,
        live=live,
        live_msp=live_msp,
        live_ksm=live_ksm,
        live_record_type_defs=live_record_type_defs,
        live_enterprise=live_enterprise,
        live_enterprise_api_keys=live_enterprise_api_keys,
        live_identity_configuration=live_identity_configuration,
        live_events_configuration=live_events_configuration,
        live_rotation_policies=live_rotation_policies,
        live_policies=live_policies,
        live_saas_rotation=live_saas_rotation,
        live_secrets_sync=live_secrets_sync,
        live_email_configs=live_email_configs,
        live_scim_endpoints=live_scim_endpoints,
        live_tunnel_configs=live_tunnel_configs,
        live_connection_profiles=live_connection_profiles,
        live_gateway_ha=live_gateway_ha,
        live_privileged_access=live_privileged_access,
        live_pam_extended=live_pam_extended,
        live_keeper_drive=live_keeper_drive,
        live_workflows=live_workflows,
        live_workflow_gates=live_workflow_gates,
        live_siem_alerts=live_siem_alerts,
        live_epm_policies=live_epm_policies,
        live_epm_policy_rules=live_epm_policy_rules,
        live_epm_policy_conflicts=live_epm_policy_conflicts,
        provider=provider,
        events=events,
        admin_bootstrap=admin_bootstrap,
        live_admin_bootstrap_users=live_admin_bootstrap_users,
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

    Returns ``{}`` when no candidate matches — the apply path's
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
