# ruff: noqa: F401
"""Runtime import surface for ``keeper_manifest.cli.main``.

Kept separate so the entry-point module can stay focused on Click wiring
and compatibility wrappers while extracted flow modules still receive the
legacy runtime attributes they depend on.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
import shutil
import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Any, Literal, cast

import click
from click.core import ParameterSource

from keeper_manifest._obs import configure_json_logging, get_logger, log_event, set_correlation_id
from keeper_manifest.auth import KsmLoginHelper, LoginHelper, load_helper_from_path
from keeper_manifest.cli import plan_context as _plan_context
from keeper_manifest.cli._dispatch import (
    _dispatch_apply_plan,
    _dispatch_plan_changes,
    _dispatch_registered_plan_changes,
)
from keeper_manifest.cli._dispatch.apply_runner import (
    _APPLY_MANIFEST_KWARG_ATTRS,
    _APPLY_MANIFEST_POSITIONAL_ATTRS,
    _APPLY_NO_FALLBACK_ATTRS,
    _APPLY_REQUIRED_CAPABILITIES,
    _missing_apply_method_error,
)
from keeper_manifest.cli._dispatch.plan_runner import (
    _PLAN_EMPTY_STATE_ATTRS,
    _PLAN_STATE_ATTRS,
    _plan_state_arg,
)
from keeper_manifest.cli._dispatch.registry import (
    _APPLY_DISPATCH,
    _APPLY_DISPATCH_ORDER,
    _PLAN_DISPATCH,
    _PLAN_DISPATCH_ORDER,
)
from keeper_manifest.cli._provider_warnings import warn_if_mock_provider_skips_discovery
from keeper_manifest.cli.command_registration import register_commands
from keeper_manifest.cli.family_plan_builders import (
    _build_jit_policy_changes,
    _build_rotation_policy_changes,
    _jit_apply_order,
    _jit_binding_payload,
    _rotation_live_by_ref,
    _rotation_policy_apply_order,
    _rotation_policy_compare_payloads,
    _rotation_policy_live_enabled,
    _rotation_policy_missing_targets,
    _rotation_policy_payload,
    _rotation_policy_schedule_type,
)
from keeper_manifest.cli.msp_adoption import (
    _ENTERPRISE_COLLECTIONS,
    _ENTERPRISE_IMPORT_UNSUPPORTED_REASON,
    _MSP_COMMANDER_UNSUPPORTED_REASON,
    _MSP_MANAGED_COMPANY_RESOURCE,
    _commander_adopt_managed_companies,
    _enterprise_live_object_count,
    _mock_adopt_managed_companies,
    _msp_change_name,
    _msp_plan_changes,
)
from keeper_manifest.cli.output import (
    _capability_context_lines,
    _echo_capability_error,
    _emit_credential_leakage_warning,
    _emit_sealed_manifest_ack_required,
    _format_capability_error,
)
from keeper_manifest.cli.plan_output import (
    _exit_from_plan,
    _markdown_change_details,
    _markdown_escape,
    _maybe_notify_webhook,
    _plan_to_dict,
    _render_atlantis_plan,
    _render_github_comment_plan,
    _resolve_plan_output_format,
    _validate_notify_webhook_url,
)
from keeper_manifest.cli.renderer import RichRenderer
from keeper_manifest.core import (
    IDENTITY_FAMILY,
    K8S_ESO_FAMILY,
    MSP_FAMILY,
    SIEM_FAMILY,
    VAULT_MANIFEST_FAMILY,
    CapabilityError,
    Change,
    ChangeKind,
    IdentityManifestV1,
    K8sEsoManifestV1,
    Manifest,
    ManifestError,
    MspManifestV1,
    OwnershipError,
    RefError,
    SchemaError,
    SpiffeRuntime,
    SpiffeRuntimeError,
    UnsupportedFamilyError,
    build_graph,
    build_vault_graph,
    compute_diff,
    compute_identity_diff,
    compute_msp_diff,
    compute_sharing_diff,
    compute_siem_diff,
    compute_vault_diff,
    dump_manifest,
    execution_order,
    from_pam_import_json,
    load_declarative_manifest,
    load_msp_manifest,
    msp_apply_order,
    redact,
    vault_record_apply_order,
)
from keeper_manifest.core import (
    build_plan as core_build_plan,
)
from keeper_manifest.core.enterprise_api_key_diff import compute_enterprise_api_key_diff
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.enterprise_graph import build_enterprise_graph, enterprise_apply_order
from keeper_manifest.core.epm_diff import compute_epm_diff, compute_epm_policy_diff
from keeper_manifest.core.integrations_events_diff import compute_events_diff
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.ksm_diff import compute_ksm_diff
from keeper_manifest.core.ksm_graph import ksm_apply_order
from keeper_manifest.core.manifest import (
    load_declarative_manifest_document,
    merge_manifest_documents,
    read_and_merge_manifest_documents_with_locks,
    read_manifest_document,
)
from keeper_manifest.core.models_apply_envelope import (
    APPLY_ENVELOPE_FAMILY,
    ApplyEnvelopeContext,
    ApplyEnvelopeManifestV1,
)
from keeper_manifest.core.models_enterprise import (
    ENTERPRISE_FAMILY,
    EnterpriseManifestV1,
    load_enterprise_manifest,
)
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
from keeper_manifest.core.models_integrations_events import EventsManifestV1
from keeper_manifest.core.models_jit import JitManifestV1, load_jit_manifest
from keeper_manifest.core.models_keeper_manifest_spec import (
    KEEPER_MANIFEST_SPEC_FAMILY,
    KeeperManifestSpecManifestV1,
)
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1
from keeper_manifest.core.models_rotation import RotationPolicyManifestV1
from keeper_manifest.core.models_scim import ScimManifestV1
from keeper_manifest.core.redact import redact_lines

try:
    from keeper_manifest.core.models_pam_extended import (  # stripped in public build
        PAM_EXTENDED_FAMILY,
        PamExtendedManifestV1,
    )
except ImportError:
    PAM_EXTENDED_FAMILY = "keeper-pam-extended.v1"  # type: ignore[assignment]

    class PamExtendedManifestV1:  # type: ignore[no-redef]  # stripped in public build
        """Stub for stripped private module."""


from keeper_manifest.cli._envelope import EnvelopePlanEntry as _EnvelopePlanEntry
from keeper_manifest.cli.apply_envelope import (
    ContextOverride,
    apply_context_env,
    materialize_context_manifest,
    ordered_contexts,
)
from keeper_manifest.core.models_siem import SiemManifestV1
from keeper_manifest.core.models_terraform import TERRAFORM_FAMILY, TerraformIntegrationManifestV1
from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider, k8s_eso_apply_order
from keeper_manifest.providers.terraform_provider import TerraformProvider

try:
    from keeper_manifest.core.pam_extended_diff import (
        compute_pam_extended_diff,  # stripped in public build
    )
except ImportError:
    compute_pam_extended_diff = None  # type: ignore[assignment]
from keeper_manifest.core.agent_kit_diff import compute_agent_kit_diff
from keeper_manifest.core.agent_memory_policy_diff import compute_agent_memory_policy_diff
from keeper_manifest.core.agentic_skill_policy_diff import compute_agentic_skill_policy_diff
from keeper_manifest.core.ai_act_diff import compute_ai_act_diff
from keeper_manifest.core.ai_agent_diff import compute_ai_agent_diff
from keeper_manifest.core.ai_policy_diff import compute_ai_policy_diff
from keeper_manifest.core.ai_token_diff import compute_ai_token_diff
from keeper_manifest.core.cloud_jit_diff import compute_cloud_jit_diff
from keeper_manifest.core.cmmc_diff import compute_cmmc_diff
from keeper_manifest.core.compliance_diff import compute_compliance_diff
from keeper_manifest.core.connection_profile_diff import compute_connection_profile_diff
from keeper_manifest.core.cspm_diff import compute_cspm_diff
from keeper_manifest.core.db_access_diff import compute_db_access_diff
from keeper_manifest.core.dora_diff import compute_dora_diff
from keeper_manifest.core.evidence_stream_diff import compute_evidence_stream_diff
from keeper_manifest.core.gateway_ha_diff import compute_gateway_ha_diff
from keeper_manifest.core.itsm_gate_diff import compute_itsm_gate_diff
from keeper_manifest.core.keeper_drive_diff import compute_keeper_drive_diff
from keeper_manifest.core.mcp_allowlist_diff import compute_mcp_allowlist_diff
from keeper_manifest.core.mcp_diff import compute_mcp_diff
from keeper_manifest.core.models_agent_kit import AgentKitManifestV1
from keeper_manifest.core.models_agent_memory_policy import AgentMemoryPolicyManifest
from keeper_manifest.core.models_agentic_skill_policy import AgenticSkillPolicyManifest
from keeper_manifest.core.models_ai_act import AiActProfileManifestV1
from keeper_manifest.core.models_ai_agent import AiAgentManifest
from keeper_manifest.core.models_ai_policy import AiPolicyManifestV1
from keeper_manifest.core.models_ai_token import AiTokenManifestV1
from keeper_manifest.core.models_automator import (
    AUTOMATOR_FAMILY,
    AutomatorManifestV1,
)
from keeper_manifest.core.models_cloud_jit import CloudJitManifestV1
from keeper_manifest.core.models_cmmc import CmmcProfileManifestV1
from keeper_manifest.core.models_compliance import ComplianceBundleManifestV1
from keeper_manifest.core.models_connection_profile import (
    PamConnectionProfileManifestV1,
)
from keeper_manifest.core.models_cspm import CspmRemediationManifestV1
from keeper_manifest.core.models_db_access import DbAccessPolicyManifestV1
from keeper_manifest.core.models_device_approval import DeviceApprovalManifestV1
from keeper_manifest.core.models_dora import DoraProfileManifestV1
from keeper_manifest.core.models_evidence_stream import (
    ContinuousEvidenceStreamManifestV1,
)
from keeper_manifest.core.models_gateway_ha import GatewayHaManifestV1
from keeper_manifest.core.models_itsm_gate import ItsmApprovalGateManifestV1
from keeper_manifest.core.models_keeper_drive import KeeperDriveManifestV1
from keeper_manifest.core.models_mcp import McpSecretsBindingManifestV1
from keeper_manifest.core.models_mcp_allowlist import McpAllowlistManifest
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.models_nhi import NhiAgentManifest
from keeper_manifest.core.models_pipeline_env import (
    PipelineEphemeralManifestV1,
)
from keeper_manifest.core.models_policy import (
    PolicyManifestV1,
    compute_policy_diff,
    policy_apply_order,
)
from keeper_manifest.core.models_pqc import PqcPolicyManifestV1
from keeper_manifest.core.models_privileged_access import PrivilegedAccessManifestV1
from keeper_manifest.core.models_saas_rotation import SaaSRotationManifestV1
from keeper_manifest.core.models_secret_scanner import (
    SecretScannerBridgeManifestV1,
)
from keeper_manifest.core.models_secrets_sync import SecretsSyncManifestV1
from keeper_manifest.core.models_slack_gate import SlackApprovalGateManifestV1
from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1
from keeper_manifest.core.models_trust_chain import TrustChainManifestV1
from keeper_manifest.core.models_tunnel import TunnelManifestV1
from keeper_manifest.core.models_workflow import WorkflowManifestV1
from keeper_manifest.core.models_workflow_gate import WorkflowGateManifestV1
from keeper_manifest.core.msp_target_admin_bootstrap_diff import (
    compute_msp_target_admin_bootstrap_diff,
)
from keeper_manifest.core.msp_target_admin_bootstrap_diff import (
    scrub_password_fields as _scrub_admin_bootstrap_password_fields,
)
from keeper_manifest.core.nhi_diff import compute_nhi_diff
from keeper_manifest.core.pipeline_env_diff import compute_pipeline_env_diff
from keeper_manifest.core.plan_explainer import explain as explain_plan_change
from keeper_manifest.core.plan_explainer import render_explained_plan
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.pqc_diff import compute_pqc_diff
from keeper_manifest.core.preview import assert_preview_keys_allowed
from keeper_manifest.core.privileged_access_diff import compute_privileged_access_diff
from keeper_manifest.core.saas_rotation_diff import compute_saas_rotation_diff
from keeper_manifest.core.schema import (
    JIT_ACCESS_FAMILY,
    PAM_FAMILY,
    ROTATION_POLICY_FAMILY,
    SHARING_FAMILY,
    validate_manifest,
)
from keeper_manifest.core.scim_diff import compute_scim_diff, scim_apply_order
from keeper_manifest.core.secret_scanner_diff import compute_secret_scanner_diff
from keeper_manifest.core.sharing_graph import sharing_apply_order
from keeper_manifest.core.sharing_models import SharingManifestV1, load_sharing_manifest
from keeper_manifest.core.slack_gate_diff import compute_slack_gate_diff
from keeper_manifest.core.spiffe_diff import compute_spiffe_diff
from keeper_manifest.core.trust_chain_diff import compute_trust_chain_diff
from keeper_manifest.core.tunnel_diff import compute_tunnel_diff
from keeper_manifest.core.vault_models import VaultManifestV1
from keeper_manifest.core.workflow_diff import compute_workflow_diff
from keeper_manifest.core.workflow_gate_diff import compute_workflow_gate_diff
from keeper_manifest.providers import (
    CommanderCliProvider,
    CommanderServiceProvider,
    KsmMockProvider,
    MockProvider,
)
from keeper_manifest.secrets import bootstrap_ksm_application

__all__ = [
    "APPLY_ENVELOPE_FAMILY",
    "AUTOMATOR_FAMILY",
    "ENTERPRISE_API_KEY_FAMILY",
    "ENTERPRISE_FAMILY",
    "EPM_FAMILY",
    "EPM_POLICY_FAMILY",
    "IDENTITY_FAMILY",
    "JIT_ACCESS_FAMILY",
    "K8S_ESO_FAMILY",
    "KEEPER_MANIFEST_SPEC_FAMILY",
    "KSM_FAMILY",
    "MSP_FAMILY",
    "MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY",
    "PAM_EXTENDED_FAMILY",
    "PAM_FAMILY",
    "ROTATION_POLICY_FAMILY",
    "SHARING_FAMILY",
    "SIEM_FAMILY",
    "TERRAFORM_FAMILY",
    "VAULT_MANIFEST_FAMILY",
    "_APPLY_DISPATCH",
    "_APPLY_DISPATCH_ORDER",
    "_APPLY_MANIFEST_KWARG_ATTRS",
    "_APPLY_MANIFEST_POSITIONAL_ATTRS",
    "_APPLY_NO_FALLBACK_ATTRS",
    "_APPLY_REQUIRED_CAPABILITIES",
    "_ENTERPRISE_COLLECTIONS",
    "_ENTERPRISE_IMPORT_UNSUPPORTED_REASON",
    "_MSP_COMMANDER_UNSUPPORTED_REASON",
    "_MSP_MANAGED_COMPANY_RESOURCE",
    "_PLAN_DISPATCH",
    "_PLAN_DISPATCH_ORDER",
    "_PLAN_EMPTY_STATE_ATTRS",
    "_PLAN_STATE_ATTRS",
    "AgentKitManifestV1",
    "AgentMemoryPolicyManifest",
    "AgenticSkillPolicyManifest",
    "AiActProfileManifestV1",
    "AiAgentManifest",
    "AiPolicyManifestV1",
    "AiTokenManifestV1",
    "Any",
    "ApplyEnvelopeContext",
    "ApplyEnvelopeManifestV1",
    "ApplyOutcome",
    "AutomatorManifestV1",
    "Callable",
    "CapabilityError",
    "Change",
    "ChangeKind",
    "CloudJitManifestV1",
    "CmmcProfileManifestV1",
    "CommanderCliProvider",
    "CommanderServiceProvider",
    "ComplianceBundleManifestV1",
    "ContextOverride",
    "ContinuousEvidenceStreamManifestV1",
    "CspmRemediationManifestV1",
    "DbAccessPolicyManifestV1",
    "DeviceApprovalManifestV1",
    "DoraProfileManifestV1",
    "EnterpriseApiKeyManifestV1",
    "EnterpriseManifestV1",
    "EpmManifestV1",
    "EpmPolicyManifestV1",
    "EventsManifestV1",
    "GatewayHaManifestV1",
    "IdentityManifestV1",
    "ItsmApprovalGateManifestV1",
    "JitManifestV1",
    "K8sEsoManifestV1",
    "K8sEsoProvider",
    "KeeperDriveManifestV1",
    "KeeperManifestSpecManifestV1",
    "KsmLoginHelper",
    "KsmManifestV1",
    "KsmMockProvider",
    "Literal",
    "LiveRecord",
    "LoginHelper",
    "Manifest",
    "ManifestError",
    "Mapping",
    "McpAllowlistManifest",
    "McpSecretsBindingManifestV1",
    "MockProvider",
    "MspManifestV1",
    "MspTargetAdminBootstrapManifestV1",
    "NhiAgentManifest",
    "OwnershipError",
    "PamConnectionProfileManifestV1",
    "PamExtendedManifestV1",
    "ParameterSource",
    "Path",
    "PipelineEphemeralManifestV1",
    "Plan",
    "PolicyManifestV1",
    "PqcPolicyManifestV1",
    "PrivilegedAccessManifestV1",
    "RefError",
    "RichRenderer",
    "RotationPolicyManifestV1",
    "SaaSRotationManifestV1",
    "SchemaError",
    "ScimManifestV1",
    "SecretScannerBridgeManifestV1",
    "SecretsSyncManifestV1",
    "SharingManifestV1",
    "SiemManifestV1",
    "SlackApprovalGateManifestV1",
    "SpiffeBindingManifestV1",
    "SpiffeRuntime",
    "SpiffeRuntimeError",
    "TerraformIntegrationManifestV1",
    "TerraformProvider",
    "TrustChainManifestV1",
    "TunnelManifestV1",
    "UnsupportedFamilyError",
    "VaultManifestV1",
    "WorkflowGateManifestV1",
    "WorkflowManifestV1",
    "_EnvelopePlanEntry",
    "_build_jit_policy_changes",
    "_build_rotation_policy_changes",
    "_capability_context_lines",
    "_commander_adopt_managed_companies",
    "_dispatch_apply_plan",
    "_dispatch_plan_changes",
    "_dispatch_registered_plan_changes",
    "_echo_capability_error",
    "_emit_credential_leakage_warning",
    "_emit_sealed_manifest_ack_required",
    "_enterprise_live_object_count",
    "_exit_from_plan",
    "_format_capability_error",
    "_jit_apply_order",
    "_jit_binding_payload",
    "_markdown_change_details",
    "_markdown_escape",
    "_maybe_notify_webhook",
    "_missing_apply_method_error",
    "_mock_adopt_managed_companies",
    "_msp_change_name",
    "_msp_plan_changes",
    "_plan_context",
    "_plan_state_arg",
    "_plan_to_dict",
    "_render_atlantis_plan",
    "_render_github_comment_plan",
    "_resolve_plan_output_format",
    "_rotation_live_by_ref",
    "_rotation_policy_apply_order",
    "_rotation_policy_compare_payloads",
    "_rotation_policy_live_enabled",
    "_rotation_policy_missing_targets",
    "_rotation_policy_payload",
    "_rotation_policy_schedule_type",
    "_scrub_admin_bootstrap_password_fields",
    "_validate_notify_webhook_url",
    "apply_context_env",
    "asdict",
    "assert_preview_keys_allowed",
    "bootstrap_ksm_application",
    "build_enterprise_graph",
    "build_graph",
    "build_vault_graph",
    "cast",
    "click",
    "compute_agent_kit_diff",
    "compute_agent_memory_policy_diff",
    "compute_agentic_skill_policy_diff",
    "compute_ai_act_diff",
    "compute_ai_agent_diff",
    "compute_ai_policy_diff",
    "compute_ai_token_diff",
    "compute_cloud_jit_diff",
    "compute_cmmc_diff",
    "compute_compliance_diff",
    "compute_connection_profile_diff",
    "compute_cspm_diff",
    "compute_db_access_diff",
    "compute_diff",
    "compute_dora_diff",
    "compute_enterprise_api_key_diff",
    "compute_enterprise_diff",
    "compute_epm_diff",
    "compute_epm_policy_diff",
    "compute_events_diff",
    "compute_evidence_stream_diff",
    "compute_gateway_ha_diff",
    "compute_identity_diff",
    "compute_itsm_gate_diff",
    "compute_keeper_drive_diff",
    "compute_ksm_diff",
    "compute_mcp_allowlist_diff",
    "compute_mcp_diff",
    "compute_msp_diff",
    "compute_msp_target_admin_bootstrap_diff",
    "compute_nhi_diff",
    "compute_pam_extended_diff",
    "compute_pipeline_env_diff",
    "compute_policy_diff",
    "compute_pqc_diff",
    "compute_privileged_access_diff",
    "compute_saas_rotation_diff",
    "compute_scim_diff",
    "compute_secret_scanner_diff",
    "compute_sharing_diff",
    "compute_siem_diff",
    "compute_slack_gate_diff",
    "compute_spiffe_diff",
    "compute_trust_chain_diff",
    "compute_tunnel_diff",
    "compute_vault_diff",
    "compute_workflow_diff",
    "compute_workflow_gate_diff",
    "configure_json_logging",
    "contextlib",
    "core_build_plan",
    "dataclass",
    "dump_manifest",
    "enterprise_apply_order",
    "execution_order",
    "explain_plan_change",
    "field",
    "from_pam_import_json",
    "get_logger",
    "io",
    "json",
    "k8s_eso_apply_order",
    "ksm_apply_order",
    "load_declarative_manifest",
    "load_declarative_manifest_document",
    "load_enterprise_manifest",
    "load_helper_from_path",
    "load_jit_manifest",
    "load_msp_manifest",
    "load_sharing_manifest",
    "log_event",
    "materialize_context_manifest",
    "merge_manifest_documents",
    "metadata",
    "msp_apply_order",
    "ordered_contexts",
    "os",
    "policy_apply_order",
    "read_and_merge_manifest_documents_with_locks",
    "read_manifest_document",
    "redact",
    "redact_lines",
    "register_commands",
    "render_explained_plan",
    "scim_apply_order",
    "set_correlation_id",
    "sharing_apply_order",
    "shlex",
    "shutil",
    "sys",
    "validate_manifest",
    "vault_record_apply_order",
    "warn_if_mock_provider_skips_discovery",
]
