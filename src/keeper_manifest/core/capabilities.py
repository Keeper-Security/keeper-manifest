"""Canonical capability profile and 58-family descriptor authority.

Pure-Python, I/O-free metadata shared across CLI preflight, ``doctor``,
MCP family introspection tools, and ``scripts/coverage/capability_audit.py``.
Never imports ``keepercommander`` or ``keeper_manifest.providers.*``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal

from keeper_manifest.core.errors import CapabilityError

CAPABILITY_SCHEMA_VERSION: int = 1

LaneType = Literal["commander", "partial", "rest_env", "shim", "upstream_gap"]
PublicTierType = Literal["supported", "preview", "upstream-gap"]
DiscoverModeType = Literal["yes", "partial", "no"]

KNOWN_PROVIDERS: frozenset[str] = frozenset({"mock", "commander", "service"})
KNOWN_OPERATIONS: frozenset[str] = frozenset({"validate", "plan", "diff", "apply"})

KNOWN_SDK_CAPABILITIES: frozenset[str] = frozenset(
    {
        "sdk_installed",
        "pam_project_export",
        "rotation_info_json",
        "pam_connection_ai",
        "pam_project_kcm_commands",
        "pam_project_cyberark_import",
        "pam_config_github",
        "pam_config_hashicorp",
        "pam_cnapp",
        "notification_center",
        "nhi_report",
        "nested_share_folder",
        "nsf_move",
        "nsf_convert",
        "nsf_convert_folder",
        "export_owned_only",
        "export_include_empty_folders",
        "apply_membership_pam_project",
        "ksm_federated_clients",
        "service_mode_federated_login",
        "login_skip_scan",
        "tunnel_keeper_proxy",
        "rbi_allow_supply_user",
        "rbi_clipboard_buffer_size",
        "rdp_drive_redirection_path",
        "pam_project_extend_folders",
        "uss_object_storage_bucket",
        "saas_config_format_json",
        "secrets_manager_token_add",
        "secrets_manager_usage_report",
        "proto_api_request",
        "proto_enterprise",
        "proto_pam",
    }
)

_ALL_OPS: tuple[str, ...] = ("validate", "plan", "diff", "apply")
_VALIDATE_ONLY: tuple[str, ...] = ("validate",)

_SERVICE_SUPPORTED_FAMILIES: frozenset[str] = frozenset(
    {
        "pam-environment.v1",
        "keeper-vault.v1",
        "keeper-k8s-eso.v1",
        "keeper-terraform.v1",
    }
)

_PARTIAL_FAMILIES: frozenset[str] = frozenset(
    {
        "cmmc-profile.v1",
        "compliance-bundle.v1",
        "continuous-evidence-stream.v1",
        "dora-profile.v1",
    }
)

_REST_ENV_FAMILIES: frozenset[str] = frozenset(
    {
        "ai-token.v1",
        "keeper-ai-policy.v1",
    }
)

_SHIM_FAMILIES: frozenset[str] = frozenset(
    {
        "keeper-k8s-eso.v1",
        "keeper-terraform.v1",
    }
)

_UPSTREAM_GAP_FAMILIES: frozenset[str] = frozenset(
    {
        "agent-memory-policy.v1",
        "ai-act-profile.v1",
        "ai-agent-trust-chain.v1",
        "ai-agent.v1",
        "keeper-agent-kit.v1",
        "pqc-policy.v1",
    }
)

# Families in the 44 Commander-wired lane whose native CLI plan/apply lifecycle
# refuses statically before provider construction because native readback/identity
# is unavailable (use --provider mock or keeper-ksm.v1 / pam-environment.v1).
_COMMANDER_STATIC_REFUSAL_FAMILIES: frozenset[str] = frozenset(
    {
        "jit-access.v1",
        "pipeline-ephemeral-environment.v1",
        "spiffe-binding.v1",
    }
)

_NON_ENFORCEMENT_FAMILIES: frozenset[str] = (
    _UPSTREAM_GAP_FAMILIES
    | _PARTIAL_FAMILIES
    | frozenset(
        {
            "agentic-skill-policy.v1",
            "mcp-server-allowlist.v1",
            "secret-scanner-bridge.v1",
        }
    )
)

_REQUIRED_SDK_BY_FAMILY: dict[str, frozenset[str]] = {
    "cspm-remediation.v1": frozenset({"sdk_installed", "pam_cnapp"}),
}

_SUPPORT_NOTES_BY_FAMILY: dict[str, str] = {
    "gateway-ha.v1": (
        "max_instances apply wired via PAMSetMaxInstancesCommand; bounded native "
        "max_instances readback wired via discover_gateway_ha (gateway_helper.get_all_gateways "
        "pam/get_controllers PAMController.maxInstanceCount with PAMGatewayListCommand fallback). "
        "HA cluster topology, strategy, members, health_check, failover_delay_seconds, "
        "session_persistence, and controller DELETE remain unsupported (CapabilityError)."
    ),
}

_MISSING_ATTR = object()
_INVALID_MANIFEST_PRIMITIVES = (
    str,
    bytes,
    bytearray,
    int,
    float,
    bool,
    list,
    tuple,
    set,
    frozenset,
)


def _is_invalid_manifest_shape(manifest: Any) -> bool:
    return manifest is not None and isinstance(manifest, _INVALID_MANIFEST_PRIMITIVES)


def _field_get(obj: Any, key: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    val = getattr(obj, key, _MISSING_ATTR)
    if val is not _MISSING_ATTR:
        return val
    extras = getattr(obj, "__pydantic_extra__", None)
    if isinstance(extras, Mapping) and key in extras:
        return extras[key]
    return default


def _iter_seq(val: Any) -> tuple[Any, ...]:
    if isinstance(val, (list, tuple)):
        return tuple(val)
    return ()


def _required_sdk_capabilities_for_manifest(
    desc: FamilyDescriptor,
    manifest: Any,
) -> frozenset[str]:
    if manifest is None:
        return desc.required_sdk_capabilities
    family_id = desc.family_id
    if family_id == "cspm-remediation.v1":
        return (
            desc.required_sdk_capabilities
            if _field_get(manifest, "cnapp") is not None
            else desc.required_sdk_capabilities - {"pam_cnapp"}
        )
    caps: set[str] = set(desc.required_sdk_capabilities)
    if family_id == "pam-environment.v1":
        for cfg in _iter_seq(_field_get(manifest, "pam_configurations")):
            if _field_get(cfg, "mode") == "reference_existing":
                continue
            env_val = _field_get(cfg, "environment")
            if env_val == "github":
                caps.add("pam_config_github")
            elif env_val == "hashicorp":
                caps.add("pam_config_hashicorp")
        for res in _iter_seq(_field_get(manifest, "resources")):
            res_type = _field_get(res, "type")
            pam_settings = _field_get(res, "pam_settings")
            conn = _field_get(pam_settings, "connection")
            ai = _field_get(conn, "ai")
            if ai is not None and (
                _field_get(ai, "enabled") is not None
                or _field_get(ai, "session_terminate") is not None
            ):
                caps.add("pam_connection_ai")
            if res_type == "pamRemoteBrowser":
                allow_su = _field_get(conn, "allow_supply_user")
                if allow_su is not None and allow_su != "default":
                    caps.add("rbi_allow_supply_user")
                clip_buf = _field_get(conn, "clipboard_buffer_size")
                if clip_buf is not None and clip_buf != "default":
                    caps.add("rbi_clipboard_buffer_size")
            if _field_get(conn, "drive_redirection_path") is not None:
                caps.add("rdp_drive_redirection_path")
    elif family_id == "pam-connection-profile.v1":
        for prof in _iter_seq(_field_get(manifest, "profiles")):
            rdp = _field_get(prof, "rdp")
            if _field_get(rdp, "drive_redirection_path") is not None:
                caps.add("rdp_drive_redirection_path")
    elif family_id == "keeper-secrets-sync.v1":
        cfgs = _iter_seq(_field_get(manifest, "sync_configs") or _field_get(manifest, "configs"))
        for cfg in cfgs:
            if _field_get(cfg, "object_storage_bucket"):
                caps.add("uss_object_storage_bucket")
    return frozenset(caps)


def parse_semver_tuple(raw: str | None) -> tuple[int, int, int] | None:
    """Parse ``major.minor.patch`` (stripping pre-release suffixes) or return ``None``."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    parts = cleaned.split(".")
    if len(parts) < 2:
        return None
    nums: list[int] = []
    for idx, segment in enumerate(parts[:3]):
        match = re.match(r"^(\d+)", segment.strip())
        if match is None:
            if idx < 2:
                return None
            nums.append(0)
        else:
            nums.append(int(match.group(1)))
    while len(nums) < 3:
        nums.append(0)
    return (nums[0], nums[1], nums[2])


@dataclass(frozen=True)
class CapabilityDecision:
    """Result of evaluating provider/family/operation capability."""

    supported: bool
    reason: str | None = None
    next_action: str | None = None


@dataclass(frozen=True)
class FamilyDescriptor:
    """Immutable canonical capability and schema descriptor for one manifest family."""

    family_id: str
    schema_resource: str
    dispatch_attr: str
    lane: LaneType
    schema_status: str
    public_tier: PublicTierType
    operations: Mapping[str, tuple[str, ...]]
    discover_mode: DiscoverModeType
    enforcement: bool
    commander_apply_wired: bool
    required_sdk_capabilities: frozenset[str] = field(default_factory=frozenset)
    min_commander_version: tuple[int, int, int] | None = None
    refusal_reason: str | None = None
    refusal_next_action: str | None = None
    support_notes: str | None = None
    schema_version: int = CAPABILITY_SCHEMA_VERSION

    def supports_operation(self, provider: str, operation: str) -> bool:
        if self.schema_version != CAPABILITY_SCHEMA_VERSION:
            return False
        if provider not in KNOWN_PROVIDERS or operation not in KNOWN_OPERATIONS:
            return False
        allowed = self.operations.get(provider, ())
        return operation in allowed

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "family_id": self.family_id,
            "schema_resource": self.schema_resource,
            "dispatch_attr": self.dispatch_attr,
            "lane": self.lane,
            "schema_status": self.schema_status,
            "public_tier": self.public_tier,
            "operations": {prov: list(ops) for prov, ops in sorted(self.operations.items())},
            "discover_mode": self.discover_mode,
            "enforcement": self.enforcement,
            "commander_apply_wired": self.commander_apply_wired,
            "required_sdk_capabilities": sorted(self.required_sdk_capabilities),
            "min_commander_version": (
                list(self.min_commander_version) if self.min_commander_version is not None else None
            ),
            "refusal_reason": self.refusal_reason,
            "refusal_next_action": self.refusal_next_action,
            "support_notes": self.support_notes,
        }


# Backward-compatible alias for earlier planning drafts.
FamilyCapabilityDescriptor = FamilyDescriptor


@dataclass(frozen=True)
class CapabilityProfile:
    """Versioned, serializable runtime capability profile for a provider."""

    provider: str
    package_version: str = "0.0.0"
    version_tuple: tuple[int, int, int] = (0, 0, 0)
    sdk_capabilities: frozenset[str] = field(default_factory=frozenset)
    binary_version: str | None = None
    schema_version: int = CAPABILITY_SCHEMA_VERSION

    def _commander_window_ok(self) -> bool:
        return (18, 0, 0) <= self.version_tuple < (
            19,
            0,
            0,
        ) and "sdk_installed" in self.sdk_capabilities

    def supports_capability(self, capability: str) -> bool:
        """Return True iff *capability* is known, within window, and probed in Commander SDK."""
        if self.schema_version != CAPABILITY_SCHEMA_VERSION:
            return False
        if self.provider != "commander":
            return False
        if capability not in KNOWN_SDK_CAPABILITIES:
            return False
        if not ((18, 0, 0) <= self.version_tuple < (19, 0, 0)):
            return False
        return capability in self.sdk_capabilities

    def evaluate_family(
        self,
        family_id: str,
        operation: str,
        *,
        manifest: Any = None,
    ) -> CapabilityDecision:
        """Evaluate whether this profile supports *operation* for *family_id*."""
        if self.schema_version != CAPABILITY_SCHEMA_VERSION:
            return CapabilityDecision(
                supported=False,
                reason=(
                    f"unsupported capability profile schema_version {self.schema_version!r} "
                    f"(expected {CAPABILITY_SCHEMA_VERSION})"
                ),
                next_action="use CapabilityProfile with schema_version == 1",
            )
        if self.provider not in KNOWN_PROVIDERS:
            return CapabilityDecision(
                supported=False,
                reason=f"unknown provider {self.provider!r}",
                next_action="use --provider mock, --provider commander, or --provider service",
            )
        if operation not in KNOWN_OPERATIONS:
            return CapabilityDecision(
                supported=False,
                reason=f"unknown operation {operation!r}",
                next_action="use validate, plan, diff, or apply",
            )
        desc = get_family_descriptor(family_id)
        if desc is None:
            return CapabilityDecision(
                supported=False,
                reason=f"unknown manifest family {family_id!r}",
                next_action="use a registered schema family from SCHEMA_RESOURCE_BY_FAMILY",
            )
        if desc.schema_version != CAPABILITY_SCHEMA_VERSION:
            return CapabilityDecision(
                supported=False,
                reason=(
                    f"unsupported family descriptor schema_version {desc.schema_version!r} "
                    f"for {family_id!r} (expected {CAPABILITY_SCHEMA_VERSION})"
                ),
                next_action="use FamilyDescriptor with schema_version == 1",
            )
        if _is_invalid_manifest_shape(manifest):
            return CapabilityDecision(
                supported=False,
                reason=f"invalid manifest payload type {type(manifest).__name__} for {family_id!r}",
                next_action="pass a typed manifest model or mapping",
            )
        static_decision = evaluate_static_family_support(self.provider, family_id, operation)
        if not static_decision.supported:
            return static_decision
        if operation == "validate" or self.provider != "commander":
            return CapabilityDecision(supported=True)
        if desc.lane in {"commander", "partial"}:
            if not self._commander_window_ok():
                return CapabilityDecision(
                    supported=False,
                    reason=(
                        f"keepercommander {self.package_version!r} is outside supported >=18,<19 "
                        "window or missing imported SDK capability"
                    ),
                    next_action="install keepercommander>=18.0.0,<19 in the active Python environment",
                )
            if (
                desc.min_commander_version is not None
                and self.version_tuple < desc.min_commander_version
            ):
                req_ver = ".".join(str(x) for x in desc.min_commander_version)
                return CapabilityDecision(
                    supported=False,
                    reason=f"{family_id} requires keepercommander>={req_ver}",
                    next_action=f"upgrade keepercommander>={req_ver},<19",
                )
            required_caps = _required_sdk_capabilities_for_manifest(desc, manifest)
            missing = sorted(required_caps - self.sdk_capabilities)
            if missing:
                return CapabilityDecision(
                    supported=False,
                    reason=f"{family_id} missing required Commander SDK capabilities: {', '.join(missing)}",
                    next_action="upgrade keepercommander to the pinned >=18.1.9,<19 release",
                )
        return CapabilityDecision(supported=True)

    def supports_family(self, family_id: str, operation: str, *, manifest: Any = None) -> bool:
        return self.evaluate_family(family_id, operation, manifest=manifest).supported

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "provider": self.provider,
            "package_version": self.package_version,
            "version_tuple": list(self.version_tuple),
            "sdk_capabilities": sorted(self.sdk_capabilities),
            "binary_version": self.binary_version,
        }


# Canonical 58-entry table: (family_id, dispatch_attr, schema_resource, schema_status, discover_mode)
_RAW_FAMILY_SPECS: tuple[tuple[str, str, str, str, DiscoverModeType], ...] = (
    (
        "agent-memory-policy.v1",
        "agent_memory_policy",
        "agent-memory-policy/agent-memory-policy.v1.schema.json",
        "upstream-gap",
        "no",
    ),
    (
        "agentic-skill-policy.v1",
        "agentic_skill_policy",
        "agentic-skill-policy/agentic-skill-policy.v1.schema.json",
        "wired",
        "partial",
    ),
    (
        "ai-act-profile.v1",
        "ai_act",
        "ai-act-profile/ai-act-profile.v1.schema.json",
        "upstream-gap",
        "no",
    ),
    (
        "ai-agent-trust-chain.v1",
        "trust_chain",
        "ai-agent-trust-chain/ai-agent-trust-chain.v1.schema.json",
        "upstream-gap",
        "no",
    ),
    (
        "ai-agent.v1",
        "ai_agent",
        "ai-agent/ai-agent.v1.schema.json",
        "upstream-gap",
        "no",
    ),
    (
        "ai-token.v1",
        "ai_token",
        "ai-token/ai-token.v1.schema.json",
        "partial",
        "no",
    ),
    (
        "cloud-jit.v1",
        "cloud_jit",
        "cloud-jit/cloud-jit.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "cmmc-profile.v1",
        "cmmc",
        "cmmc-profile/cmmc-profile.v1.schema.json",
        "mapping-report-only",
        "no",
    ),
    (
        "compliance-bundle.v1",
        "compliance_m",
        "compliance-bundle/compliance-bundle.v1.schema.json",
        "evidence-generation-only",
        "no",
    ),
    (
        "continuous-evidence-stream.v1",
        "evidence_stream",
        "continuous-evidence-stream/continuous-evidence-stream.v1.schema.json",
        "scheduled-export-pattern",
        "no",
    ),
    (
        "cspm-remediation.v1",
        "cspm",
        "cspm-remediation/cspm-remediation.v1.schema.json",
        "supported",
        "yes",
    ),
    (
        "db-access-policy.v1",
        "db_access",
        "db-access-policy/db-access-policy.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "device-approval.v1",
        "device_approval",
        "device-approval/device-approval.v1.schema.json",
        "supported",
        "yes",
    ),
    (
        "dora-profile.v1",
        "dora",
        "dora-profile/dora-profile.v1.schema.json",
        "mapping-report-only",
        "no",
    ),
    (
        "epm-policy.v1",
        "epm_policy",
        "epm-policy/epm-policy.v1.schema.json",
        "live-proven",
        "partial",
    ),
    (
        "gateway-ha.v1",
        "gateway_ha",
        "gateway-ha/gateway-ha.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "itsm-approval-gate.v1",
        "itsm_gate",
        "itsm-approval-gate/itsm-approval-gate.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "jit-access.v1",
        "jit",
        "jit-access/jit-access.v1.schema.json",
        "supported",
        "no",
    ),
    (
        "keeper-agent-kit.v1",
        "agent_kit_m",
        "keeper-agent-kit/keeper-agent-kit.v1.schema.json",
        "upstream-gap",
        "no",
    ),
    (
        "keeper-ai-policy.v1",
        "ai_policy",
        "keeper-ai-policy/keeper-ai-policy.v1.schema.json",
        "partial",
        "partial",
    ),
    (
        "keeper-automator.v1",
        "automator",
        "keeper-automator/keeper-automator.v1.schema.json",
        "supported",
        "yes",
    ),
    (
        "keeper-drive.v1",
        "keeper_drive_m",
        "keeper-drive/keeper-drive.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "keeper-email.v1",
        "email",
        "keeper-email/keeper-email.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "keeper-enterprise-api-key.v1",
        "enterprise_api_key",
        "enterprise-api-key/keeper-enterprise-api-key.v1.schema.json",
        "live-proven",
        "partial",
    ),
    (
        "keeper-enterprise.v1",
        "enterprise",
        "keeper-enterprise/keeper-enterprise.v1.schema.json",
        "live-proven",
        "partial",
    ),
    (
        "keeper-epm.v1",
        "epm",
        "epm/epm.v1.schema.json",
        "live-proven",
        "partial",
    ),
    (
        "keeper-integrations-events.v1",
        "events",
        "integrations/events.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "keeper-integrations-identity.v1",
        "identity",
        "integrations/identity.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "keeper-k8s-eso.v1",
        "k8s_eso",
        "keeper-k8s-eso/keeper-k8s-eso.v1.schema.json",
        "wired",
        "partial",
    ),
    (
        "keeper-ksm.v1",
        "ksm",
        "ksm/ksm.v1.schema.json",
        "partial-live",
        "partial",
    ),
    (
        "keeper-manifest-apply-envelope.v1",
        "apply_envelope",
        "keeper-manifest-apply-envelope/keeper-manifest-apply-envelope.v1.schema.json",
        "supported",
        "no",
    ),
    (
        "keeper-manifest-spec.v1",
        "manifest_spec_m",
        "keeper-manifest-spec/keeper-manifest-spec.v1.schema.json",
        "supported",
        "yes",
    ),
    (
        "keeper-pam-extended.v1",
        "pam_extended",
        "pam-extended/keeper-pam-extended.v1.schema.json",
        "supported",
        "yes",
    ),
    (
        "keeper-policy.v1",
        "policy",
        "keeper-policy/keeper-policy.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "keeper-privileged-access.v1",
        "privileged_access",
        "keeper-privileged-access/keeper-privileged-access.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "keeper-saas-rotation.v1",
        "saas_rotation",
        "keeper-saas-rotation/keeper-saas-rotation.v1.schema.json",
        "live-proven",
        "partial",
    ),
    (
        "keeper-scim.v1",
        "scim",
        "keeper-scim/keeper-scim.v1.schema.json",
        "supported",
        "yes",
    ),
    (
        "keeper-secrets-sync.v1",
        "secrets_sync",
        "keeper-secrets-sync/keeper-secrets-sync.v1.schema.json",
        "supported",
        "yes",
    ),
    (
        "keeper-siem.v1",
        "siem",
        "keeper-siem/keeper-siem.v1.schema.json",
        "live-proven",
        "partial",
    ),
    (
        "keeper-terraform.v1",
        "terraform",
        "keeper-terraform/keeper-terraform.v1.schema.json",
        "wired",
        "partial",
    ),
    (
        "keeper-tunnel.v1",
        "tunnel_m",
        "keeper-tunnel/keeper-tunnel.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "keeper-vault-sharing.v1",
        "sharing",
        "keeper-vault-sharing/keeper-vault-sharing.v1.schema.json",
        "live-proven",
        "yes",
    ),
    (
        "keeper-vault.v1",
        "vault",
        "keeper-vault/keeper-vault.v1.schema.json",
        "live-proven",
        "yes",
    ),
    (
        "keeper-workflow.v1",
        "workflow",
        "workflow/workflow.v1.schema.json",
        "live-proven",
        "yes",
    ),
    (
        "mcp-secrets-binding.v1",
        "mcp_binding",
        "mcp-secrets-binding/mcp-secrets-binding.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "mcp-server-allowlist.v1",
        "mcp_allowlist",
        "mcp-server-allowlist/mcp-server-allowlist.v1.schema.json",
        "wired",
        "partial",
    ),
    (
        "msp-environment.v1",
        "msp",
        "msp-environment/msp-environment.v1.schema.json",
        "live-proven",
        "yes",
    ),
    (
        "msp-target-admin-bootstrap.v1",
        "admin_bootstrap",
        "msp-target-admin-bootstrap/msp-target-admin-bootstrap.v1.schema.json",
        "supported",
        "yes",
    ),
    (
        "nhi-agent.v1",
        "nhi",
        "nhi-agent/nhi-agent.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "pam-connection-profile.v1",
        "connection_profile_m",
        "pam-connection-profile/pam-connection-profile.v1.schema.json",
        "partial",
        "partial",
    ),
    (
        "pam-environment.v1",
        "pam",
        "pam-environment/pam-environment.v1.schema.json",
        "live-proven",
        "partial",
    ),
    (
        "pipeline-ephemeral-environment.v1",
        "pipeline_env",
        "pipeline-ephemeral-environment/pipeline-ephemeral-environment.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "pqc-policy.v1",
        "pqc",
        "pqc-policy/pqc-policy.v1.schema.json",
        "upstream-gap",
        "no",
    ),
    (
        "rotation-policy.v1",
        "rotation",
        "rotation-policy/rotation-policy.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "secret-scanner-bridge.v1",
        "secret_scanner",
        "secret-scanner-bridge/secret-scanner-bridge.v1.schema.json",
        "wired",
        "partial",
    ),
    (
        "slack-approval-gate.v1",
        "slack_gate",
        "slack-approval-gate/slack-approval-gate.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "spiffe-binding.v1",
        "spiffe",
        "spiffe-binding/spiffe-binding.v1.schema.json",
        "supported",
        "partial",
    ),
    (
        "workflow-gate.v1",
        "workflow_gate",
        "workflow-gate/workflow-gate.v1.schema.json",
        "supported",
        "yes",
    ),
)


def _lane_for_family(family_id: str) -> LaneType:
    if family_id in _UPSTREAM_GAP_FAMILIES:
        return "upstream_gap"
    if family_id in _PARTIAL_FAMILIES:
        return "partial"
    if family_id in _REST_ENV_FAMILIES:
        return "rest_env"
    if family_id in _SHIM_FAMILIES:
        return "shim"
    return "commander"


def _public_tier_for_family(family_id: str, schema_status: str, lane: LaneType) -> PublicTierType:
    if lane == "upstream_gap" or schema_status == "upstream-gap":
        return "upstream-gap"
    if family_id in _COMMANDER_STATIC_REFUSAL_FAMILIES or schema_status not in {
        "supported",
        "live-proven",
    }:
        return "preview"
    return "supported"


def _build_family_descriptors() -> Mapping[str, FamilyDescriptor]:
    out: dict[str, FamilyDescriptor] = {}
    for (
        family_id,
        dispatch_attr,
        schema_resource,
        schema_status,
        discover_mode,
    ) in _RAW_FAMILY_SPECS:
        lane = _lane_for_family(family_id)
        public_tier = _public_tier_for_family(family_id, schema_status, lane)
        commander_static_refusal = (
            lane == "upstream_gap" or family_id in _COMMANDER_STATIC_REFUSAL_FAMILIES
        )
        commander_ops = _VALIDATE_ONLY if commander_static_refusal else _ALL_OPS
        service_ops = _ALL_OPS if family_id in _SERVICE_SUPPORTED_FAMILIES else _VALIDATE_ONLY
        ops_map: Mapping[str, tuple[str, ...]] = MappingProxyType(
            {
                "mock": _ALL_OPS,
                "commander": commander_ops,
                "service": service_ops,
            }
        )
        refusal_reason: str | None = None
        refusal_next_action: str | None = None
        if lane == "upstream_gap":
            refusal_reason = (
                f"{family_id} is an upstream-gap declaration family with no live Commander "
                "lifecycle or readback API"
            )
            refusal_next_action = (
                "use --provider mock for offline validation, planning, and dry-run rehearsal"
            )
        elif family_id in _COMMANDER_STATIC_REFUSAL_FAMILIES:
            refusal_reason = (
                f"{family_id} native lifecycle/readback is unsupported on live providers"
            )
            refusal_next_action = (
                "use --provider mock for offline rehearsal; use keeper-ksm.v1 or "
                "pam-environment.v1 for supported live lifecycle management"
            )
        required_caps = _REQUIRED_SDK_BY_FAMILY.get(
            family_id,
            frozenset({"sdk_installed"}) if lane in {"commander", "partial"} else frozenset(),
        )
        out[family_id] = FamilyDescriptor(
            family_id=family_id,
            schema_resource=schema_resource,
            dispatch_attr=dispatch_attr,
            lane=lane,
            schema_status=schema_status,
            public_tier=public_tier,
            operations=ops_map,
            discover_mode=discover_mode,
            enforcement=family_id not in _NON_ENFORCEMENT_FAMILIES,
            commander_apply_wired=(lane == "commander"),
            required_sdk_capabilities=required_caps,
            min_commander_version=(18, 0, 0) if lane in {"commander", "partial"} else None,
            refusal_reason=refusal_reason,
            refusal_next_action=refusal_next_action,
            support_notes=_SUPPORT_NOTES_BY_FAMILY.get(family_id),
        )
    return MappingProxyType(out)


FAMILY_DESCRIPTORS: Mapping[str, FamilyDescriptor] = _build_family_descriptors()
DISPATCH_ATTR_TO_FAMILY: Mapping[str, str] = MappingProxyType(
    {desc.dispatch_attr: desc.family_id for desc in FAMILY_DESCRIPTORS.values()}
)
FAMILY_TO_DISPATCH_ATTR: Mapping[str, str] = MappingProxyType(
    {desc.family_id: desc.dispatch_attr for desc in FAMILY_DESCRIPTORS.values()}
)


def get_family_descriptor(family_id: str) -> FamilyDescriptor | None:
    """Return canonical :class:`FamilyDescriptor` for *family_id*, or ``None``."""
    return FAMILY_DESCRIPTORS.get(family_id)


def list_family_descriptors() -> tuple[FamilyDescriptor, ...]:
    """Return all 58 canonical family descriptors in deterministic sorted order."""
    return tuple(FAMILY_DESCRIPTORS[fid] for fid in sorted(FAMILY_DESCRIPTORS))


def family_lane_counts() -> dict[str, int]:
    """Return canonical summary counts across the 58 registered manifest families."""
    counts = {
        "total": len(FAMILY_DESCRIPTORS),
        "commander": 0,
        "partial": 0,
        "rest_env": 0,
        "shim": 0,
        "upstream_gap": 0,
    }
    for desc in FAMILY_DESCRIPTORS.values():
        counts[desc.lane] += 1
    return counts


def evaluate_static_family_support(
    provider: str,
    family_id: str,
    operation: str,
) -> CapabilityDecision:
    """Evaluate static provider/family/operation support without importing Commander."""
    if provider not in KNOWN_PROVIDERS:
        return CapabilityDecision(
            supported=False,
            reason=f"unknown provider {provider!r}",
            next_action="use --provider mock, --provider commander, or --provider service",
        )
    if operation not in KNOWN_OPERATIONS:
        return CapabilityDecision(
            supported=False,
            reason=f"unknown operation {operation!r}",
            next_action="use validate, plan, diff, or apply",
        )
    desc = get_family_descriptor(family_id)
    if desc is None:
        return CapabilityDecision(
            supported=False,
            reason=f"unknown manifest family {family_id!r}",
            next_action="use a registered schema family from SCHEMA_RESOURCE_BY_FAMILY",
        )
    if desc.schema_version != CAPABILITY_SCHEMA_VERSION:
        return CapabilityDecision(
            supported=False,
            reason=(
                f"unsupported family descriptor schema_version {desc.schema_version!r} "
                f"for {family_id!r} (expected {CAPABILITY_SCHEMA_VERSION})"
            ),
            next_action="use FamilyDescriptor with schema_version == 1",
        )
    if desc.supports_operation(provider, operation):
        return CapabilityDecision(supported=True)
    if provider == "service" and desc.supports_operation("commander", operation):
        return CapabilityDecision(
            supported=False,
            reason=(
                f"provider 'service' does not support {operation} for manifest family {family_id!r}"
            ),
            next_action=(
                f"use --provider commander for live {family_id} operations or "
                "--provider mock for offline rehearsal"
            ),
        )
    reason = desc.refusal_reason or (
        f"provider {provider!r} does not support {operation} for manifest family {family_id!r}"
    )
    next_action = desc.refusal_next_action or (
        "use --provider mock for offline validation, planning, and dry-run rehearsal"
    )
    return CapabilityDecision(supported=False, reason=reason, next_action=next_action)


def require_static_family_support(
    provider: str,
    family_id: str,
    operation: str,
) -> None:
    """Raise :class:`CapabilityError` when static preflight forbids *operation*."""
    decision = evaluate_static_family_support(provider, family_id, operation)
    if not decision.supported:
        raise CapabilityError(
            reason=decision.reason or f"{family_id} is unsupported on provider {provider!r}",
            next_action=decision.next_action,
        )
