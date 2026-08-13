"""Integrations domain: email, events, identity, ITSM gates, MCP server bindings,
MCP allowlist, SIEM, and Slack approval gates."""

from keeper_manifest.core.domains.integrations.email_diff import (
    compute_email_diff,
)
from keeper_manifest.core.domains.integrations.integrations_events_diff import (
    compute_events_diff,
)
from keeper_manifest.core.domains.integrations.integrations_identity_diff import (
    compute_identity_diff,
)
from keeper_manifest.core.domains.integrations.itsm_gate_diff import (
    compute_itsm_gate_diff,
)
from keeper_manifest.core.domains.integrations.mcp_allowlist_diff import (
    compute_mcp_allowlist_diff,
)
from keeper_manifest.core.domains.integrations.models_email import (
    EMAIL_FAMILY,
    EmailProvider,
    NonEmptyString,
    OutboundEmailConfig,
    OutboundEmailManifestV1,
    UidRef,
    VaultRecordRef,
    load_email_manifest,
)
from keeper_manifest.core.domains.integrations.models_integrations_events import (
    EVENTS_FAMILY,
    ApiKeyExpires,
    CertErrors,
    EmailString,
    EventsApiKey,
    EventsAuditAlert,
    EventsAutomationRule,
    EventsEventRoute,
    EventsManifestV1,
    IntegrationEventRouteV1,
    Severity,
    load_events_manifest,
)
from keeper_manifest.core.domains.integrations.models_integrations_identity import (
    IDENTITY_FAMILY,
    DomainName,
    IdentityAutomator,
    IdentityDomain,
    IdentityManifestV1,
    IdentityOutboundEmail,
    IdentityScimProvisioning,
    IdentitySsoProvider,
    RecordRef,
    RoleRef,
    load_identity_manifest,
)
from keeper_manifest.core.domains.integrations.models_itsm_gate import (
    ItsmApprovalGate,
    ItsmApprovalGateManifestV1,
    ItsmApprovalState,
    ItsmChangeCategory,
    ItsmGatePolicy,
    ItsmPlatform,
)
from keeper_manifest.core.domains.integrations.models_mcp import (
    McpCredentialSlot,
    McpSecretsBindingManifestV1,
    McpSecretSource,
    McpServerBinding,
    McpServerCredential,
)
from keeper_manifest.core.domains.integrations.models_mcp_allowlist import (
    MCP_ALLOWLIST_FAMILY,
    McpAllowlistManifest,
    McpServerEntry,
    load_mcp_allowlist_manifest,
)
from keeper_manifest.core.domains.integrations.models_siem import (
    SIEM_FAMILY,
    SiemAlertRule,
    SiemCertErrors,
    SiemFilter,
    SiemManifestV1,
    SiemRecipient,
    SiemRecipientType,
    SiemRoute,
    SiemSeverity,
    SiemSink,
    SiemSinkType,
    load_siem_manifest,
)
from keeper_manifest.core.domains.integrations.models_slack_gate import (
    SlackApprovalGate,
    SlackApprovalGateManifestV1,
    SlackApprovalMode,
    SlackApprover,
    SlackEscalationAction,
)
from keeper_manifest.core.domains.integrations.siem_diff import (
    compute_siem_diff,
)
from keeper_manifest.core.domains.integrations.slack_gate_diff import (
    compute_slack_gate_diff,
)

__all__ = [
    # models_email
    "EMAIL_FAMILY",
    "UidRef",
    "NonEmptyString",
    "VaultRecordRef",
    "EmailProvider",
    "OutboundEmailConfig",
    "OutboundEmailManifestV1",
    "load_email_manifest",
    # email_diff
    "compute_email_diff",
    # models_integrations_events
    "EVENTS_FAMILY",
    "EmailString",
    "Severity",
    "CertErrors",
    "ApiKeyExpires",
    "EventsAutomationRule",
    "EventsAuditAlert",
    "EventsApiKey",
    "IntegrationEventRouteV1",
    "EventsManifestV1",
    "EventsEventRoute",
    "load_events_manifest",
    # integrations_events_diff
    "compute_events_diff",
    # models_integrations_identity
    "IDENTITY_FAMILY",
    "RecordRef",
    "RoleRef",
    "DomainName",
    "IdentityDomain",
    "IdentityScimProvisioning",
    "IdentityAutomator",
    "IdentitySsoProvider",
    "IdentityOutboundEmail",
    "IdentityManifestV1",
    "load_identity_manifest",
    # integrations_identity_diff
    "compute_identity_diff",
    # models_itsm_gate
    "ItsmPlatform",
    "ItsmApprovalState",
    "ItsmChangeCategory",
    "ItsmGatePolicy",
    "ItsmApprovalGate",
    "ItsmApprovalGateManifestV1",
    # itsm_gate_diff
    "compute_itsm_gate_diff",
    # models_mcp
    "McpCredentialSlot",
    "McpSecretSource",
    "McpServerCredential",
    "McpServerBinding",
    "McpSecretsBindingManifestV1",
    # models_mcp_allowlist
    "MCP_ALLOWLIST_FAMILY",
    "McpServerEntry",
    "McpAllowlistManifest",
    "load_mcp_allowlist_manifest",
    # mcp_allowlist_diff
    "compute_mcp_allowlist_diff",
    # models_siem
    "SIEM_FAMILY",
    "SiemSinkType",
    "SiemSeverity",
    "SiemRecipientType",
    "SiemCertErrors",
    "SiemFilter",
    "SiemSink",
    "SiemRoute",
    "SiemRecipient",
    "SiemAlertRule",
    "SiemManifestV1",
    "load_siem_manifest",
    # siem_diff
    "compute_siem_diff",
    # models_slack_gate
    "SlackApprovalMode",
    "SlackEscalationAction",
    "SlackApprover",
    "SlackApprovalGate",
    "SlackApprovalGateManifestV1",
    # slack_gate_diff
    "compute_slack_gate_diff",
]
