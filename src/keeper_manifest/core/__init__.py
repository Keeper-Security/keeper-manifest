"""Keeper Manifest - pure shared core.

:public: Core API re-export surface. Names in ``__all__`` are stable for
same-major releases; individual deprecations are listed in
``docs/api/stability.md``.

Zero I/O. No subprocess. No Commander. Safe to import from any caller
(CLI, Commander adapter, tests, Terraform provider, etc.).

Stable public surface:
    - load_manifest, load_declarative_manifest, dump_manifest (core.manifest)
    - validate_manifest (core.schema)
    - Manifest models (core.models)
    - VaultManifestV1, load_vault_manifest (core.vault_models) - keeper-vault.v1 slice 1
    - build_vault_graph, vault_record_apply_order (core.vault_graph) - vault PR-V2
    - compute_vault_diff (core.vault_diff) - vault PR-V3
    - SharingManifestV1, load_sharing_manifest (core.sharing_models) - sharing typed slice
    - build_sharing_graph, sharing_apply_order (core.sharing_graph) - sharing dependency graph
    - compute_sharing_diff (core.sharing_diff) - sharing folders diff slice
    - MspManifestV1, load_msp_manifest (core.msp_models) - MSP slice 1
    - build_msp_graph, msp_apply_order (core.msp_graph) - MSP slice 1
    - compute_msp_diff (core.msp_diff) - MSP slice 1
    - IdentityManifestV1, load_identity_manifest, compute_identity_diff
      (core.models_integrations_identity / core.integrations_identity_diff) - W14 offline
    - PamExtendedManifestV1, load_pam_extended_manifest, compute_pam_extended_diff
      (core.models_pam_extended / core.pam_extended_diff) - W17 offline
    - TerraformIntegrationManifestV1, load_terraform_manifest
      (core.models_terraform) - Terraform integration boundary metadata
    - K8sEsoManifestV1, load_k8s_eso_manifest
      (core.models_k8s_eso) - Kubernetes ESO integration boundary metadata
    - SiemManifestV1, load_siem_manifest, compute_siem_diff
      (core.models_siem / core.siem_diff) - SIEM event streaming metadata
    - Workflow / privileged-access / tunnel / SaaS rotation typed scaffolds
      (core.models_workflow, core.models_privileged_access, core.models_tunnel,
      core.models_saas_rotation) - Commander 18.0.0 public-eligible families
    - build_graph, execution_order (core.graph)
    - compute_diff, Change (core.diff)
    - build_plan, Plan (core.planner)
    - Provider, MetadataStore, Renderer (core.interfaces)
    - ManifestError taxonomy (core.errors)
    - encode_marker, decode_marker, MARKER_FIELD_LABEL (core.metadata)
    - redact (core.redact)
    - to_pam_import_json, from_pam_import_json (core.normalize)
"""

from keeper_manifest.core.apply_state import (
    KNOWN_REF_PREFIXES,
    ApplyStateRegistry,
    DurableContextIdentity,
)
from keeper_manifest.core.checkpoint import ApplyRunSession, RunJournal
from keeper_manifest.core.diff import Change, ChangeKind, compute_diff
from keeper_manifest.core.errors import (
    CapabilityError,
    CollisionError,
    DeleteUnsupportedError,
    ManifestError,
    OwnershipError,
    RefError,
    SchemaError,
    UnsupportedFamilyError,
)
from keeper_manifest.core.graph import build_graph, execution_order

try:
    from keeper_manifest.core.integrations_identity_diff import compute_identity_diff
except ImportError:
    compute_identity_diff = None  # type: ignore[assignment]
from keeper_manifest.core.interfaces import (
    ContextIdentity,
    MetadataStore,
    ObservationStatus,
    ObservedSnapshot,
    Provider,
    RecoveryObservation,
    Renderer,
    SessionReadiness,
    VerificationState,
    VerifiedOutcome,
)
from keeper_manifest.core.manifest import (
    dump_manifest,
    load_and_merge_manifests,
    load_declarative_manifest,
    load_manifest,
    read_manifest_document,
)

try:
    from keeper_manifest.core.manifest import load_pqc_manifest, load_spiffe_manifest
except ImportError:
    load_pqc_manifest = None  # type: ignore[assignment]
    load_spiffe_manifest = None  # type: ignore[assignment]
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, decode_marker, encode_marker
from keeper_manifest.core.models import (
    AalBinding,
    DatabaseTunnelSettings,
    DpopBinding,
    DriftPolicy,
    Gateway,
    LoginRecord,
    Manifest,
    MtlsBinding,
    NistIdentityBinding,
    PamConfiguration,
    PamConfigurationReference,
    PamDatabase,
    PamDirectory,
    PamMachine,
    PamRemoteBrowser,
    PamUser,
    Project,
    RotationWhenPolicy,
    SharedFolderBlock,
    SharedFoldersBlock,
)
from keeper_manifest.core.models_apply_envelope import (
    APPLY_ENVELOPE_FAMILY,
    ApplyEnvelopeManifestV1,
    load_apply_envelope_manifest,
)

try:
    from keeper_manifest.core.models_integrations_identity import (
        IDENTITY_FAMILY,
        IdentityDomain,
        IdentityManifestV1,
        IdentityOutboundEmail,
        IdentityScimProvisioning,
        IdentitySsoProvider,
        load_identity_manifest,
    )
except ImportError:
    IDENTITY_FAMILY = "keeper-integrations-identity.v1"  # type: ignore[assignment]

    class IdentityManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    IdentityDomain = IdentityOutboundEmail = IdentityScimProvisioning = IdentitySsoProvider = None  # type: ignore[assignment,misc]
    load_identity_manifest = None  # type: ignore[assignment]
try:
    from keeper_manifest.core.models_k8s_eso import (
        K8S_ESO_FAMILY,
        EsoStore,
        ExternalSecret,
        ExternalSecretData,
        K8sEsoManifestV1,
        load_k8s_eso_manifest,
    )
except ImportError:
    K8S_ESO_FAMILY = "keeper-k8s-eso.v1"  # type: ignore[assignment]

    class K8sEsoManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    EsoStore = ExternalSecret = ExternalSecretData = None  # type: ignore[assignment,misc]
    load_k8s_eso_manifest = None  # type: ignore[assignment]

try:
    from keeper_manifest.core.models_pam_extended import (  # stripped in public build
        PAM_EXTENDED_FAMILY,
        PamExtendedDiscoveryRule,
        PamExtendedGatewayConfig,
        PamExtendedManifest,
        PamExtendedManifestV1,
        PamExtendedResource,
        PamExtendedRotationSchedule,
        PamExtendedServiceMapping,
        load_pam_extended_manifest,
    )
except ImportError:
    pass
try:
    from keeper_manifest.core.models_policy import (
        POLICY_FAMILY,
        PolicyManifestV1,
        compute_policy_diff,
        load_policy_manifest,
        policy_apply_order,
    )
except ImportError:
    POLICY_FAMILY = "keeper-policy.v1"  # type: ignore[assignment]

    class PolicyManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    compute_policy_diff = load_policy_manifest = policy_apply_order = None  # type: ignore[assignment]
try:
    from keeper_manifest.core.models_pqc import (
        PqcAlgorithm,
        PqcComplianceFramework,
        PqcMigrationStatus,
        PqcPolicyManifestV1,
        PqcResourceRequirement,
    )
except ImportError:

    class PqcPolicyManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    PqcAlgorithm = PqcComplianceFramework = PqcMigrationStatus = PqcResourceRequirement = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_privileged_access import (
        PRIVILEGED_ACCESS_FAMILY,
        PrivilegedAccessManifestV1,
        PrivilegedGroup,
        PrivilegedGroupMembership,
        PrivilegedUser,
        load_privileged_access_manifest,
    )
except ImportError:
    PRIVILEGED_ACCESS_FAMILY = "keeper-privileged-access.v1"  # type: ignore[assignment]

    class PrivilegedAccessManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    PrivilegedGroup = PrivilegedGroupMembership = PrivilegedUser = (  # type: ignore[assignment,misc]
        load_privileged_access_manifest
    ) = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_saas_rotation import (
        SAAS_ROTATION_FAMILY,
        SaaSRotationBinding,
        SaaSRotationConfig,
        SaaSRotationManifestV1,
        load_saas_rotation_manifest,
    )
except ImportError:
    SAAS_ROTATION_FAMILY = "keeper-saas-rotation.v1"  # type: ignore[assignment]

    class SaaSRotationManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    SaaSRotationBinding = SaaSRotationConfig = load_saas_rotation_manifest = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_secrets_sync import (
        SECRETS_SYNC_FAMILY,
        SecretsSyncConfig,
        SecretsSyncManifestV1,
        load_secrets_sync_manifest,
    )
except ImportError:
    SECRETS_SYNC_FAMILY = "keeper-secrets-sync.v1"  # type: ignore[assignment]

    class SecretsSyncManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    SecretsSyncConfig = load_secrets_sync_manifest = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_email import (
        EMAIL_FAMILY,
        OutboundEmailConfig,
        OutboundEmailManifestV1,
        load_email_manifest,
    )
except ImportError:
    EMAIL_FAMILY = "keeper-email.v1"  # type: ignore[assignment]

    class OutboundEmailManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    OutboundEmailConfig = load_email_manifest = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_siem import (
        SIEM_FAMILY,
        SiemFilter,
        SiemManifestV1,
        SiemRoute,
        SiemSink,
        load_siem_manifest,
    )
except ImportError:
    SIEM_FAMILY = "keeper-siem.v1"  # type: ignore[assignment]

    class SiemManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    SiemFilter = SiemRoute = SiemSink = load_siem_manifest = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_spiffe import (
        SpiffeBindingManifestV1,
        SpiffeIdentityRule,
        SpiffeMatchMode,
        SpiffeResourceBinding,
    )
except ImportError:

    class SpiffeBindingManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    SpiffeIdentityRule = SpiffeMatchMode = SpiffeResourceBinding = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_terraform import (
        TERRAFORM_FAMILY,
        TerraformIntegrationManifestV1,
        TerraformResourceMapping,
        load_terraform_manifest,
    )
except ImportError:
    TERRAFORM_FAMILY = "keeper-terraform.v1"  # type: ignore[assignment]

    class TerraformIntegrationManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    TerraformResourceMapping = load_terraform_manifest = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_tunnel import (
        TUNNEL_FAMILY,
        TunnelConfig,
        TunnelGatewayBinding,
        TunnelHostMapping,
        TunnelManifestV1,
        load_tunnel_manifest,
    )
except ImportError:
    TUNNEL_FAMILY = "keeper-tunnel.v1"  # type: ignore[assignment]

    class TunnelManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    TunnelConfig = TunnelGatewayBinding = TunnelHostMapping = load_tunnel_manifest = None  # type: ignore[assignment,misc]
try:
    from keeper_manifest.core.models_workflow import (
        WORKFLOW_FAMILY,
        WorkflowApprover,
        WorkflowConfig,
        WorkflowManifestV1,
        WorkflowRequest,
        WorkflowState,
        load_workflow_manifest,
    )
except ImportError:
    WORKFLOW_FAMILY = "keeper-workflow.v1"  # type: ignore[assignment]

    class WorkflowManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""

    WorkflowApprover = WorkflowConfig = WorkflowRequest = WorkflowState = load_workflow_manifest = (  # type: ignore[assignment,misc]
        None  # type: ignore[assignment,misc]
    )
from keeper_manifest.core.msp_diff import compute_msp_diff
from keeper_manifest.core.msp_graph import build_msp_graph, msp_apply_order
from keeper_manifest.core.msp_models import (
    MSP_FAMILY,
    Addon,
    ManagedCompany,
    MspManifestV1,
    load_msp_manifest,
)
from keeper_manifest.core.normalize import from_pam_import_json, to_pam_import_json

try:
    from keeper_manifest.core.spiffe_runtime import (
        SpiffeRuntime,
        SpiffeRuntimeError,
        SpiffeVerifyResult,
    )
except ImportError:

    class SpiffeRuntime:  # type: ignore[no-redef]
        """Stub: shelved."""

    class SpiffeRuntimeError(Exception):  # type: ignore[no-redef]
        """Stub: shelved."""

        message = ""
        next_action = None

    SpiffeVerifyResult = None  # type: ignore[assignment,misc]

try:
    from keeper_manifest.core.pam_extended_diff import (
        compute_pam_extended_diff,  # stripped in public build
    )
except ImportError:
    compute_pam_extended_diff = None  # type: ignore[assignment]
try:
    from keeper_manifest.core.ir_adapters import (  # noqa: F401
        AsyncRotationStub,  # noqa: F401
        BuildVsRuntimeClass,  # noqa: F401
        SiemReconcileResult,  # noqa: F401
        classify_secret,  # noqa: F401
        reconcile_siem_manifest,  # noqa: F401
        schedule_rotation,  # noqa: F401
    )
except ImportError:
    AsyncRotationStub = BuildVsRuntimeClass = SiemReconcileResult = None  # type: ignore[assignment,misc]
    classify_secret = reconcile_siem_manifest = schedule_rotation = None  # type: ignore[assignment]
from keeper_manifest.core.planner import Plan, PreparedPlan, PreparedStep, build_plan
from keeper_manifest.core.redact import redact
from keeper_manifest.core.safe_text import safe_rich_text, safe_text, safe_value

try:
    from keeper_manifest.core.refusal import DEFAULT_PREDICATES, RefusalRunner, RefusalViolation
except ImportError:
    DEFAULT_PREDICATES = ()  # type: ignore[assignment]

    class RefusalRunner:  # type: ignore[no-redef]
        """Stub: shelved."""

    class RefusalViolation(Exception):  # type: ignore[no-redef]
        """Stub: shelved."""


from keeper_manifest.core.schema import (
    PAM_FAMILY,
    SHARING_FAMILY,
    load_schema,
    load_schema_for_family,
    packaged_schema_families,
    resolve_manifest_family,
    validate_manifest,
    warmup_schema_validators,
)
from keeper_manifest.core.sharing_diff import compute_sharing_diff
from keeper_manifest.core.sharing_graph import build_sharing_graph, sharing_apply_order
from keeper_manifest.core.sharing_models import SHARING_FAMILY as SHARING_MANIFEST_FAMILY
from keeper_manifest.core.sharing_models import (
    FolderGranteePermissions,
    Grantee,
    RecordPermissions,
    SharingFolder,
    SharingManifestV1,
    SharingRecordShare,
    SharingSharedFolder,
    SharingShareFolder,
    load_sharing_manifest,
)

try:
    from keeper_manifest.core.siem_diff import compute_siem_diff
except ImportError:
    compute_siem_diff = None  # type: ignore[assignment]
from keeper_manifest.core.vault_diff import compute_vault_diff
from keeper_manifest.core.vault_graph import build_vault_graph, vault_record_apply_order
from keeper_manifest.core.vault_models import VAULT_FAMILY as VAULT_MANIFEST_FAMILY
from keeper_manifest.core.vault_models import (
    VaultManifestV1,
    VaultRecord,
    load_vault_manifest,
)

__all__ = [
    "APPLY_ENVELOPE_FAMILY",
    "DEFAULT_PREDICATES",
    "EMAIL_FAMILY",
    "IDENTITY_FAMILY",
    "K8S_ESO_FAMILY",
    "KNOWN_REF_PREFIXES",
    "MARKER_FIELD_LABEL",
    "MSP_FAMILY",
    "PAM_EXTENDED_FAMILY",
    "PAM_FAMILY",
    "POLICY_FAMILY",
    "PRIVILEGED_ACCESS_FAMILY",
    "SAAS_ROTATION_FAMILY",
    "SECRETS_SYNC_FAMILY",
    "SHARING_FAMILY",
    "SHARING_MANIFEST_FAMILY",
    "SIEM_FAMILY",
    "TERRAFORM_FAMILY",
    "TUNNEL_FAMILY",
    "VAULT_MANIFEST_FAMILY",
    "WORKFLOW_FAMILY",
    "AalBinding",
    "Addon",
    "ApplyEnvelopeManifestV1",
    "ApplyStateRegistry",
    "DurableContextIdentity",
    "ApplyRunSession",
    "RunJournal",
    "RecoveryObservation",
    "CapabilityError",
    "Change",
    "ChangeKind",
    "CollisionError",
    "ContextIdentity",
    "DatabaseTunnelSettings",
    "DeleteUnsupportedError",
    "DpopBinding",
    "DriftPolicy",
    "EsoStore",
    "ExternalSecret",
    "ExternalSecretData",
    "FolderGranteePermissions",
    "Gateway",
    "Grantee",
    "IdentityDomain",
    "IdentityManifestV1",
    "IdentityOutboundEmail",
    "IdentityScimProvisioning",
    "IdentitySsoProvider",
    "K8sEsoManifestV1",
    "LoginRecord",
    "ManagedCompany",
    "Manifest",
    "ManifestError",
    "MetadataStore",
    "MspManifestV1",
    "MtlsBinding",
    "NistIdentityBinding",
    "ObservationStatus",
    "ObservedSnapshot",
    "OutboundEmailConfig",
    "OutboundEmailManifestV1",
    "OwnershipError",
    "PamConfiguration",
    "PamConfigurationReference",
    "PamDatabase",
    "PamDirectory",
    "PamExtendedDiscoveryRule",
    "PamExtendedGatewayConfig",
    "PamExtendedManifest",
    "PamExtendedManifestV1",
    "PamExtendedResource",
    "PamExtendedRotationSchedule",
    "PamExtendedServiceMapping",
    "PamMachine",
    "PamRemoteBrowser",
    "PamUser",
    "Plan",
    "PreparedPlan",
    "PreparedStep",
    "VerificationState",
    "VerifiedOutcome",
    "PolicyManifestV1",
    "PqcAlgorithm",
    "PqcComplianceFramework",
    "PqcMigrationStatus",
    "PqcPolicyManifestV1",
    "PqcResourceRequirement",
    "PrivilegedAccessManifestV1",
    "PrivilegedGroup",
    "PrivilegedGroupMembership",
    "PrivilegedUser",
    "Project",
    "Provider",
    "RecordPermissions",
    "RefError",
    "RefusalRunner",
    "RefusalViolation",
    "Renderer",
    "RotationWhenPolicy",
    "SaaSRotationBinding",
    "SaaSRotationConfig",
    "SaaSRotationManifestV1",
    "SchemaError",
    "SecretsSyncConfig",
    "SecretsSyncManifestV1",
    "SessionReadiness",
    "SharedFolderBlock",
    "SharedFoldersBlock",
    "SharingFolder",
    "SharingManifestV1",
    "SharingRecordShare",
    "SharingShareFolder",
    "SharingSharedFolder",
    "SiemFilter",
    "SiemManifestV1",
    "SiemRoute",
    "SiemSink",
    "SpiffeBindingManifestV1",
    "SpiffeIdentityRule",
    "SpiffeMatchMode",
    "SpiffeResourceBinding",
    "SpiffeRuntime",
    "SpiffeRuntimeError",
    "SpiffeVerifyResult",
    "TerraformIntegrationManifestV1",
    "TerraformResourceMapping",
    "TunnelConfig",
    "TunnelGatewayBinding",
    "TunnelHostMapping",
    "TunnelManifestV1",
    "UnsupportedFamilyError",
    "VaultManifestV1",
    "VaultRecord",
    "WorkflowApprover",
    "WorkflowConfig",
    "WorkflowManifestV1",
    "WorkflowRequest",
    "WorkflowState",
    "build_graph",
    "build_msp_graph",
    "build_plan",
    "build_sharing_graph",
    "build_vault_graph",
    "compute_diff",
    "compute_identity_diff",
    "compute_msp_diff",
    "compute_pam_extended_diff",
    "compute_policy_diff",
    "compute_sharing_diff",
    "compute_siem_diff",
    "compute_vault_diff",
    "decode_marker",
    "dump_manifest",
    "encode_marker",
    "execution_order",
    "from_pam_import_json",
    "load_and_merge_manifests",
    "load_apply_envelope_manifest",
    "load_declarative_manifest",
    "load_email_manifest",
    "load_identity_manifest",
    "load_k8s_eso_manifest",
    "load_manifest",
    "load_msp_manifest",
    "load_pam_extended_manifest",
    "load_policy_manifest",
    "load_pqc_manifest",
    "load_privileged_access_manifest",
    "load_saas_rotation_manifest",
    "load_schema",
    "load_schema_for_family",
    "load_secrets_sync_manifest",
    "load_sharing_manifest",
    "load_siem_manifest",
    "load_spiffe_manifest",
    "load_terraform_manifest",
    "load_tunnel_manifest",
    "load_vault_manifest",
    "load_workflow_manifest",
    "msp_apply_order",
    "packaged_schema_families",
    "policy_apply_order",
    "read_manifest_document",
    "redact",
    "resolve_manifest_family",
    "safe_rich_text",
    "safe_text",
    "safe_value",
    "sharing_apply_order",
    "to_pam_import_json",
    "validate_manifest",
    "vault_record_apply_order",
    "warmup_schema_validators",
]
