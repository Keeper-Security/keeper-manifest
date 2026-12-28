"""Keeper Manifest - pure shared core.

:public: Core API re-export surface. Names in ``__all__`` are stable for
same-major releases; individual deprecations are listed in
``docs/api/stability.md``.

Zero I/O. No subprocess. No Commander. Safe to import from any caller
(CLI, Commander adapter, tests, Terraform provider, etc.).

Exports are resolved lazily via PEP 562 ``__getattr__`` so importing
``keeper_manifest.core`` (or any submodule under it) does not eagerly load
all model, graph, diff, and runtime modules.
"""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.machinery
import sys
from typing import Any


def _stub_class(name: str, base: type = object, attrs: dict[str, Any] | None = None) -> type:
    namespace: dict[str, Any] = {"__doc__": "Stub: shelved."}
    if attrs:
        namespace.update(attrs)
    return type(name, (base,), namespace)


# Map exported symbol name -> (module_path, attr_name, optional)
# optional=True preserves legacy ``try/except ImportError`` fallback semantics.
_LAZY_EXPORTS: dict[str, tuple[str, str, bool]] = {
    # apply_state
    "KNOWN_REF_PREFIXES": ("keeper_manifest.core.apply_state", "KNOWN_REF_PREFIXES", False),
    "ApplyStateRegistry": ("keeper_manifest.core.apply_state", "ApplyStateRegistry", False),
    "DurableContextIdentity": (
        "keeper_manifest.core.apply_state",
        "DurableContextIdentity",
        False,
    ),
    # checkpoint
    "ApplyRunSession": ("keeper_manifest.core.checkpoint", "ApplyRunSession", False),
    "RunJournal": ("keeper_manifest.core.checkpoint", "RunJournal", False),
    # diff
    "Change": ("keeper_manifest.core.diff", "Change", False),
    "ChangeKind": ("keeper_manifest.core.diff", "ChangeKind", False),
    "compute_diff": ("keeper_manifest.core.diff", "compute_diff", False),
    # errors
    "CapabilityError": ("keeper_manifest.core.errors", "CapabilityError", False),
    "CollisionError": ("keeper_manifest.core.errors", "CollisionError", False),
    "DeleteUnsupportedError": ("keeper_manifest.core.errors", "DeleteUnsupportedError", False),
    "ManifestError": ("keeper_manifest.core.errors", "ManifestError", False),
    "OwnershipError": ("keeper_manifest.core.errors", "OwnershipError", False),
    "RefError": ("keeper_manifest.core.errors", "RefError", False),
    "SchemaError": ("keeper_manifest.core.errors", "SchemaError", False),
    "UnsupportedFamilyError": ("keeper_manifest.core.errors", "UnsupportedFamilyError", False),
    # graph
    "build_graph": ("keeper_manifest.core.graph", "build_graph", False),
    "execution_order": ("keeper_manifest.core.graph", "execution_order", False),
    # integrations_identity_diff (optional)
    "compute_identity_diff": (
        "keeper_manifest.core.integrations_identity_diff",
        "compute_identity_diff",
        True,
    ),
    # interfaces
    "ContextIdentity": ("keeper_manifest.core.interfaces", "ContextIdentity", False),
    "MetadataStore": ("keeper_manifest.core.interfaces", "MetadataStore", False),
    "ObservationStatus": ("keeper_manifest.core.interfaces", "ObservationStatus", False),
    "ObservedSnapshot": ("keeper_manifest.core.interfaces", "ObservedSnapshot", False),
    "Provider": ("keeper_manifest.core.interfaces", "Provider", False),
    "RecoveryObservation": ("keeper_manifest.core.interfaces", "RecoveryObservation", False),
    "Renderer": ("keeper_manifest.core.interfaces", "Renderer", False),
    "SessionReadiness": ("keeper_manifest.core.interfaces", "SessionReadiness", False),
    "TrashObservation": ("keeper_manifest.core.interfaces", "TrashObservation", False),
    "VerificationState": ("keeper_manifest.core.interfaces", "VerificationState", False),
    "VerifiedOutcome": ("keeper_manifest.core.interfaces", "VerifiedOutcome", False),
    # ir_adapters (optional; not in __all__)
    "BuildVsRuntimeClass": ("keeper_manifest.core.ir_adapters", "BuildVsRuntimeClass", True),
    "SiemReconcileResult": ("keeper_manifest.core.ir_adapters", "SiemReconcileResult", True),
    "classify_secret": ("keeper_manifest.core.ir_adapters", "classify_secret", True),
    "reconcile_siem_manifest": (
        "keeper_manifest.core.ir_adapters",
        "reconcile_siem_manifest",
        True,
    ),
    # manifest
    "dump_manifest": ("keeper_manifest.core.manifest", "dump_manifest", False),
    "load_and_merge_manifests": (
        "keeper_manifest.core.manifest",
        "load_and_merge_manifests",
        False,
    ),
    "load_declarative_manifest": (
        "keeper_manifest.core.manifest",
        "load_declarative_manifest",
        False,
    ),
    "load_manifest": ("keeper_manifest.core.manifest", "load_manifest", False),
    "read_manifest_document": ("keeper_manifest.core.manifest", "read_manifest_document", False),
    "load_pqc_manifest": ("keeper_manifest.core.manifest", "load_pqc_manifest", True),
    "load_spiffe_manifest": ("keeper_manifest.core.manifest", "load_spiffe_manifest", True),
    # metadata
    "MARKER_FIELD_LABEL": ("keeper_manifest.core.metadata", "MARKER_FIELD_LABEL", False),
    "decode_marker": ("keeper_manifest.core.metadata", "decode_marker", False),
    "encode_marker": ("keeper_manifest.core.metadata", "encode_marker", False),
    # models
    "AalBinding": ("keeper_manifest.core.models", "AalBinding", False),
    "DatabaseTunnelSettings": ("keeper_manifest.core.models", "DatabaseTunnelSettings", False),
    "DpopBinding": ("keeper_manifest.core.models", "DpopBinding", False),
    "DriftPolicy": ("keeper_manifest.core.models", "DriftPolicy", False),
    "Gateway": ("keeper_manifest.core.models", "Gateway", False),
    "LoginRecord": ("keeper_manifest.core.models", "LoginRecord", False),
    "Manifest": ("keeper_manifest.core.models", "Manifest", False),
    "MtlsBinding": ("keeper_manifest.core.models", "MtlsBinding", False),
    "NistIdentityBinding": ("keeper_manifest.core.models", "NistIdentityBinding", False),
    "PamConfiguration": ("keeper_manifest.core.models", "PamConfiguration", False),
    "PamConfigurationReference": (
        "keeper_manifest.core.models",
        "PamConfigurationReference",
        False,
    ),
    "PamDatabase": ("keeper_manifest.core.models", "PamDatabase", False),
    "PamDirectory": ("keeper_manifest.core.models", "PamDirectory", False),
    "PamMachine": ("keeper_manifest.core.models", "PamMachine", False),
    "PamRemoteBrowser": ("keeper_manifest.core.models", "PamRemoteBrowser", False),
    "PamUser": ("keeper_manifest.core.models", "PamUser", False),
    "Project": ("keeper_manifest.core.models", "Project", False),
    "RotationWhenPolicy": ("keeper_manifest.core.models", "RotationWhenPolicy", False),
    "SharedFolderBlock": ("keeper_manifest.core.models", "SharedFolderBlock", False),
    "SharedFoldersBlock": ("keeper_manifest.core.models", "SharedFoldersBlock", False),
    # models_apply_envelope
    "APPLY_ENVELOPE_FAMILY": (
        "keeper_manifest.core.models_apply_envelope",
        "APPLY_ENVELOPE_FAMILY",
        False,
    ),
    "ApplyEnvelopeManifestV1": (
        "keeper_manifest.core.models_apply_envelope",
        "ApplyEnvelopeManifestV1",
        False,
    ),
    "load_apply_envelope_manifest": (
        "keeper_manifest.core.models_apply_envelope",
        "load_apply_envelope_manifest",
        False,
    ),
    # models_email (optional)
    "EMAIL_FAMILY": ("keeper_manifest.core.models_email", "EMAIL_FAMILY", True),
    "OutboundEmailConfig": ("keeper_manifest.core.models_email", "OutboundEmailConfig", True),
    "OutboundEmailManifestV1": (
        "keeper_manifest.core.models_email",
        "OutboundEmailManifestV1",
        True,
    ),
    "load_email_manifest": ("keeper_manifest.core.models_email", "load_email_manifest", True),
    # models_integrations_identity (optional)
    "IDENTITY_FAMILY": (
        "keeper_manifest.core.models_integrations_identity",
        "IDENTITY_FAMILY",
        True,
    ),
    "IdentityDomain": (
        "keeper_manifest.core.models_integrations_identity",
        "IdentityDomain",
        True,
    ),
    "IdentityManifestV1": (
        "keeper_manifest.core.models_integrations_identity",
        "IdentityManifestV1",
        True,
    ),
    "IdentityOutboundEmail": (
        "keeper_manifest.core.models_integrations_identity",
        "IdentityOutboundEmail",
        True,
    ),
    "IdentityScimProvisioning": (
        "keeper_manifest.core.models_integrations_identity",
        "IdentityScimProvisioning",
        True,
    ),
    "IdentitySsoProvider": (
        "keeper_manifest.core.models_integrations_identity",
        "IdentitySsoProvider",
        True,
    ),
    "load_identity_manifest": (
        "keeper_manifest.core.models_integrations_identity",
        "load_identity_manifest",
        True,
    ),
    # models_k8s_eso (optional)
    "K8S_ESO_FAMILY": ("keeper_manifest.core.models_k8s_eso", "K8S_ESO_FAMILY", True),
    "EsoStore": ("keeper_manifest.core.models_k8s_eso", "EsoStore", True),
    "ExternalSecret": ("keeper_manifest.core.models_k8s_eso", "ExternalSecret", True),
    "ExternalSecretData": ("keeper_manifest.core.models_k8s_eso", "ExternalSecretData", True),
    "K8sEsoManifestV1": ("keeper_manifest.core.models_k8s_eso", "K8sEsoManifestV1", True),
    "load_k8s_eso_manifest": ("keeper_manifest.core.models_k8s_eso", "load_k8s_eso_manifest", True),
    # models_pam_extended (optional; stripped in public build -> AttributeError when missing)
    "PAM_EXTENDED_FAMILY": (
        "keeper_manifest.core.models_pam_extended",
        "PAM_EXTENDED_FAMILY",
        False,
    ),
    "PamExtendedDiscoveryRule": (
        "keeper_manifest.core.models_pam_extended",
        "PamExtendedDiscoveryRule",
        False,
    ),
    "PamExtendedGatewayConfig": (
        "keeper_manifest.core.models_pam_extended",
        "PamExtendedGatewayConfig",
        False,
    ),
    "PamExtendedManifest": (
        "keeper_manifest.core.models_pam_extended",
        "PamExtendedManifest",
        False,
    ),
    "PamExtendedManifestV1": (
        "keeper_manifest.core.models_pam_extended",
        "PamExtendedManifestV1",
        False,
    ),
    "PamExtendedResource": (
        "keeper_manifest.core.models_pam_extended",
        "PamExtendedResource",
        False,
    ),
    "PamExtendedRotationSchedule": (
        "keeper_manifest.core.models_pam_extended",
        "PamExtendedRotationSchedule",
        False,
    ),
    "PamExtendedServiceMapping": (
        "keeper_manifest.core.models_pam_extended",
        "PamExtendedServiceMapping",
        False,
    ),
    "load_pam_extended_manifest": (
        "keeper_manifest.core.models_pam_extended",
        "load_pam_extended_manifest",
        False,
    ),
    # models_policy (optional)
    "POLICY_FAMILY": ("keeper_manifest.core.models_policy", "POLICY_FAMILY", True),
    "PolicyManifestV1": ("keeper_manifest.core.models_policy", "PolicyManifestV1", True),
    "compute_policy_diff": ("keeper_manifest.core.models_policy", "compute_policy_diff", True),
    "load_policy_manifest": ("keeper_manifest.core.models_policy", "load_policy_manifest", True),
    "policy_apply_order": ("keeper_manifest.core.models_policy", "policy_apply_order", True),
    # models_pqc (optional)
    "PqcAlgorithm": ("keeper_manifest.core.models_pqc", "PqcAlgorithm", True),
    "PqcComplianceFramework": ("keeper_manifest.core.models_pqc", "PqcComplianceFramework", True),
    "PqcMigrationStatus": ("keeper_manifest.core.models_pqc", "PqcMigrationStatus", True),
    "PqcPolicyManifestV1": ("keeper_manifest.core.models_pqc", "PqcPolicyManifestV1", True),
    "PqcResourceRequirement": ("keeper_manifest.core.models_pqc", "PqcResourceRequirement", True),
    # models_privileged_access (optional)
    "PRIVILEGED_ACCESS_FAMILY": (
        "keeper_manifest.core.models_privileged_access",
        "PRIVILEGED_ACCESS_FAMILY",
        True,
    ),
    "PrivilegedAccessManifestV1": (
        "keeper_manifest.core.models_privileged_access",
        "PrivilegedAccessManifestV1",
        True,
    ),
    "PrivilegedGroup": (
        "keeper_manifest.core.models_privileged_access",
        "PrivilegedGroup",
        True,
    ),
    "PrivilegedGroupMembership": (
        "keeper_manifest.core.models_privileged_access",
        "PrivilegedGroupMembership",
        True,
    ),
    "PrivilegedUser": (
        "keeper_manifest.core.models_privileged_access",
        "PrivilegedUser",
        True,
    ),
    "load_privileged_access_manifest": (
        "keeper_manifest.core.models_privileged_access",
        "load_privileged_access_manifest",
        True,
    ),
    # models_saas_rotation (optional)
    "SAAS_ROTATION_FAMILY": (
        "keeper_manifest.core.models_saas_rotation",
        "SAAS_ROTATION_FAMILY",
        True,
    ),
    "SaaSRotationBinding": (
        "keeper_manifest.core.models_saas_rotation",
        "SaaSRotationBinding",
        True,
    ),
    "SaaSRotationConfig": (
        "keeper_manifest.core.models_saas_rotation",
        "SaaSRotationConfig",
        True,
    ),
    "SaaSRotationManifestV1": (
        "keeper_manifest.core.models_saas_rotation",
        "SaaSRotationManifestV1",
        True,
    ),
    "load_saas_rotation_manifest": (
        "keeper_manifest.core.models_saas_rotation",
        "load_saas_rotation_manifest",
        True,
    ),
    # models_secrets_sync (optional)
    "SECRETS_SYNC_FAMILY": (
        "keeper_manifest.core.models_secrets_sync",
        "SECRETS_SYNC_FAMILY",
        True,
    ),
    "SecretsSyncConfig": (
        "keeper_manifest.core.models_secrets_sync",
        "SecretsSyncConfig",
        True,
    ),
    "SecretsSyncManifestV1": (
        "keeper_manifest.core.models_secrets_sync",
        "SecretsSyncManifestV1",
        True,
    ),
    "load_secrets_sync_manifest": (
        "keeper_manifest.core.models_secrets_sync",
        "load_secrets_sync_manifest",
        True,
    ),
    # models_siem (optional)
    "SIEM_FAMILY": ("keeper_manifest.core.models_siem", "SIEM_FAMILY", True),
    "SiemFilter": ("keeper_manifest.core.models_siem", "SiemFilter", True),
    "SiemManifestV1": ("keeper_manifest.core.models_siem", "SiemManifestV1", True),
    "SiemRoute": ("keeper_manifest.core.models_siem", "SiemRoute", True),
    "SiemSink": ("keeper_manifest.core.models_siem", "SiemSink", True),
    "load_siem_manifest": ("keeper_manifest.core.models_siem", "load_siem_manifest", True),
    # models_spiffe (optional)
    "SpiffeBindingManifestV1": (
        "keeper_manifest.core.models_spiffe",
        "SpiffeBindingManifestV1",
        True,
    ),
    "SpiffeIdentityRule": ("keeper_manifest.core.models_spiffe", "SpiffeIdentityRule", True),
    "SpiffeMatchMode": ("keeper_manifest.core.models_spiffe", "SpiffeMatchMode", True),
    "SpiffeResourceBinding": ("keeper_manifest.core.models_spiffe", "SpiffeResourceBinding", True),
    # models_terraform (optional)
    "TERRAFORM_FAMILY": ("keeper_manifest.core.models_terraform", "TERRAFORM_FAMILY", True),
    "TerraformIntegrationManifestV1": (
        "keeper_manifest.core.models_terraform",
        "TerraformIntegrationManifestV1",
        True,
    ),
    "TerraformResourceMapping": (
        "keeper_manifest.core.models_terraform",
        "TerraformResourceMapping",
        True,
    ),
    "load_terraform_manifest": (
        "keeper_manifest.core.models_terraform",
        "load_terraform_manifest",
        True,
    ),
    # models_tunnel (optional)
    "TUNNEL_FAMILY": ("keeper_manifest.core.models_tunnel", "TUNNEL_FAMILY", True),
    "TunnelConfig": ("keeper_manifest.core.models_tunnel", "TunnelConfig", True),
    "TunnelGatewayBinding": ("keeper_manifest.core.models_tunnel", "TunnelGatewayBinding", True),
    "TunnelHostMapping": ("keeper_manifest.core.models_tunnel", "TunnelHostMapping", True),
    "TunnelManifestV1": ("keeper_manifest.core.models_tunnel", "TunnelManifestV1", True),
    "load_tunnel_manifest": ("keeper_manifest.core.models_tunnel", "load_tunnel_manifest", True),
    # models_workflow (optional)
    "WORKFLOW_FAMILY": ("keeper_manifest.core.models_workflow", "WORKFLOW_FAMILY", True),
    "WorkflowApprover": ("keeper_manifest.core.models_workflow", "WorkflowApprover", True),
    "WorkflowConfig": ("keeper_manifest.core.models_workflow", "WorkflowConfig", True),
    "WorkflowManifestV1": ("keeper_manifest.core.models_workflow", "WorkflowManifestV1", True),
    "WorkflowRequest": ("keeper_manifest.core.models_workflow", "WorkflowRequest", True),
    "WorkflowState": ("keeper_manifest.core.models_workflow", "WorkflowState", True),
    "load_workflow_manifest": (
        "keeper_manifest.core.models_workflow",
        "load_workflow_manifest",
        True,
    ),
    # msp
    "compute_msp_diff": ("keeper_manifest.core.msp_diff", "compute_msp_diff", False),
    "build_msp_graph": ("keeper_manifest.core.msp_graph", "build_msp_graph", False),
    "msp_apply_order": ("keeper_manifest.core.msp_graph", "msp_apply_order", False),
    "MSP_FAMILY": ("keeper_manifest.core.msp_models", "MSP_FAMILY", False),
    "Addon": ("keeper_manifest.core.msp_models", "Addon", False),
    "ManagedCompany": ("keeper_manifest.core.msp_models", "ManagedCompany", False),
    "MspManifestV1": ("keeper_manifest.core.msp_models", "MspManifestV1", False),
    "load_msp_manifest": ("keeper_manifest.core.msp_models", "load_msp_manifest", False),
    # normalize
    "from_pam_import_json": ("keeper_manifest.core.normalize", "from_pam_import_json", False),
    "to_pam_import_json": ("keeper_manifest.core.normalize", "to_pam_import_json", False),
    # pam_extended_diff (optional)
    "compute_pam_extended_diff": (
        "keeper_manifest.core.pam_extended_diff",
        "compute_pam_extended_diff",
        True,
    ),
    # planner
    "Plan": ("keeper_manifest.core.planner", "Plan", False),
    "PreparedPlan": ("keeper_manifest.core.planner", "PreparedPlan", False),
    "PreparedStep": ("keeper_manifest.core.planner", "PreparedStep", False),
    "build_plan": ("keeper_manifest.core.planner", "build_plan", False),
    # redact & safe_text (bound eagerly below because their function names shadow submodules)
    "safe_rich_text": ("keeper_manifest.core.safe_text", "safe_rich_text", False),
    "safe_value": ("keeper_manifest.core.safe_text", "safe_value", False),
    # refusal (optional)
    "DEFAULT_PREDICATES": ("keeper_manifest.core.refusal", "DEFAULT_PREDICATES", True),
    "RefusalRunner": ("keeper_manifest.core.refusal", "RefusalRunner", True),
    "RefusalViolation": ("keeper_manifest.core.refusal", "RefusalViolation", True),
    # schema
    "PAM_FAMILY": ("keeper_manifest.core.schema", "PAM_FAMILY", False),
    "SHARING_FAMILY": ("keeper_manifest.core.schema", "SHARING_FAMILY", False),
    "load_schema": ("keeper_manifest.core.schema", "load_schema", False),
    "load_schema_for_family": ("keeper_manifest.core.schema", "load_schema_for_family", False),
    "packaged_schema_families": ("keeper_manifest.core.schema", "packaged_schema_families", False),
    "resolve_manifest_family": ("keeper_manifest.core.schema", "resolve_manifest_family", False),
    "validate_manifest": ("keeper_manifest.core.schema", "validate_manifest", False),
    "warmup_schema_validators": ("keeper_manifest.core.schema", "warmup_schema_validators", False),
    # sharing
    "compute_sharing_diff": ("keeper_manifest.core.sharing_diff", "compute_sharing_diff", False),
    "build_sharing_graph": ("keeper_manifest.core.sharing_graph", "build_sharing_graph", False),
    "sharing_apply_order": ("keeper_manifest.core.sharing_graph", "sharing_apply_order", False),
    "SHARING_MANIFEST_FAMILY": ("keeper_manifest.core.sharing_models", "SHARING_FAMILY", False),
    "FolderGranteePermissions": (
        "keeper_manifest.core.sharing_models",
        "FolderGranteePermissions",
        False,
    ),
    "Grantee": ("keeper_manifest.core.sharing_models", "Grantee", False),
    "RecordPermissions": ("keeper_manifest.core.sharing_models", "RecordPermissions", False),
    "SharingFolder": ("keeper_manifest.core.sharing_models", "SharingFolder", False),
    "SharingManifestV1": ("keeper_manifest.core.sharing_models", "SharingManifestV1", False),
    "SharingRecordShare": ("keeper_manifest.core.sharing_models", "SharingRecordShare", False),
    "SharingSharedFolder": ("keeper_manifest.core.sharing_models", "SharingSharedFolder", False),
    "SharingShareFolder": ("keeper_manifest.core.sharing_models", "SharingShareFolder", False),
    "load_sharing_manifest": (
        "keeper_manifest.core.sharing_models",
        "load_sharing_manifest",
        False,
    ),
    # siem_diff (optional)
    "compute_siem_diff": ("keeper_manifest.core.siem_diff", "compute_siem_diff", True),
    # spiffe_runtime (optional)
    "SpiffeRuntime": ("keeper_manifest.core.spiffe_runtime", "SpiffeRuntime", True),
    "SpiffeRuntimeError": ("keeper_manifest.core.spiffe_runtime", "SpiffeRuntimeError", True),
    "SpiffeVerifyResult": ("keeper_manifest.core.spiffe_runtime", "SpiffeVerifyResult", True),
    # vault
    "compute_vault_diff": ("keeper_manifest.core.vault_diff", "compute_vault_diff", False),
    "build_vault_graph": ("keeper_manifest.core.vault_graph", "build_vault_graph", False),
    "vault_record_apply_order": (
        "keeper_manifest.core.vault_graph",
        "vault_record_apply_order",
        False,
    ),
    "VAULT_MANIFEST_FAMILY": ("keeper_manifest.core.vault_models", "VAULT_FAMILY", False),
    "VaultManifestV1": ("keeper_manifest.core.vault_models", "VaultManifestV1", False),
    "VaultRecord": ("keeper_manifest.core.vault_models", "VaultRecord", False),
    "load_vault_manifest": ("keeper_manifest.core.vault_models", "load_vault_manifest", False),
}

_PAM_EXTENDED_NAMES: frozenset[str] = frozenset(
    {
        "PAM_EXTENDED_FAMILY",
        "PamExtendedDiscoveryRule",
        "PamExtendedGatewayConfig",
        "PamExtendedManifest",
        "PamExtendedManifestV1",
        "PamExtendedResource",
        "PamExtendedRotationSchedule",
        "PamExtendedServiceMapping",
        "load_pam_extended_manifest",
    }
)

_OPTIONAL_CONSTANT_FALLBACKS: dict[str, Any] = {
    "DEFAULT_PREDICATES": (),
    "EMAIL_FAMILY": "keeper-email.v1",
    "IDENTITY_FAMILY": "keeper-integrations-identity.v1",
    "K8S_ESO_FAMILY": "keeper-k8s-eso.v1",
    "POLICY_FAMILY": "keeper-policy.v1",
    "PRIVILEGED_ACCESS_FAMILY": "keeper-privileged-access.v1",
    "SAAS_ROTATION_FAMILY": "keeper-saas-rotation.v1",
    "SECRETS_SYNC_FAMILY": "keeper-secrets-sync.v1",  # pragma: allowlist secret
    "SIEM_FAMILY": "keeper-siem.v1",
    "TERRAFORM_FAMILY": "keeper-terraform.v1",
    "TUNNEL_FAMILY": "keeper-tunnel.v1",
    "WORKFLOW_FAMILY": "keeper-workflow.v1",
}

_OPTIONAL_CLASS_FALLBACKS: dict[str, tuple[type, dict[str, Any] | None]] = {
    "IdentityManifestV1": (object, None),
    "K8sEsoManifestV1": (object, None),
    "OutboundEmailManifestV1": (object, None),
    "PolicyManifestV1": (object, None),
    "PqcPolicyManifestV1": (object, None),
    "PrivilegedAccessManifestV1": (object, None),
    "RefusalRunner": (object, None),
    "RefusalViolation": (Exception, None),
    "SaaSRotationManifestV1": (object, None),
    "SecretsSyncManifestV1": (object, None),
    "SiemManifestV1": (object, None),
    "SpiffeBindingManifestV1": (object, None),
    "SpiffeRuntime": (object, None),
    "SpiffeRuntimeError": (Exception, {"message": "", "next_action": None}),
    "TerraformIntegrationManifestV1": (object, None),
    "TunnelManifestV1": (object, None),
    "WorkflowManifestV1": (object, None),
}


def _optional_fallback(name: str) -> Any:
    if name in _OPTIONAL_CONSTANT_FALLBACKS:
        return _OPTIONAL_CONSTANT_FALLBACKS[name]
    if name in _OPTIONAL_CLASS_FALLBACKS:
        base, attrs = _OPTIONAL_CLASS_FALLBACKS[name]
        return _stub_class(name, base, attrs)
    return None


def __getattr__(name: str) -> Any:
    spec = _LAZY_EXPORTS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_path, attr_name, optional = spec
    try:
        mod = importlib.import_module(module_path)
        value = getattr(mod, attr_name)
    except ImportError:
        if optional:
            value = _optional_fallback(name)
        elif name in _PAM_EXTENDED_NAMES:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
        else:
            raise
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_EXPORTS))


# Virtual compatibility shims for the 101 P2 #16 modules moved into
# ``keeper_manifest.core.domains.<domain>.<stem>``. Collapses 101 flat stub
# files into one declarative table while preserving exact import paths (public
# and private names, aliasing the canonical module object in ``sys.modules``).
_DOMAIN_SHIM_STEMS: dict[str, tuple[str, ...]] = {
    "ai": (
        "agent_kit_diff",
        "agent_memory_policy_diff",
        "agentic_skill_policy_diff",
        "ai_act_diff",
        "ai_agent_diff",
        "ai_policy_diff",
        "ai_token_diff",
        "models_agent_kit",
        "models_agent_memory_policy",
        "models_agentic_skill_policy",
        "models_ai_act",
        "models_ai_agent",
        "models_ai_policy",
        "models_ai_token",
        "models_nhi",
        "nhi_diff",
    ),
    "automation": ("automator_diff", "models_automator"),
    "compliance": (
        "cmmc_diff",
        "compliance_diff",
        "cspm_diff",
        "dora_diff",
        "evidence_stream_diff",
        "models_cmmc",
        "models_compliance",
        "models_cspm",
        "models_dora",
        "models_evidence_stream",
        "models_pqc",
        "models_trust_chain",
        "pqc_diff",
        "trust_chain_diff",
    ),
    "enterprise": (
        "device_approval_diff",
        "enterprise_api_key_diff",
        "enterprise_diff",
        "models_device_approval",
        "models_enterprise",
        "models_enterprise_api_key",
        "models_scim",
        "scim_diff",
    ),
    "integrations": (
        "email_diff",
        "integrations_events_diff",
        "integrations_identity_diff",
        "itsm_gate_diff",
        "mcp_allowlist_diff",
        "models_email",
        "models_integrations_events",
        "models_integrations_identity",
        "models_itsm_gate",
        "models_mcp",
        "models_mcp_allowlist",
        "models_siem",
        "models_slack_gate",
        "siem_diff",
        "slack_gate_diff",
    ),
    "jit": ("cloud_jit_diff", "jit_access_diff", "models_cloud_jit", "models_jit"),
    "ksm": ("ksm_diff", "models_ksm"),
    "msp": (
        "models_msp",
        "models_msp_target_admin_bootstrap",
        "msp_diff",
        "msp_target_admin_bootstrap_diff",
    ),
    "pam": (
        "connection_profile_diff",
        "db_access_diff",
        "epm_diff",
        "gateway_ha_diff",
        "models_connection_profile",
        "models_db_access",
        "models_epm",
        "models_gateway_ha",
        "models_pam_extended",
        "models_pipeline_env",
        "models_privileged_access",
        "models_rotation",
        "models_saas_rotation",
        "models_secret_scanner",
        "models_secrets_sync",
        "models_tunnel",
        "pam_extended_diff",
        "pipeline_env_diff",
        "privileged_access_diff",
        "saas_rotation_diff",
        "secret_scanner_diff",
        "secrets_sync_diff",
        "tunnel_diff",
    ),
    "policy": ("models_policy",),
    "spec": ("models_keeper_manifest_spec",),
    "spiffe": ("models_spiffe", "spiffe_diff"),
    "vault": (
        "keeper_drive_diff",
        "models_keeper_drive",
        "models_vault_sharing",
        "sharing_diff",
        "vault_diff",
    ),
    "workflow": ("models_workflow", "models_workflow_gate", "workflow_diff", "workflow_gate_diff"),
}

_DOMAIN_SHIM_TARGETS: dict[str, str] = {
    f"keeper_manifest.core.{stem}": f"keeper_manifest.core.domains.{domain}.{stem}"
    for domain, stems in _DOMAIN_SHIM_STEMS.items()
    for stem in stems
}


class _CoreDomainShimLoader(importlib.abc.Loader):
    def __init__(self, target_name: str) -> None:
        self._target_name = target_name

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> Any:
        return importlib.import_module(self._target_name)

    def exec_module(self, module: Any) -> None:
        return None


class _CoreDomainShimFinder(importlib.abc.MetaPathFinder):
    _km_domain_shim_finder = True

    def find_spec(
        self,
        fullname: str,
        path: Any = None,
        target: Any = None,
    ) -> importlib.machinery.ModuleSpec | None:
        canonical = _DOMAIN_SHIM_TARGETS.get(fullname)
        if canonical is None:
            return None
        return importlib.machinery.ModuleSpec(fullname, _CoreDomainShimLoader(canonical))


if not any(getattr(f, "_km_domain_shim_finder", False) for f in sys.meta_path):
    sys.meta_path.append(_CoreDomainShimFinder())


# Eagerly bind function exports that share names with sibling submodules so
# Python's import machinery cannot shadow them with the module object on
# ``import keeper_manifest.core.<name>``.
from keeper_manifest.core.redact import redact as redact  # noqa: E402,I001
from keeper_manifest.core.safe_text import safe_text as safe_text  # noqa: E402,I001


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
    "TrashObservation",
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
