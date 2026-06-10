# ruff: noqa: F401
"""Manifest IO (YAML and JSON).

Parse paths or strings, canonicalise aliases, validate schema, build **typed**
models. **PAM only:** :func:`load_manifest` / :func:`load_manifest_string` →
:class:`~keeper_manifest.core.models.Manifest`. **PAM + vault L1 + sharing L1 + MSP slice 1:**
:func:`load_declarative_manifest` / :func:`load_declarative_manifest_string` →
``Manifest``, :class:`~keeper_manifest.core.vault_models.VaultManifestV1` for
``keeper-vault.v1``, :class:`~keeper_manifest.core.models_vault_sharing.VaultSharingManifestV1`
for ``keeper-vault-sharing.v1``, :class:`~keeper_manifest.core.msp_models.MspManifestV1`
for ``msp-environment.v1``, :class:`~keeper_manifest.core.models_ksm.KsmManifestV1`
for ``keeper-ksm.v1``, or
:class:`~keeper_manifest.core.models_integrations_identity.IdentityManifestV1` for
``keeper-integrations-identity.v1``, or
:class:`~keeper_manifest.core.models_integrations_events.EventsManifestV1` for
``keeper-integrations-events.v1``, or
:class:`~keeper_manifest.core.models_pam_extended.PamExtendedManifestV1` for
``keeper-pam-extended.v1``, or
:class:`~keeper_manifest.core.models_epm.EpmManifestV1` for ``keeper-epm.v1``, or
:class:`~keeper_manifest.core.models_terraform.TerraformIntegrationManifestV1` for
``keeper-terraform.v1``, or
:class:`~keeper_manifest.core.models_k8s_eso.K8sEsoManifestV1` for
``keeper-k8s-eso.v1``, or
:class:`~keeper_manifest.core.models_siem.SiemManifestV1` for ``keeper-siem.v1``, or
:class:`~keeper_manifest.core.models_nhi.NhiAgentManifest` for ``nhi-agent.v1``, or
:class:`~keeper_manifest.core.models_ai_agent.AiAgentManifest` for ``ai-agent.v1``, or
:class:`~keeper_manifest.core.models_mcp_allowlist.McpAllowlistManifest` for
``mcp-server-allowlist.v1``, or
:class:`~keeper_manifest.core.models_agentic_skill_policy.AgenticSkillPolicyManifest` for
``agentic-skill-policy.v1``, or
:class:`~keeper_manifest.core.models_agent_memory_policy.AgentMemoryPolicyManifest` for
``agent-memory-policy.v1``,
:class:`~keeper_manifest.core.models_policy.PolicyManifestV1` for ``keeper-policy.v1``,
or other packaged typed families registered by the private-family hook.
Dump: stable canonical YAML/JSON for git diffs and Commander interop.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.errors import ManifestError, SchemaError, UnsupportedFamilyError
from keeper_manifest.core.models import Manifest
from keeper_manifest.core.models_apply_envelope import (
    APPLY_ENVELOPE_FAMILY,
    load_apply_envelope_manifest,
)
from keeper_manifest.core.redact import redact

try:
    from keeper_manifest.core.models_ai_agent import AI_AGENT_FAMILY
except ImportError:
    AI_AGENT_FAMILY = "ai-agent.v1"
try:
    from keeper_manifest.core.models_agent_memory_policy import (
        AGENT_MEMORY_POLICY_FAMILY,
        load_agent_memory_policy_manifest,
    )
except ImportError:
    AGENT_MEMORY_POLICY_FAMILY = "keeper-agent-memory-policy.v1"  # type: ignore[assignment]

    def load_agent_memory_policy_manifest(*_: object, **__: object) -> None:  # type: ignore[misc]
        return None


try:
    from keeper_manifest.core.models_agentic_skill_policy import (
        AGENTIC_SKILL_POLICY_FAMILY,
        load_agentic_skill_policy_manifest,
    )
except ImportError:
    AGENTIC_SKILL_POLICY_FAMILY = "keeper-agentic-skill-policy.v1"  # type: ignore[assignment]

    def load_agentic_skill_policy_manifest(*_: object, **__: object) -> None:  # type: ignore[misc]
        return None


from keeper_manifest.core.models_enterprise import ENTERPRISE_FAMILY
from keeper_manifest.core.models_enterprise_api_key import (
    ENTERPRISE_API_KEY_FAMILY,
    EnterpriseApiKeyManifestV1,
)

try:
    from keeper_manifest.core.models_epm import EPM_FAMILY
except ImportError:
    EPM_FAMILY = "keeper-epm.v1"
try:
    from keeper_manifest.core.models_integrations_events import EVENTS_FAMILY
except ImportError:
    EVENTS_FAMILY = "keeper-integrations-events.v1"
try:
    from keeper_manifest.core.models_integrations_identity import IDENTITY_FAMILY
except ImportError:
    IDENTITY_FAMILY = "keeper-integrations-identity.v1"
try:
    from keeper_manifest.core.models_k8s_eso import K8S_ESO_FAMILY
except ImportError:
    K8S_ESO_FAMILY = "keeper-k8s-eso.v1"
try:
    from keeper_manifest.core.models_mcp_allowlist import (
        MCP_ALLOWLIST_FAMILY,
        load_mcp_allowlist_manifest,
    )
except ImportError:
    MCP_ALLOWLIST_FAMILY = "keeper-mcp-allowlist.v1"  # type: ignore[assignment]

    def load_mcp_allowlist_manifest(*_: object, **__: object) -> None:  # type: ignore[misc]
        return None


try:
    from keeper_manifest.core.models_nhi import NHI_FAMILY
except ImportError:
    NHI_FAMILY = "nhi-agent.v1"
try:
    from keeper_manifest.core.models_pam_extended import PAM_EXTENDED_FAMILY
except ImportError:
    PAM_EXTENDED_FAMILY = "keeper-pam-extended.v1"
try:
    from keeper_manifest.core.models_policy import KEEPER_POLICY_FAMILY, PolicyManifestV1
except ImportError:
    KEEPER_POLICY_FAMILY = "keeper-policy.v1"

    class PolicyManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""


try:
    from keeper_manifest.core.models_privileged_access import PRIVILEGED_ACCESS_FAMILY
except ImportError:
    PRIVILEGED_ACCESS_FAMILY = "keeper-privileged-access.v1"
try:
    from keeper_manifest.core.models_saas_rotation import SAAS_ROTATION_FAMILY
except ImportError:
    SAAS_ROTATION_FAMILY = "keeper-saas-rotation.v1"
try:
    from keeper_manifest.core.models_secrets_sync import SECRETS_SYNC_FAMILY
except ImportError:
    SECRETS_SYNC_FAMILY = "keeper-secrets-sync.v1"
try:
    from keeper_manifest.core.models_email import EMAIL_FAMILY
except ImportError:
    EMAIL_FAMILY = "keeper-email.v1"
try:
    from keeper_manifest.core.models_siem import SIEM_FAMILY
except ImportError:
    SIEM_FAMILY = "keeper-siem.v1"
try:
    from keeper_manifest.core.models_terraform import TERRAFORM_FAMILY
except ImportError:
    TERRAFORM_FAMILY = "keeper-terraform.v1"
try:
    from keeper_manifest.core.models_tunnel import TUNNEL_FAMILY
except ImportError:
    TUNNEL_FAMILY = "keeper-tunnel.v1"
from keeper_manifest.core.models_vault_sharing import (
    SHARING_FAMILY,
    SharingManifestV1,
    load_vault_sharing_manifest,
)

try:
    from keeper_manifest.core.models_workflow import WORKFLOW_FAMILY
except ImportError:
    WORKFLOW_FAMILY = "keeper-workflow.v1"
from keeper_manifest.core.manifest_alias import (
    _MAX_YAML_ALIASES,
    _YAML_ALIAS_RE,
    _check_alias_bomb,
    _max_yaml_aliases,
)
from keeper_manifest.core.manifest_loader import (
    DEFAULT_MAX_MANIFEST_BYTES,
    _canonical_document_with_locks,
    _max_manifest_bytes,
    _normalise_manifest_paths,
    _parse,
    _read_manifest_text,
    _read_raw_manifest_document,
    dict_merge,
    load_and_merge_manifests,
    merge_manifest_documents,
    read_and_merge_manifest_documents_with_locks,
    read_manifest_document,
    read_manifest_document_string,
    read_manifest_document_with_locks,
)
from keeper_manifest.core.manifest_validate import (
    DEFAULT_MAX_PARSE_DEPTH,
    _max_parse_depth,
    _structural_depth,
    _validate_parse_depth,
    _validation_document_for_load,
)
from keeper_manifest.core.msp_models import MSP_FAMILY
from keeper_manifest.core.preview import assert_preview_keys_allowed
from keeper_manifest.core.schema import (
    _PAM_MODEL_ONLY_SCHEMA_EXTENSION_KEYS,
    EPM_POLICY_FAMILY,
    JIT_ACCESS_FAMILY,
    PAM_FAMILY,
    ROTATION_POLICY_FAMILY,
    SCIM_FAMILY,
    validate_manifest,
)

if TYPE_CHECKING:
    from keeper_manifest.core.models_agent_memory_policy import AgentMemoryPolicyManifest
    from keeper_manifest.core.models_agentic_skill_policy import AgenticSkillPolicyManifest
    from keeper_manifest.core.models_ai_agent import AiAgentManifest
    from keeper_manifest.core.models_email import OutboundEmailManifestV1
    from keeper_manifest.core.models_enterprise import EnterpriseManifestV1
    from keeper_manifest.core.models_epm import EpmManifestV1
    from keeper_manifest.core.models_integrations_events import EventsManifestV1
    from keeper_manifest.core.models_integrations_identity import IdentityManifestV1
    from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1
    from keeper_manifest.core.models_ksm import KsmManifestV1
    from keeper_manifest.core.models_mcp_allowlist import McpAllowlistManifest
    from keeper_manifest.core.models_nhi import NhiAgentManifest
    from keeper_manifest.core.models_pam_extended import PamExtendedManifestV1
    from keeper_manifest.core.models_pqc import PqcPolicyManifestV1
    from keeper_manifest.core.models_privileged_access import PrivilegedAccessManifestV1
    from keeper_manifest.core.models_saas_rotation import SaaSRotationManifestV1
    from keeper_manifest.core.models_scim import ScimManifestV1
    from keeper_manifest.core.models_secrets_sync import SecretsSyncManifestV1
    from keeper_manifest.core.models_siem import SiemManifestV1
    from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1
    from keeper_manifest.core.models_terraform import TerraformIntegrationManifestV1
    from keeper_manifest.core.models_tunnel import TunnelManifestV1
    from keeper_manifest.core.models_workflow import WorkflowManifestV1
    from keeper_manifest.core.msp_models import MspManifestV1
    from keeper_manifest.core.vault_models import VaultManifestV1


def load_manifest(source: str | Path, *, validate: bool = True) -> Manifest:
    """Load a manifest from a path.

    Supports ``.yaml``, ``.yml``, ``.json``. Always returns a typed Manifest.
    """
    path = Path(source)
    if not path.is_file():
        raise ManifestError(reason=f"manifest not found: {path}", next_action="check the path")

    raw = _read_manifest_text(path)
    return load_manifest_string(raw, suffix=path.suffix, validate=validate)


def load_manifest_string(raw: str, *, suffix: str = ".yaml", validate: bool = True) -> Manifest:
    document = read_manifest_document_string(raw, suffix=suffix)
    if validate:
        family = validate_manifest(_validation_document_for_load(document))
        if family != PAM_FAMILY:
            raise ManifestError(
                reason=(
                    f"typed manifest load supports {PAM_FAMILY} only (document declares {family})"
                ),
                next_action=(
                    "for keeper-vault.v1 use load_declarative_manifest(); "
                    "for schema-only checks use read_manifest_document + validate_manifest; "
                    "see docs/PAM_PARITY_PROGRAM.md for other families."
                ),
            )
        # Schema accepts more than the SDK implements; the preview gate
        # closes that gap at load time with a one-line remediation
        # (KEEPER_MANIFEST_PREVIEW=1) instead of forcing operators to read plan
        # output to find out their manifest is half-declarative.
        assert_preview_keys_allowed(document)
    try:
        return Manifest.model_validate(document)
    except (ValueError, TypeError) as exc:  # pydantic ValidationError subclasses ValueError
        raise SchemaError(
            reason=f"typed validation failed: {exc}",
            next_action="fix the reported fields",
        ) from exc


def load_declarative_manifest(
    source: str | Path, *, validate: bool = True
) -> (
    Manifest
    | VaultManifestV1
    | SharingManifestV1
    | MspManifestV1
    | EnterpriseManifestV1
    | EnterpriseApiKeyManifestV1
    | KsmManifestV1
    | IdentityManifestV1
    | EventsManifestV1
    | PamExtendedManifestV1
    | EpmManifestV1
    | TerraformIntegrationManifestV1
    | K8sEsoManifestV1
    | SiemManifestV1
    | NhiAgentManifest
    | AiAgentManifest
    | McpAllowlistManifest
    | AgenticSkillPolicyManifest
    | AgentMemoryPolicyManifest
    | PolicyManifestV1
    | WorkflowManifestV1
    | PrivilegedAccessManifestV1
    | TunnelManifestV1
    | SaaSRotationManifestV1
    | SecretsSyncManifestV1
    | OutboundEmailManifestV1
    | ScimManifestV1
    | Any
):
    """Load a typed manifest for families the engine can plan (PAM + vault/sharing L1 + MSP).

    Returns :class:`~keeper_manifest.core.models.Manifest` for ``pam-environment.v1``
    or :class:`~keeper_manifest.core.vault_models.VaultManifestV1` for
    ``keeper-vault.v1``, or
    :class:`~keeper_manifest.core.models_vault_sharing.VaultSharingManifestV1` for
    ``keeper-vault-sharing.v1``, or
    :class:`~keeper_manifest.core.msp_models.MspManifestV1` for
    ``msp-environment.v1``, or
    :class:`~keeper_manifest.core.models_ksm.KsmManifestV1` for
    ``keeper-ksm.v1``, or
    :class:`~keeper_manifest.core.models_integrations_identity.IdentityManifestV1` for
    ``keeper-integrations-identity.v1``, or
    :class:`~keeper_manifest.core.models_integrations_events.EventsManifestV1` for
    ``keeper-integrations-events.v1``, or
    :class:`~keeper_manifest.core.models_pam_extended.PamExtendedManifestV1` for
    ``keeper-pam-extended.v1``, or
    :class:`~keeper_manifest.core.models_epm.EpmManifestV1` for ``keeper-epm.v1``, or
    :class:`~keeper_manifest.core.models_terraform.TerraformIntegrationManifestV1` for
    ``keeper-terraform.v1``, or
    :class:`~keeper_manifest.core.models_k8s_eso.K8sEsoManifestV1` for
    ``keeper-k8s-eso.v1``, or
    :class:`~keeper_manifest.core.models_siem.SiemManifestV1` for ``keeper-siem.v1``.
    Other schema-valid families raise
    :class:`ManifestError` (use :func:`read_manifest_document` +
    :func:`validate_manifest` for schema-only checks).

    ``keeper-vault.v1`` and ``keeper-vault-sharing.v1`` do not use the PAM
    preview gate.
    """
    path = Path(source)
    if not path.is_file():
        raise ManifestError(reason=f"manifest not found: {path}", next_action="check the path")
    raw = _read_manifest_text(path)
    return load_declarative_manifest_string(raw, suffix=path.suffix, validate=validate)


def load_declarative_manifest_document(
    document: Mapping[str, Any], *, validate: bool = True
) -> (
    Manifest
    | VaultManifestV1
    | SharingManifestV1
    | MspManifestV1
    | EnterpriseManifestV1
    | EnterpriseApiKeyManifestV1
    | KsmManifestV1
    | IdentityManifestV1
    | EventsManifestV1
    | PamExtendedManifestV1
    | EpmManifestV1
    | TerraformIntegrationManifestV1
    | K8sEsoManifestV1
    | SiemManifestV1
    | NhiAgentManifest
    | AiAgentManifest
    | McpAllowlistManifest
    | AgenticSkillPolicyManifest
    | AgentMemoryPolicyManifest
    | PolicyManifestV1
    | WorkflowManifestV1
    | PrivilegedAccessManifestV1
    | TunnelManifestV1
    | SaaSRotationManifestV1
    | SecretsSyncManifestV1
    | OutboundEmailManifestV1
    | ScimManifestV1
    | Any
):
    """Load a typed manifest from an already-parsed mapping."""
    return load_declarative_manifest_string(
        json.dumps(dict(document)),
        suffix=".json",
        validate=validate,
    )


def load_pqc_manifest(source: str | Path) -> PqcPolicyManifestV1:
    """Convenience wrapper - loads and validates a pqc-policy.v1 manifest."""
    from keeper_manifest.core.models_pqc import PqcPolicyManifestV1

    result = load_declarative_manifest(source)
    if not isinstance(result, PqcPolicyManifestV1):
        raise SchemaError(
            reason=f"Expected pqc-policy.v1, got {type(result).__name__}",
            uid_ref=None,
            resource_type="pqc-policy",
            next_action="Set schema: pqc-policy.v1 in your manifest",
        )
    return result


def load_spiffe_manifest(source: str | Path) -> SpiffeBindingManifestV1:
    """Convenience wrapper - loads and validates a spiffe-binding.v1 manifest."""
    from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1

    result = load_declarative_manifest(source)
    if not isinstance(result, SpiffeBindingManifestV1):
        raise SchemaError(
            reason=f"Expected spiffe-binding.v1, got {type(result).__name__}",
            uid_ref=None,
            resource_type="spiffe-binding",
            next_action="Set schema: spiffe-binding.v1 in your manifest",
        )
    return result


def load_declarative_manifest_string(
    raw: str, *, suffix: str = ".yaml", validate: bool = True
) -> (
    Manifest
    | VaultManifestV1
    | SharingManifestV1
    | MspManifestV1
    | EnterpriseManifestV1
    | EnterpriseApiKeyManifestV1
    | KsmManifestV1
    | IdentityManifestV1
    | EventsManifestV1
    | PamExtendedManifestV1
    | EpmManifestV1
    | TerraformIntegrationManifestV1
    | K8sEsoManifestV1
    | SiemManifestV1
    | NhiAgentManifest
    | AiAgentManifest
    | McpAllowlistManifest
    | AgenticSkillPolicyManifest
    | AgentMemoryPolicyManifest
    | PolicyManifestV1
    | WorkflowManifestV1
    | PrivilegedAccessManifestV1
    | TunnelManifestV1
    | SaaSRotationManifestV1
    | SecretsSyncManifestV1
    | OutboundEmailManifestV1
    | ScimManifestV1
    | Any
):
    """Like :func:`load_declarative_manifest` but from a string."""
    try:
        from keeper_manifest.core.models_ai_agent import (
            load_ai_agent_manifest,  # stripped in public build
        )
    except ImportError:
        load_ai_agent_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_epm import load_epm_manifest
    except ImportError:
        load_epm_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_integrations_events import load_events_manifest
    except ImportError:
        load_events_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_integrations_identity import load_identity_manifest
    except ImportError:
        load_identity_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_k8s_eso import load_k8s_eso_manifest
    except ImportError:
        load_k8s_eso_manifest = None  # type: ignore[assignment]
    from keeper_manifest.core.models_ksm import KSM_FAMILY, load_ksm_manifest

    try:
        from keeper_manifest.core.models_nhi import load_nhi_manifest
    except ImportError:
        load_nhi_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_pam_extended import (
            load_pam_extended_manifest,  # stripped in public build
        )
    except ImportError:
        load_pam_extended_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_siem import load_siem_manifest
    except ImportError:
        load_siem_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_email import load_email_manifest
    except ImportError:
        load_email_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_terraform import load_terraform_manifest
    except ImportError:
        load_terraform_manifest = None  # type: ignore[assignment]
    try:
        from keeper_manifest.core.models_tunnel import load_tunnel_manifest
    except ImportError:
        load_tunnel_manifest = None  # type: ignore[assignment]
    from keeper_manifest.core.msp_models import load_msp_manifest
    from keeper_manifest.core.vault_models import VAULT_FAMILY, load_vault_manifest

    document = read_manifest_document_string(raw, suffix=suffix)
    if not validate:
        raise ManifestError(
            reason="load_declarative_manifest_string requires validate=True",
            next_action="parse with read_manifest_document_string then validate_manifest",
        )
    family = validate_manifest(_validation_document_for_load(document))
    if family == PAM_FAMILY:
        assert_preview_keys_allowed(document)
        try:
            return Manifest.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == VAULT_FAMILY:
        return load_vault_manifest(document)
    if family == SHARING_FAMILY:
        return load_vault_sharing_manifest(document)
    if family == MSP_FAMILY:
        return load_msp_manifest(document)
    if family == APPLY_ENVELOPE_FAMILY:
        return load_apply_envelope_manifest(document)
    if family == KSM_FAMILY:
        return load_ksm_manifest(document)
    if family == IDENTITY_FAMILY and load_identity_manifest is not None:
        return load_identity_manifest(document)
    if family == EVENTS_FAMILY and load_events_manifest is not None:
        return load_events_manifest(document)
    if family == PAM_EXTENDED_FAMILY and load_pam_extended_manifest is not None:
        return load_pam_extended_manifest(document)
    if family == EPM_FAMILY and load_epm_manifest is not None:
        return load_epm_manifest(document)
    if family == TERRAFORM_FAMILY and load_terraform_manifest is not None:
        return load_terraform_manifest(document)
    if family == K8S_ESO_FAMILY and load_k8s_eso_manifest is not None:
        return load_k8s_eso_manifest(document)
    if family == SIEM_FAMILY and load_siem_manifest is not None:
        return load_siem_manifest(document)
    if family == EMAIL_FAMILY and load_email_manifest is not None:
        return load_email_manifest(document)
    if family == NHI_FAMILY and load_nhi_manifest is not None:
        return load_nhi_manifest(document)
    if family == AI_AGENT_FAMILY and load_ai_agent_manifest is not None:
        return load_ai_agent_manifest(document)
    if family == MCP_ALLOWLIST_FAMILY:
        return load_mcp_allowlist_manifest(document)
    if family == AGENTIC_SKILL_POLICY_FAMILY:
        return load_agentic_skill_policy_manifest(document)
    if family == AGENT_MEMORY_POLICY_FAMILY:
        return load_agent_memory_policy_manifest(document)
    if family == KEEPER_POLICY_FAMILY:
        try:
            from keeper_manifest.core.models_policy import load_policy_manifest

            return load_policy_manifest(document)
        except ImportError:
            pass
    if family == TUNNEL_FAMILY and load_tunnel_manifest is not None:
        return load_tunnel_manifest(document)
    if family == "ai-act-profile.v1":
        from keeper_manifest.core.models_ai_act import AiActProfileManifestV1

        try:
            return AiActProfileManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-ai-policy.v1":
        from keeper_manifest.core.models_ai_policy import AiPolicyManifestV1

        try:
            return AiPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "ai-token.v1":
        from keeper_manifest.core.models_ai_token import AiTokenManifestV1

        try:
            return AiTokenManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "cmmc-profile.v1":
        from keeper_manifest.core.models_cmmc import CmmcProfileManifestV1

        try:
            return CmmcProfileManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "dora-profile.v1":
        from keeper_manifest.core.models_dora import DoraProfileManifestV1

        try:
            return DoraProfileManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "pqc-policy.v1":
        from keeper_manifest.core.models_pqc import PqcPolicyManifestV1

        try:
            return PqcPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "itsm-approval-gate.v1":
        from keeper_manifest.core.models_itsm_gate import ItsmApprovalGateManifestV1

        try:
            return ItsmApprovalGateManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "slack-approval-gate.v1":
        from keeper_manifest.core.models_slack_gate import SlackApprovalGateManifestV1

        try:
            return SlackApprovalGateManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "mcp-secrets-binding.v1":
        from keeper_manifest.core.models_mcp import McpSecretsBindingManifestV1

        try:
            return McpSecretsBindingManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "spiffe-binding.v1":
        from keeper_manifest.core.models_spiffe import SpiffeBindingManifestV1

        try:
            return SpiffeBindingManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "workflow-gate.v1":
        from keeper_manifest.core.models_workflow_gate import WorkflowGateManifestV1

        try:
            return WorkflowGateManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "ai-agent-trust-chain.v1":
        from keeper_manifest.core.models_trust_chain import TrustChainManifestV1

        try:
            return TrustChainManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "pam-connection-profile.v1":
        from keeper_manifest.core.models_connection_profile import PamConnectionProfileManifestV1

        try:
            return PamConnectionProfileManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "db-access-policy.v1":
        from keeper_manifest.core.models_db_access import DbAccessPolicyManifestV1

        try:
            return DbAccessPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "gateway-ha.v1":
        from keeper_manifest.core.models_gateway_ha import GatewayHaManifestV1

        try:
            return GatewayHaManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-tunnel.v1":
        from keeper_manifest.core.models_tunnel import TunnelManifestV1

        try:
            return TunnelManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "pipeline-ephemeral-environment.v1":
        from keeper_manifest.core.models_pipeline_env import PipelineEphemeralManifestV1

        try:
            return PipelineEphemeralManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "cloud-jit.v1":
        from keeper_manifest.core.models_cloud_jit import CloudJitManifestV1

        try:
            return CloudJitManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "compliance-bundle.v1":
        from keeper_manifest.core.models_compliance import ComplianceBundleManifestV1

        try:
            return ComplianceBundleManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "cspm-remediation.v1":
        from keeper_manifest.core.models_cspm import CspmRemediationManifestV1

        try:
            return CspmRemediationManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "continuous-evidence-stream.v1":
        from keeper_manifest.core.models_evidence_stream import ContinuousEvidenceStreamManifestV1

        try:
            return ContinuousEvidenceStreamManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "secret-scanner-bridge.v1":
        from keeper_manifest.core.models_secret_scanner import SecretScannerBridgeManifestV1

        try:
            return SecretScannerBridgeManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "device-approval.v1":
        from keeper_manifest.core.models_device_approval import DeviceApprovalManifestV1

        try:
            return DeviceApprovalManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-automator.v1":
        from keeper_manifest.core.models_automator import AutomatorManifestV1

        try:
            return AutomatorManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-drive.v1":
        from keeper_manifest.core.models_keeper_drive import KeeperDriveManifestV1

        try:
            return KeeperDriveManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-agent-kit.v1":
        from keeper_manifest.core.models_agent_kit import AgentKitManifestV1

        try:
            return AgentKitManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "rotation-policy.v1":
        from keeper_manifest.core.models_rotation import RotationPolicyManifestV1

        try:
            return RotationPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "jit-access.v1":
        from keeper_manifest.core.models_jit import JitManifestV1

        try:
            return JitManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "epm-policy.v1":
        from keeper_manifest.core.models_epm import EpmPolicyManifestV1

        try:
            return EpmPolicyManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-workflow.v1":
        from keeper_manifest.core.models_workflow import WorkflowManifestV1

        try:
            return WorkflowManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-scim.v1":
        from keeper_manifest.core.models_scim import ScimManifestV1

        try:
            return ScimManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-enterprise.v1":
        from keeper_manifest.core.models_enterprise import EnterpriseManifestV1

        try:
            return EnterpriseManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == ENTERPRISE_API_KEY_FAMILY:
        try:
            return EnterpriseApiKeyManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-saas-rotation.v1":
        from keeper_manifest.core.models_saas_rotation import SaaSRotationManifestV1

        try:
            return SaaSRotationManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-secrets-sync.v1":
        from keeper_manifest.core.models_secrets_sync import SecretsSyncManifestV1

        try:
            return SecretsSyncManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "msp-target-admin-bootstrap.v1":
        from keeper_manifest.core.models_msp_target_admin_bootstrap import (
            load_msp_target_admin_bootstrap_manifest,
        )

        return load_msp_target_admin_bootstrap_manifest(document)

    if family == "keeper-privileged-access.v1":
        from keeper_manifest.core.models_privileged_access import PrivilegedAccessManifestV1

        try:
            return PrivilegedAccessManifestV1.model_validate(document)
        except (ValueError, TypeError) as exc:
            raise SchemaError(
                reason=f"typed validation failed: {exc}",
                next_action="fix the reported fields",
            ) from exc
    if family == "keeper-manifest-spec.v1":
        from keeper_manifest.core.models_keeper_manifest_spec import (
            load_keeper_manifest_spec,
        )

        return load_keeper_manifest_spec(document)
    private_manifest = _load_private_manifest(family, document)
    if private_manifest is not None:
        return private_manifest
    raise UnsupportedFamilyError(
        reason=(
            f"typed plan/load supports {PAM_FAMILY}, {VAULT_FAMILY}, "
            f"{SHARING_FAMILY}, {MSP_FAMILY}, {ENTERPRISE_FAMILY}, "
            f"{KSM_FAMILY}, {IDENTITY_FAMILY}, {EVENTS_FAMILY}, "
            f"{PAM_EXTENDED_FAMILY}, {EPM_FAMILY}, {TERRAFORM_FAMILY}, "
            f"{K8S_ESO_FAMILY}, {SIEM_FAMILY}, {NHI_FAMILY}, and "
            f"{AI_AGENT_FAMILY}, {MCP_ALLOWLIST_FAMILY}, {AGENTIC_SKILL_POLICY_FAMILY}, "
            f"{AGENT_MEMORY_POLICY_FAMILY}, {KEEPER_POLICY_FAMILY}, "
            f"{ROTATION_POLICY_FAMILY}, {EPM_POLICY_FAMILY}, "
            f"{WORKFLOW_FAMILY}, {SAAS_ROTATION_FAMILY}, {SECRETS_SYNC_FAMILY}, "
            f"{JIT_ACCESS_FAMILY}, {SCIM_FAMILY}, "
            f"{PRIVILEGED_ACCESS_FAMILY}, and packaged Commander 18.0.0 families only "
            f"(document declares {family!r})"
        ),
        next_action=(
            "use `keeper-manifest validate` for schema-only checks on other families; "
            "see docs/PAM_PARITY_PROGRAM.md"
        ),
    )


def _load_private_manifest(family: str, document: dict[str, Any]) -> Any | None:
    try:
        from keeper_manifest.core._private_families import load_private_manifest
    except ImportError:
        return None
    return load_private_manifest(family, document)


def dump_manifest(manifest: Manifest, *, fmt: str = "yaml") -> str:
    """Serialize a Manifest back to canonical YAML or JSON.

    Drops ``None`` fields so the output matches the hand-authored style.
    PAM-model-only extension keys (e.g. ``must_not_exist``) that are still at
    their empty-list default are also omitted; the JSON schema does not declare
    them and ``additionalProperties: false`` would cause ``keeper-manifest validate`` to
    reject the output.
    """
    data = manifest.model_dump(mode="json", exclude_none=True, by_alias=False)
    # Strip PAM-model-only keys that carry no information (empty-list default).
    # These keys are valid in hand-authored manifests and accepted by the Pydantic
    # model, but the JSON schema does not list them, so we must not emit them when
    # they are empty.
    for key in _PAM_MODEL_ONLY_SCHEMA_EXTENSION_KEYS:
        if data.get(key) == []:
            del data[key]
    if fmt == "json":
        return json.dumps(data, indent=2, sort_keys=False)
    if fmt == "yaml":
        import yaml

        return yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    raise ValueError(f"unsupported dump format: {fmt}")
