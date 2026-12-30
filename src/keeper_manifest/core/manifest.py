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
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

from keeper_manifest.core.errors import ManifestError, SchemaError, UnsupportedFamilyError
from keeper_manifest.core.models import Manifest
from keeper_manifest.core.models_apply_envelope import (
    APPLY_ENVELOPE_FAMILY,
    load_apply_envelope_manifest,
)
from keeper_manifest.core.redact import redact

try:
    from keeper_manifest.core.domains.ai.models_ai_agent import AI_AGENT_FAMILY
except ImportError:
    AI_AGENT_FAMILY = "ai-agent.v1"
try:
    from keeper_manifest.core.domains.ai.models_agent_memory_policy import (
        AGENT_MEMORY_POLICY_FAMILY,
        load_agent_memory_policy_manifest,
    )
except ImportError:
    AGENT_MEMORY_POLICY_FAMILY = "keeper-agent-memory-policy.v1"  # type: ignore[assignment]

    def load_agent_memory_policy_manifest(*_: object, **__: object) -> None:  # type: ignore[misc]
        return None


try:
    from keeper_manifest.core.domains.ai.models_agentic_skill_policy import (
        AGENTIC_SKILL_POLICY_FAMILY,
        load_agentic_skill_policy_manifest,
    )
except ImportError:
    AGENTIC_SKILL_POLICY_FAMILY = "keeper-agentic-skill-policy.v1"  # type: ignore[assignment]

    def load_agentic_skill_policy_manifest(*_: object, **__: object) -> None:  # type: ignore[misc]
        return None


from keeper_manifest.core.domains.enterprise.models_enterprise import ENTERPRISE_FAMILY
from keeper_manifest.core.domains.enterprise.models_enterprise_api_key import (
    ENTERPRISE_API_KEY_FAMILY,
    EnterpriseApiKeyManifestV1,
)

try:
    from keeper_manifest.core.domains.pam.models_epm import EPM_FAMILY
except ImportError:
    EPM_FAMILY = "keeper-epm.v1"
try:
    from keeper_manifest.core.domains.integrations.models_integrations_events import EVENTS_FAMILY
except ImportError:
    EVENTS_FAMILY = "keeper-integrations-events.v1"
try:
    from keeper_manifest.core.domains.integrations.models_integrations_identity import (
        IDENTITY_FAMILY,
    )
except ImportError:
    IDENTITY_FAMILY = "keeper-integrations-identity.v1"
try:
    from keeper_manifest.core.models_k8s_eso import K8S_ESO_FAMILY
except ImportError:
    K8S_ESO_FAMILY = "keeper-k8s-eso.v1"
try:
    from keeper_manifest.core.domains.integrations.models_mcp_allowlist import (
        MCP_ALLOWLIST_FAMILY,
        load_mcp_allowlist_manifest,
    )
except ImportError:
    MCP_ALLOWLIST_FAMILY = "keeper-mcp-allowlist.v1"  # type: ignore[assignment]

    def load_mcp_allowlist_manifest(*_: object, **__: object) -> None:  # type: ignore[misc]
        return None


try:
    from keeper_manifest.core.domains.ai.models_nhi import NHI_FAMILY
except ImportError:
    NHI_FAMILY = "nhi-agent.v1"
try:
    from keeper_manifest.core.domains.pam.models_pam_extended import PAM_EXTENDED_FAMILY
except ImportError:
    PAM_EXTENDED_FAMILY = "keeper-pam-extended.v1"
try:
    from keeper_manifest.core.domains.policy.models_policy import (
        KEEPER_POLICY_FAMILY,
        PolicyManifestV1,
    )
except ImportError:
    KEEPER_POLICY_FAMILY = "keeper-policy.v1"

    class PolicyManifestV1:  # type: ignore[no-redef]
        """Stub: shelved."""


try:
    from keeper_manifest.core.domains.pam.models_privileged_access import PRIVILEGED_ACCESS_FAMILY
except ImportError:
    PRIVILEGED_ACCESS_FAMILY = "keeper-privileged-access.v1"
try:
    from keeper_manifest.core.domains.pam.models_saas_rotation import SAAS_ROTATION_FAMILY
except ImportError:
    SAAS_ROTATION_FAMILY = "keeper-saas-rotation.v1"
try:
    from keeper_manifest.core.domains.pam.models_secrets_sync import SECRETS_SYNC_FAMILY
except ImportError:
    SECRETS_SYNC_FAMILY = "keeper-secrets-sync.v1"
try:
    from keeper_manifest.core.domains.integrations.models_email import EMAIL_FAMILY
except ImportError:
    EMAIL_FAMILY = "keeper-email.v1"
try:
    from keeper_manifest.core.domains.integrations.models_siem import SIEM_FAMILY
except ImportError:
    SIEM_FAMILY = "keeper-siem.v1"
try:
    from keeper_manifest.core.models_terraform import TERRAFORM_FAMILY
except ImportError:
    TERRAFORM_FAMILY = "keeper-terraform.v1"
try:
    from keeper_manifest.core.domains.pam.models_tunnel import TUNNEL_FAMILY
except ImportError:
    TUNNEL_FAMILY = "keeper-tunnel.v1"
from keeper_manifest.core.domains.vault.models_vault_sharing import (
    SHARING_FAMILY,
    SharingManifestV1,
    load_vault_sharing_manifest,
)

try:
    from keeper_manifest.core.domains.workflow.models_workflow import WORKFLOW_FAMILY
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
    get_in_memory_manifest,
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
    from keeper_manifest.core.domains.ai.models_agent_memory_policy import AgentMemoryPolicyManifest
    from keeper_manifest.core.domains.ai.models_agentic_skill_policy import (
        AgenticSkillPolicyManifest,
    )
    from keeper_manifest.core.domains.ai.models_ai_agent import AiAgentManifest
    from keeper_manifest.core.domains.ai.models_nhi import NhiAgentManifest
    from keeper_manifest.core.domains.compliance.models_pqc import PqcPolicyManifestV1
    from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1
    from keeper_manifest.core.domains.enterprise.models_scim import ScimManifestV1
    from keeper_manifest.core.domains.integrations.models_email import OutboundEmailManifestV1
    from keeper_manifest.core.domains.integrations.models_integrations_events import (
        EventsManifestV1,
    )
    from keeper_manifest.core.domains.integrations.models_integrations_identity import (
        IdentityManifestV1,
    )
    from keeper_manifest.core.domains.integrations.models_mcp_allowlist import McpAllowlistManifest
    from keeper_manifest.core.domains.integrations.models_siem import SiemManifestV1
    from keeper_manifest.core.domains.ksm.models_ksm import KsmManifestV1
    from keeper_manifest.core.domains.pam.models_epm import EpmManifestV1
    from keeper_manifest.core.domains.pam.models_pam_extended import PamExtendedManifestV1
    from keeper_manifest.core.domains.pam.models_privileged_access import PrivilegedAccessManifestV1
    from keeper_manifest.core.domains.pam.models_saas_rotation import SaaSRotationManifestV1
    from keeper_manifest.core.domains.pam.models_secrets_sync import SecretsSyncManifestV1
    from keeper_manifest.core.domains.pam.models_tunnel import TunnelManifestV1
    from keeper_manifest.core.domains.spiffe.models_spiffe import SpiffeBindingManifestV1
    from keeper_manifest.core.domains.workflow.models_workflow import WorkflowManifestV1
    from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1
    from keeper_manifest.core.models_terraform import TerraformIntegrationManifestV1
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
                    "see docs/capabilities/CAPABILITY_MATRIX.md for other families."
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
    in_memory = get_in_memory_manifest(path)
    if in_memory is not None:
        return load_declarative_manifest_document(in_memory, validate=validate)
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
    from keeper_manifest.core.domains.compliance.models_pqc import PqcPolicyManifestV1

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
    from keeper_manifest.core.domains.spiffe.models_spiffe import SpiffeBindingManifestV1

    result = load_declarative_manifest(source)
    if not isinstance(result, SpiffeBindingManifestV1):
        raise SchemaError(
            reason=f"Expected spiffe-binding.v1, got {type(result).__name__}",
            uid_ref=None,
            resource_type="spiffe-binding",
            next_action="Set schema: spiffe-binding.v1 in your manifest",
        )
    return result


class _DeclarativeOptionalLoaders:
    load_ai_agent_manifest: Any
    load_epm_manifest: Any
    load_events_manifest: Any
    load_identity_manifest: Any
    load_k8s_eso_manifest: Any
    load_nhi_manifest: Any
    load_pam_extended_manifest: Any
    load_siem_manifest: Any
    load_email_manifest: Any
    load_terraform_manifest: Any
    load_tunnel_manifest: Any


def _import_declarative_optional_loaders() -> _DeclarativeOptionalLoaders:
    loaders = _DeclarativeOptionalLoaders()
    try:
        from keeper_manifest.core.domains.ai.models_ai_agent import (
            load_ai_agent_manifest,  # stripped in public build
        )
    except ImportError:
        load_ai_agent_manifest = None  # type: ignore[assignment]
    loaders.load_ai_agent_manifest = load_ai_agent_manifest
    try:
        from keeper_manifest.core.domains.pam.models_epm import load_epm_manifest
    except ImportError:
        load_epm_manifest = None  # type: ignore[assignment]
    loaders.load_epm_manifest = load_epm_manifest
    try:
        from keeper_manifest.core.domains.integrations.models_integrations_events import (
            load_events_manifest,
        )
    except ImportError:
        load_events_manifest = None  # type: ignore[assignment]
    loaders.load_events_manifest = load_events_manifest
    try:
        from keeper_manifest.core.domains.integrations.models_integrations_identity import (
            load_identity_manifest,
        )
    except ImportError:
        load_identity_manifest = None  # type: ignore[assignment]
    loaders.load_identity_manifest = load_identity_manifest
    try:
        from keeper_manifest.core.models_k8s_eso import load_k8s_eso_manifest
    except ImportError:
        load_k8s_eso_manifest = None  # type: ignore[assignment]
    loaders.load_k8s_eso_manifest = load_k8s_eso_manifest
    try:
        from keeper_manifest.core.domains.ai.models_nhi import load_nhi_manifest
    except ImportError:
        load_nhi_manifest = None  # type: ignore[assignment]
    loaders.load_nhi_manifest = load_nhi_manifest
    try:
        from keeper_manifest.core.domains.pam.models_pam_extended import (
            load_pam_extended_manifest,  # stripped in public build
        )
    except ImportError:
        load_pam_extended_manifest = None  # type: ignore[assignment]
    loaders.load_pam_extended_manifest = load_pam_extended_manifest
    try:
        from keeper_manifest.core.domains.integrations.models_siem import load_siem_manifest
    except ImportError:
        load_siem_manifest = None  # type: ignore[assignment]
    loaders.load_siem_manifest = load_siem_manifest
    try:
        from keeper_manifest.core.domains.integrations.models_email import load_email_manifest
    except ImportError:
        load_email_manifest = None  # type: ignore[assignment]
    loaders.load_email_manifest = load_email_manifest
    try:
        from keeper_manifest.core.models_terraform import load_terraform_manifest
    except ImportError:
        load_terraform_manifest = None  # type: ignore[assignment]
    loaders.load_terraform_manifest = load_terraform_manifest
    try:
        from keeper_manifest.core.domains.pam.models_tunnel import load_tunnel_manifest
    except ImportError:
        load_tunnel_manifest = None  # type: ignore[assignment]
    loaders.load_tunnel_manifest = load_tunnel_manifest
    return loaders


def _typed_model_validate(document: dict[str, Any], model_cls: type[Any]) -> Any:
    try:
        return model_cls.model_validate(document)
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=f"typed validation failed: {exc}",
            next_action="fix the reported fields",
        ) from exc


def _load_pam_declarative_manifest(document: dict[str, Any]) -> Manifest:
    assert_preview_keys_allowed(document)
    try:
        return Manifest.model_validate(document)
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=f"typed validation failed: {exc}",
            next_action="fix the reported fields",
        ) from exc


def _load_declarative_core_families(family: str, document: dict[str, Any]) -> Any | None:
    from keeper_manifest.core.domains.ksm.models_ksm import KSM_FAMILY, load_ksm_manifest
    from keeper_manifest.core.msp_models import load_msp_manifest
    from keeper_manifest.core.vault_models import VAULT_FAMILY, load_vault_manifest

    if family == PAM_FAMILY:
        return _load_pam_declarative_manifest(document)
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
    return None


def _load_declarative_integration_families(
    family: str, document: dict[str, Any], loaders: _DeclarativeOptionalLoaders
) -> Any | None:
    integration_families: tuple[tuple[str, Any], ...] = (
        (IDENTITY_FAMILY, loaders.load_identity_manifest),
        (EVENTS_FAMILY, loaders.load_events_manifest),
        (PAM_EXTENDED_FAMILY, loaders.load_pam_extended_manifest),
        (EPM_FAMILY, loaders.load_epm_manifest),
        (TERRAFORM_FAMILY, loaders.load_terraform_manifest),
        (K8S_ESO_FAMILY, loaders.load_k8s_eso_manifest),
        (SIEM_FAMILY, loaders.load_siem_manifest),
        (EMAIL_FAMILY, loaders.load_email_manifest),
        (NHI_FAMILY, loaders.load_nhi_manifest),
        (AI_AGENT_FAMILY, loaders.load_ai_agent_manifest),
    )
    for family_key, loader in integration_families:
        if family == family_key and loader is not None:
            return loader(document)
    return None


def _load_declarative_agent_policy_families(family: str, document: dict[str, Any]) -> Any | None:
    if family == MCP_ALLOWLIST_FAMILY:
        return load_mcp_allowlist_manifest(document)
    if family == AGENTIC_SKILL_POLICY_FAMILY:
        return load_agentic_skill_policy_manifest(document)
    if family == AGENT_MEMORY_POLICY_FAMILY:
        return load_agent_memory_policy_manifest(document)
    if family == KEEPER_POLICY_FAMILY:
        try:
            from keeper_manifest.core.domains.policy.models_policy import load_policy_manifest

            return load_policy_manifest(document)
        except ImportError:
            pass
    return None


def _load_declarative_tunnel_family(
    family: str, document: dict[str, Any], loaders: _DeclarativeOptionalLoaders
) -> Any | None:
    if family == TUNNEL_FAMILY and loaders.load_tunnel_manifest is not None:
        return loaders.load_tunnel_manifest(document)
    return None


def _declarative_model_validate_loader(
    module_path: str, class_name: str
) -> Callable[[dict[str, Any]], Any]:
    def _load(document: dict[str, Any]) -> Any:
        from importlib import import_module

        module = import_module(module_path)
        return _typed_model_validate(document, getattr(module, class_name))

    return _load


_DECLARATIVE_MODEL_VALIDATE_LOADERS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "ai-act-profile.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_ai_act", "AiActProfileManifestV1"
    ),
    "keeper-ai-policy.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_ai_policy", "AiPolicyManifestV1"
    ),
    "ai-token.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_ai_token", "AiTokenManifestV1"
    ),
    "cmmc-profile.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_cmmc", "CmmcProfileManifestV1"
    ),
    "dora-profile.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_dora", "DoraProfileManifestV1"
    ),
    "pqc-policy.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_pqc", "PqcPolicyManifestV1"
    ),
    "itsm-approval-gate.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_itsm_gate", "ItsmApprovalGateManifestV1"
    ),
    "slack-approval-gate.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_slack_gate", "SlackApprovalGateManifestV1"
    ),
    "mcp-secrets-binding.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_mcp", "McpSecretsBindingManifestV1"
    ),
    "spiffe-binding.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_spiffe", "SpiffeBindingManifestV1"
    ),
    "workflow-gate.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_workflow_gate", "WorkflowGateManifestV1"
    ),
    "ai-agent-trust-chain.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_trust_chain", "TrustChainManifestV1"
    ),
    "pam-connection-profile.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_connection_profile", "PamConnectionProfileManifestV1"
    ),
    "db-access-policy.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_db_access", "DbAccessPolicyManifestV1"
    ),
    "gateway-ha.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_gateway_ha", "GatewayHaManifestV1"
    ),
    "keeper-tunnel.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_tunnel", "TunnelManifestV1"
    ),
    "pipeline-ephemeral-environment.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_pipeline_env", "PipelineEphemeralManifestV1"
    ),
    "cloud-jit.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_cloud_jit", "CloudJitManifestV1"
    ),
    "compliance-bundle.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_compliance", "ComplianceBundleManifestV1"
    ),
    "cspm-remediation.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_cspm", "CspmRemediationManifestV1"
    ),
    "continuous-evidence-stream.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_evidence_stream", "ContinuousEvidenceStreamManifestV1"
    ),
    "secret-scanner-bridge.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_secret_scanner", "SecretScannerBridgeManifestV1"
    ),
    "device-approval.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_device_approval", "DeviceApprovalManifestV1"
    ),
    "keeper-automator.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_automator", "AutomatorManifestV1"
    ),
    "keeper-drive.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_keeper_drive", "KeeperDriveManifestV1"
    ),
    "keeper-agent-kit.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_agent_kit", "AgentKitManifestV1"
    ),
    "rotation-policy.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_rotation", "RotationPolicyManifestV1"
    ),
    "jit-access.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_jit", "JitManifestV1"
    ),
    "epm-policy.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_epm", "EpmPolicyManifestV1"
    ),
    "keeper-workflow.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_workflow", "WorkflowManifestV1"
    ),
    "keeper-scim.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_scim", "ScimManifestV1"
    ),
    "keeper-enterprise.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_enterprise", "EnterpriseManifestV1"
    ),
    ENTERPRISE_API_KEY_FAMILY: lambda document: _typed_model_validate(
        document, EnterpriseApiKeyManifestV1
    ),
    "keeper-saas-rotation.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_saas_rotation", "SaaSRotationManifestV1"
    ),
    "keeper-secrets-sync.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_secrets_sync", "SecretsSyncManifestV1"
    ),
    "keeper-privileged-access.v1": _declarative_model_validate_loader(
        "keeper_manifest.core.models_privileged_access", "PrivilegedAccessManifestV1"
    ),
}


def _load_declarative_model_validate_family(family: str, document: dict[str, Any]) -> Any | None:
    loader = _DECLARATIVE_MODEL_VALIDATE_LOADERS.get(family)
    if loader is None:
        return None
    return loader(document)


def _load_declarative_tail_families(family: str, document: dict[str, Any]) -> Any | None:
    if family == "msp-target-admin-bootstrap.v1":
        from keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap import (
            load_msp_target_admin_bootstrap_manifest,
        )

        return load_msp_target_admin_bootstrap_manifest(document)
    if family == "keeper-manifest-spec.v1":
        from keeper_manifest.core.domains.spec.models_keeper_manifest_spec import (
            load_keeper_manifest_spec,
        )

        return load_keeper_manifest_spec(document)
    return None


def _try_load_declarative_by_family(
    family: str, document: dict[str, Any], loaders: _DeclarativeOptionalLoaders
) -> Any | None:
    for loader_fn in (
        lambda: _load_declarative_core_families(family, document),
        lambda: _load_declarative_integration_families(family, document, loaders),
        lambda: _load_declarative_agent_policy_families(family, document),
        lambda: _load_declarative_tunnel_family(family, document, loaders),
        lambda: _load_declarative_model_validate_family(family, document),
        lambda: _load_declarative_tail_families(family, document),
    ):
        result = loader_fn()
        if result is not None:
            return result
    return None


def _raise_unsupported_declarative_family(family: str) -> NoReturn:
    from keeper_manifest.core.domains.ksm.models_ksm import KSM_FAMILY
    from keeper_manifest.core.vault_models import VAULT_FAMILY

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
            "see docs/capabilities/CAPABILITY_MATRIX.md"
        ),
    )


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
    loaders = _import_declarative_optional_loaders()
    document = read_manifest_document_string(raw, suffix=suffix)
    if not validate:
        raise ManifestError(
            reason="load_declarative_manifest_string requires validate=True",
            next_action="parse with read_manifest_document_string then validate_manifest",
        )
    family = validate_manifest(_validation_document_for_load(document))
    loaded = _try_load_declarative_by_family(family, document, loaders)
    if loaded is not None:
        return loaded
    private_manifest = _load_private_manifest(family, document)
    if private_manifest is not None:
        return private_manifest
    _raise_unsupported_declarative_family(family)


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
