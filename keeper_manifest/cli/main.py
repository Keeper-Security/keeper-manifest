# ruff: noqa: F401
"""Keeper Manifest CLI — entry-point module for ``keeper-manifest``.

This module is the single import target for ``keeper_manifest.cli:main`` (see ``pyproject.toml``
``[project.scripts]``).  It owns the Click root group, shared plan/apply
dispatch helpers, and public compatibility aliases; focused command bodies live
in sibling ``cmd_*`` modules.

Module layout (top → bottom):

    1.  Imports + module-level constants (~lines 27–270).
    2.  Top-level Click group ``main`` and global options.
    3.  Shared provider construction + plan/apply dispatch helpers.
    4.  Local commands still awaiting extraction (live-smoke, mcp, refusal,
        panic-revoke).
    5.  ``main.add_command(...)`` registrations for focused ``cmd_*`` modules.
Shared helper index (grep targets):

    Provider construction + plan-context loaders (``_make_provider``,
        ``_serialise_first_manifest``, ``_load_plan_context``, ``_build_plan``)
    Per-family change builders (``_build_jit_policy_changes``,
        ``_build_rotation_policy_changes``, etc.) — called from ``_build_plan``.

Subcommand index (grep targets):

    doctor          — Python, keepercommander, package version, key env vars
    orient          — Compact agent orientation (commands + pointers)
    validate        — JSON Schema (all families); vault graph + optional online
    export          — Commander JSON export → declarative YAML manifest
    discover        — Unmanaged PAM resources → skeleton YAML
    plan            — Compute + render a plan (mock or commander)
    import          — Adopt unmanaged matching records, write ownership markers
    diff            — Plan + field-by-field render
    apply           — Execute a plan via the selected provider
    report          — Read-only Commander reports (JSON, redacted)
    keeper-run      — Commander passthrough with redaction + exit-code passthrough
    run             — Agent identity broker: ai-token.v1 → scoped creds → exec child
    bundle          — Composable manifest bundle helpers
    scan            — On-demand secret scan / scope analyser
    shim-info       — Show shim library wiring
    live-smoke      — Bootstrap → login → apply → diff → cleanup against a live tenant
    mcp serve       — Start the MCP stdio server
    drift-watch     — Long-running drift detector daemon (preview-gated)
    spiffe-verify   — Validate a JWT-SVID against a spiffe-binding.v1 manifest
    verify          — Cross-manifest reference + ownership audit
    audit           — Append + verify the cryptographic audit chain
    pre-commit      — Git hook: scan staged diffs for secrets (Capability 5)

Exit codes (uniform across all subcommands):

    0  success, clean / no changes
    1  unexpected error
    2  validation error  ──┐
                            ├── exit 2 is intentionally overloaded; the calling
    2  changes present  ──┘   subcommand disambiguates (see ``EXIT_CHANGES`` /
                              ``EXIT_SCHEMA`` constants below).
    3  unresolved uid_ref / cycle
    4  plan produced conflicts (non-zero actionable conflicts)
    5  capability / provider error
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shlex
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

_LOG = get_logger(__name__)

EXIT_OK = 0
EXIT_GENERIC = 1


@dataclass(frozen=True)
class ApplyOptions:
    """Options for applying a manifest through the in-process library path."""

    allow_delete: bool = False
    auto_approve: bool = False
    dry_run: bool = False
    allow_plaintext_credentials: bool = False
    ack_sealed: bool = False
    folder_uid: str | None = None
    confirm: Callable[[str], bool] | None = None


# Exit code 2 is intentionally overloaded per DOR (DELIVERY_PLAN.md + ARCHITECTURE.md):
#   - `plan` / `diff`: 2 = "changes present" (actionable, not a failure)
#   - `validate`: 2 = "schema invalid" (failure)
# Operators distinguish via the subcommand. Do NOT split these into
# different numbers without a spec update — CI pipelines depend on 2.
EXIT_CHANGES = 2
EXIT_SCHEMA = 2
EXIT_REF = 3
EXIT_CONFLICT = 4
EXIT_CAPABILITY = 5


def _clear_merged_manifest_context(ctx: click.Context) -> None:
    if ctx.obj is None:
        ctx.obj = {}
    for key in (
        "_manifest_include_paths",
        "_manifest_workdir",
        "_merged_manifest_base_path",
        "_merged_manifest_document",
        "_merged_lock_intents",
    ):
        ctx.obj.pop(key, None)


def _write_manifest_document_tmp(document: Mapping[str, Any], *, suffix: str) -> Path:
    import tempfile  # noqa: PLC0415

    import yaml as _yaml  # noqa: PLC0415

    suffix = suffix if suffix in {".yaml", ".yml", ".json"} else ".yaml"
    fd, tmp_path = tempfile.mkstemp(
        prefix=".km-merged-",
        suffix=suffix,
        dir=tempfile.gettempdir(),
    )
    tmp = Path(tmp_path)
    os.chmod(tmp, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        if suffix == ".json":
            json.dump(dict(document), handle, indent=2)
        else:
            _yaml.safe_dump(dict(document), handle, sort_keys=False, allow_unicode=True)
    import atexit  # noqa: PLC0415

    atexit.register(tmp.unlink, missing_ok=True)
    ctx = click.get_current_context(silent=True)
    if ctx is not None:
        ctx.call_on_close(lambda path=tmp: path.unlink(missing_ok=True))
    return tmp


def _prepare_manifest_source(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    *,
    materialize: bool = False,
) -> tuple[Path, Path, Path | None]:
    """Resolve a single manifest path or merged ``--include`` paths for plan/apply."""
    if ctx.obj is None:
        ctx.obj = {}
    _clear_merged_manifest_context(ctx)
    if include_paths:
        if manifest_path is not None:
            raise click.UsageError("use either MANIFEST_PATH or --include, not both")
        paths = tuple(include_paths)
    elif manifest_path is not None:
        ctx.obj["_manifest_workdir"] = manifest_path.parent
        return manifest_path, manifest_path.parent, None
    else:
        raise click.UsageError("missing MANIFEST_PATH or at least one --include")

    document, lock_intents = read_and_merge_manifest_documents_with_locks(paths)
    base_path = paths[0]
    ctx.obj["_manifest_include_paths"] = paths
    ctx.obj["_manifest_workdir"] = base_path.parent
    if materialize:
        raw_document = merge_manifest_documents(paths)
        temp_path = _write_manifest_document_tmp(
            raw_document,
            suffix=base_path.suffix or ".yaml",
        )
        return temp_path, base_path.parent, temp_path

    ctx.obj["_merged_manifest_base_path"] = base_path
    ctx.obj["_merged_manifest_document"] = document
    ctx.obj["_merged_lock_intents"] = lock_intents
    return base_path, base_path.parent, None


def _scan_credential_leakage(manifest_path: Path) -> tuple[bool, list[Any]]:
    """Return sealed status and plain-text credential findings for a manifest."""
    import yaml as _yaml

    from keeper_manifest.core.sealed import find_credential_values, is_sealed

    raw = _yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        return False, []
    return is_sealed(raw, manifest_path), find_credential_values(raw)


def _enforce_plaintext_credentials_allowed(
    manifest_path: Path,
    *,
    allow_plaintext_credentials: bool = False,
    quiet: bool = False,
) -> bool:
    """Fail closed for unsealed manifests with plain-text credentials."""
    try:
        sealed, findings = _scan_credential_leakage(manifest_path)
    except Exception as exc:  # noqa: BLE001
        raise CapabilityError(
            reason="plaintext credential scan failed",
            next_action=(
                "fix the manifest so it can be scanned, or pass "
                "--allow-plaintext-credentials only after manual review"
            ),
            context={"error_type": type(exc).__name__},
        ) from exc
    if not findings:
        return sealed
    if not quiet:
        _emit_credential_leakage_warning(manifest_path, sealed=sealed, findings=findings)
    if sealed or allow_plaintext_credentials:
        return sealed
    raise CapabilityError(
        reason=(
            "Manifest contains plaintext credentials. Seal the manifest with "
            "`keeper-manifest seal` or pass --allow-plaintext-credentials to override"
        ),
        next_action=(
            "use generate, KSM/env refs, sealed seed flow, or rerun with "
            "--allow-plaintext-credentials after explicit review"
        ),
        context={"finding_count": len(findings)},
    )


def _warn_credential_leakage(manifest_path: Path, *, quiet: bool = False) -> bool:
    """Scan *manifest_path* for plain-text credential values and emit warnings.

    Returns True if the manifest is sealed (``sealed: true`` or sealed filename
    convention), False otherwise.  Always emits warnings to stderr when
    plain-text values are found and the manifest is NOT sealed — a sealed
    manifest's warnings are informational only (operator has acknowledged risk).
    """
    try:
        sealed, findings = _scan_credential_leakage(manifest_path)
        if not findings:
            return sealed
        if quiet:
            return sealed
        _emit_credential_leakage_warning(manifest_path, sealed=sealed, findings=findings)
        return sealed
    except Exception:  # noqa: BLE001 - intentional broad catch: scan warning must not crash command
        return False


def _resolve_credential_refs_to_tmpfile(manifest_path: Path) -> Path:
    """If *manifest_path* contains any credential refs, resolve them and return
    a path to a temporary file containing the resolved manifest.

    Returns *manifest_path* unchanged when no refs are present.
    The temp file is written to the OS temp directory so resolved secrets never
    land beside a repository manifest.

    Credential values are never logged or printed.  The temp file is
    world-read-protected (mode 0o600).
    """
    fd: int | None = None
    tmp_path_obj: Path | None = None
    try:
        import tempfile  # noqa: PLC0415

        import yaml as _yaml  # noqa: PLC0415

        from keeper_manifest.core.credential_refs import (  # noqa: PLC0415
            CredentialResolver,
            has_credential_refs,
            resolve_manifest_credentials,
        )

        raw = _yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict) or not has_credential_refs(raw):
            return manifest_path

        resolver = CredentialResolver()
        resolved = resolve_manifest_credentials(raw, resolver)

        # Write to OS temp dir (not beside the manifest) so secrets never land
        # in the repository working tree. Use try/finally in callers for eager
        # cleanup; atexit handles the normal-exit case as a belt-and-suspenders.
        import os as _os  # noqa: PLC0415

        suffix = manifest_path.suffix or ".yaml"
        fd, tmp_path = tempfile.mkstemp(
            prefix=".km-resolved-",
            suffix=suffix,
            dir=tempfile.gettempdir(),
        )
        tmp_path_obj = Path(tmp_path)
        _os.chmod(tmp_path_obj, 0o600)
        with _os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = None
            _yaml.dump(resolved, fh, default_flow_style=False, sort_keys=False, allow_unicode=True)

        import atexit  # noqa: PLC0415

        atexit.register(tmp_path_obj.unlink, missing_ok=True)
        ctx = click.get_current_context(silent=True)
        if ctx is not None:
            ctx.call_on_close(lambda path=tmp_path_obj: path.unlink(missing_ok=True))

        return tmp_path_obj

    except Exception as exc:  # noqa: BLE001
        if fd is not None:
            os.close(fd)
        if tmp_path_obj is not None:
            tmp_path_obj.unlink(missing_ok=True)
        click.echo(f"credential-ref resolution failed: {redact(str(exc))}", err=True)
        sys.exit(EXIT_GENERIC)


if not hasattr(MockProvider, "adopt_managed_companies"):
    setattr(MockProvider, "adopt_managed_companies", _mock_adopt_managed_companies)
if not hasattr(CommanderCliProvider, "adopt_managed_companies"):
    setattr(CommanderCliProvider, "adopt_managed_companies", _commander_adopt_managed_companies)


PlanLoadBundle = _plan_context.PlanLoadBundle
_discover_optional_plan_state = _plan_context._discover_optional_plan_state
_epm_policy_live_rules_from_snapshot = _plan_context._epm_policy_live_rules_from_snapshot
_vault_live_inputs = _plan_context._vault_live_inputs


def _sync_plan_context_provider_globals() -> None:
    setattr(_plan_context, "MockProvider", MockProvider)
    setattr(_plan_context, "KsmMockProvider", KsmMockProvider)
    setattr(_plan_context, "CommanderCliProvider", CommanderCliProvider)
    setattr(_plan_context, "CommanderServiceProvider", CommanderServiceProvider)


def _make_provider(*args: Any, **kwargs: Any) -> Any:
    _sync_plan_context_provider_globals()
    return _plan_context._make_provider(*args, **kwargs)


def _serialise_first_manifest(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return _plan_context._serialise_first_manifest(*args, **kwargs)


def _load_plan_context(ctx: click.Context, manifest_path: Path) -> PlanLoadBundle:
    _sync_plan_context_provider_globals()
    return _plan_context._load_plan_context(
        ctx,
        manifest_path,
        make_provider=_make_provider,
    )


def _activate_ksm_login_helper(record_uid: str) -> None:
    """Wire ``KsmLoginHelper`` for the in-process Commander session.

    Sets ``KEEPER_MANIFEST_LOGIN_HELPER=ksm`` and
    ``KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<record_uid>`` so the existing
    helper-resolution path in ``_commander_mixins/transport.py::_get_keeper_params``
    picks up the KSM-stashed admin creds without operator-side env shimming.

    This is a thin convenience over the long-standing env-var pattern (used
    by ``msp-target-admin-bootstrap.v1``); the flag spelled out at the CLI is
    discoverable for operators who haven't read the credential-handling docs.
    Existing exports win — passing the flag with the env var already set is a
    no-op, since the explicit operator-side value should not be silently
    overridden.
    """
    os.environ.setdefault("KEEPER_MANIFEST_LOGIN_HELPER", "ksm")
    os.environ.setdefault("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", record_uid)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(package_name="keeper-manifest")
@click.option(
    "--provider",
    type=click.Choice(["mock", "commander", "service"]),
    default="mock",
    envvar="KEEPER_MANIFEST_PROVIDER",
    show_default=True,
)
@click.option(
    "--folder-uid", default=None, help="Keeper shared-folder UID scope (for commander provider)"
)
@click.option(
    "--ksm-creds-record-uid",
    "ksm_creds_record_uid",
    default=None,
    help=(
        "Load Commander admin credentials (login + password + oneTimeCode) "
        "from this KSM record UID. Equivalent to exporting "
        "KEEPER_MANIFEST_LOGIN_HELPER=ksm and "
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<uid>. Lets `apply --provider "
        "commander` run headlessly from CI / subagent contexts where the OS "
        "keychain (where Commander stashes clone_code by default) is not "
        "reachable. The KSM record must carry typed fields `login`, "
        "`password`, and `oneTimeCode` — same shape `msp-target-admin-bootstrap.v1` "
        "writes."
    ),
)
@click.pass_context
def main(
    ctx: click.Context,
    provider: str,
    folder_uid: str | None,
    ksm_creds_record_uid: str | None,
) -> None:
    """Keeper Manifest.

    \b
    Exit codes:
      0  success / clean plan (no changes)
      1  unexpected error
      2  schema invalid (validate) OR changes present (plan/diff) — disambiguate by subcommand
      3  unresolved uid_ref or dependency cycle
      4  plan has conflicts (use --json to inspect changes[*].reason)
      5  provider / capability error (stderr carries next_action)
    """
    ctx.ensure_object(dict)
    configure_json_logging()
    ctx.obj["provider"] = provider
    ctx.obj["folder_uid"] = folder_uid
    ctx.obj["ksm_creds_record_uid"] = ksm_creds_record_uid
    if ksm_creds_record_uid:
        _activate_ksm_login_helper(ksm_creds_record_uid)
    _warn_if_ci_default_provider(ctx)
    ctx.obj["renderer"] = RichRenderer()
    ctx.obj["correlation_id"] = set_correlation_id()


def _warn_if_ci_default_provider(ctx: click.Context) -> None:
    """Warn CI callers when they are using the safe offline provider implicitly."""
    if not (
        os.environ.get("CI") or os.environ.get("GITHUB_ACTIONS") or os.environ.get("GITLAB_CI")
    ):
        return
    if ctx.get_parameter_source("provider") is not ParameterSource.DEFAULT:
        return
    click.echo(
        "⚠  keeper-manifest: running in CI with --provider mock (offline).\n"
        "   Pass --provider commander for live writes.\n"
        "   Set KEEPER_MANIFEST_PROVIDER=commander to silence this warning.",
        err=True,
    )


def dispatch_main(
    ctx: click.Context,
    provider: str,
    folder_uid: str | None,
    ksm_creds_record_uid: str | None = None,
) -> None:
    """Initialize a Click context for public in-process CLI consumers."""
    ctx.ensure_object(dict)
    configure_json_logging()
    ctx.obj["provider"] = provider
    ctx.obj["folder_uid"] = folder_uid
    ctx.obj["ksm_creds_record_uid"] = ksm_creds_record_uid
    if ksm_creds_record_uid:
        _activate_ksm_login_helper(ksm_creds_record_uid)
    ctx.obj["renderer"] = RichRenderer()
    ctx.obj["correlation_id"] = set_correlation_id()
    log_event(
        _LOG,
        "cli.start",
        provider=provider,
        folder_uid_set=folder_uid is not None,
        command=ctx.invoked_subcommand or "",
    )


_dispatch_main = dispatch_main


def _apply_manifest(manifest_path: Path, provider: str, options: ApplyOptions) -> int:
    """In-process apply entry point used by the shim library."""
    with click.Context(main) as ctx:
        dispatch_main(ctx, provider, options.folder_uid)
        return _apply_manifest_with_context(ctx, manifest_path, options)


def _apply_manifest_with_context(
    ctx: click.Context,
    manifest_path: Path,
    options: ApplyOptions,
) -> int:
    """Core apply logic; returns an int exit code (catches SystemExit internally)."""
    try:
        _run_apply_command_body(ctx, manifest_path, options)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1
    return EXIT_OK


def _run_apply_command_body(
    ctx: click.Context,
    manifest_path: Path,
    options: ApplyOptions,
) -> None:
    """Shared body between the apply Click command and _apply_manifest_with_context."""
    try:
        is_sealed = _enforce_plaintext_credentials_allowed(
            manifest_path,
            allow_plaintext_credentials=options.allow_plaintext_credentials,
        )
    except CapabilityError as exc:
        _echo_capability_error("security error", exc)
        sys.exit(EXIT_CAPABILITY)
    if is_sealed and not options.ack_sealed and not options.dry_run:
        _emit_sealed_manifest_ack_required()
        sys.exit(EXIT_GENERIC)

    # ── keeper-manifest-spec.v1 — short-circuit before standard plan/apply ─
    try:
        _typed_early = load_declarative_manifest(manifest_path)
    except Exception:
        _typed_early = None
    if isinstance(_typed_early, KeeperManifestSpecManifestV1):
        from keeper_manifest.providers.keeper_manifest_spec_provider import (
            spec_provider_for_cli as _spec_provider_for_cli,
        )

        _provider_name = ctx.obj.get("provider", "mock")
        try:
            _spec_provider = _spec_provider_for_cli(
                provider_name=_provider_name,
                manifest_name=_typed_early.name,
                folder_uid=ctx.obj.get("folder_uid"),
            )
        except CapabilityError as _exc:
            _echo_capability_error("capability error", _exc)
            sys.exit(EXIT_CAPABILITY)
        try:
            _spec_outcomes = _spec_provider.apply(_typed_early, dry_run=options.dry_run)
        except CapabilityError as _exc:
            _echo_capability_error("provider error", _exc)
            sys.exit(EXIT_CAPABILITY)
        click.echo(ctx.obj["renderer"].render_outcomes(_spec_outcomes))
        sys.exit(EXIT_OK)
    # ─────────────────────────────────────────────────────────────────────────

    plan_obj = _build_plan(ctx, manifest_path, allow_delete=options.allow_delete)
    bundle = ctx.obj["_plan_bundle"]
    if options.dry_run:
        click.echo(ctx.obj["renderer"].render_plan(plan_obj))
        if bundle.k8s_eso is not None:
            if ctx.obj.get("provider") != "mock":
                try:
                    K8sEsoProvider().apply_plan(plan_obj, dry_run=True)
                except CapabilityError as exc:
                    _echo_capability_error("provider error", exc)
                    sys.exit(EXIT_CAPABILITY)
            sys.exit(EXIT_OK)
        if bundle.terraform is not None:
            if ctx.obj.get("provider") != "mock":
                try:
                    TerraformProvider(workdir=manifest_path.parent).apply_plan(
                        plan_obj, dry_run=True
                    )
                except CapabilityError as exc:
                    _echo_capability_error("provider error", exc)
                    sys.exit(EXIT_CAPABILITY)
            sys.exit(EXIT_OK)
        sys.exit(_exit_from_plan(plan_obj))
    click.echo(ctx.obj["renderer"].render_plan(plan_obj))
    if plan_obj.is_clean:
        click.echo("nothing to do.")
        sys.exit(EXIT_OK)
    if plan_obj.conflicts and not options.allow_delete:
        for conflict in plan_obj.conflicts:
            if conflict.reason:
                click.echo(f"conflict: {conflict.reason}", err=True)
        click.echo(f"{len(plan_obj.conflicts)} conflict(s) must be resolved first.", err=True)
        sys.exit(EXIT_CONFLICT)
    if not options.auto_approve and not options.dry_run:
        if options.confirm is not None:
            if not options.confirm("Proceed?"):
                raise click.Abort()
        else:
            click.confirm("Proceed?", abort=True)
    provider_obj = bundle.provider
    try:
        outcomes = _dispatch_apply_plan(
            bundle,
            provider_obj,
            plan_obj,
            provider_name=str(ctx.obj.get("provider", "mock")),
            manifest_path=manifest_path,
            dry_run=options.dry_run,
        )
    except CapabilityError as exc:
        _echo_capability_error("provider error", exc)
        sys.exit(EXIT_CAPABILITY)
    click.echo(ctx.obj["renderer"].render_outcomes(outcomes))
    sys.exit(EXIT_OK)


# ---------------------------------------------------------------------------
# shared helpers


def _build_plan(ctx: click.Context, manifest_path: Path, *, allow_delete: bool) -> Plan:
    bundle = _load_plan_context(ctx, manifest_path)
    ctx.obj["_plan_bundle"] = bundle
    capability_subject: (
        Manifest
        | VaultManifestV1
        | SharingManifestV1
        | MspManifestV1
        | IdentityManifestV1
        | KsmManifestV1
        | EventsManifestV1
        | PamExtendedManifestV1
        | EpmManifestV1
        | EpmPolicyManifestV1
        | TerraformIntegrationManifestV1
        | K8sEsoManifestV1
        | SiemManifestV1
        | NhiAgentManifest
        | AiAgentManifest
        | WorkflowManifestV1
        | SaaSRotationManifestV1
        | RotationPolicyManifestV1
        | JitManifestV1
        | ScimManifestV1
        | EnterpriseManifestV1
        | PrivilegedAccessManifestV1
        | AiActProfileManifestV1
        | AiPolicyManifestV1
        | AiTokenManifestV1
        | CmmcProfileManifestV1
        | DoraProfileManifestV1
        | PqcPolicyManifestV1
        | ItsmApprovalGateManifestV1
        | SlackApprovalGateManifestV1
        | McpSecretsBindingManifestV1
        | SpiffeBindingManifestV1
        | WorkflowGateManifestV1
        | TrustChainManifestV1
        | PamConnectionProfileManifestV1
        | DbAccessPolicyManifestV1
        | GatewayHaManifestV1
        | TunnelManifestV1
        | PipelineEphemeralManifestV1
        | CloudJitManifestV1
        | ComplianceBundleManifestV1
        | CspmRemediationManifestV1
        | ContinuousEvidenceStreamManifestV1
        | SecretScannerBridgeManifestV1
        | DeviceApprovalManifestV1
        | AutomatorManifestV1
        | KeeperDriveManifestV1
        | AgentKitManifestV1
        | PolicyManifestV1
    )
    try:
        changes, capability_subject = _dispatch_plan_changes(
            ctx,
            manifest_path,
            bundle,
            allow_delete=allow_delete,
        )
    except OwnershipError as exc:
        click.echo(f"ownership error: {exc}", err=True)
        sys.exit(EXIT_CAPABILITY)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)

    # Surface provider capability gaps as CONFLICT rows so plan / dry-run /
    # apply are behaviourally identical (DELIVERY_PLAN.md: "plan == apply
    # --dry-run"). Without this, CommanderCliProvider.apply_plan would only
    # raise at real-apply time — operators would see green plans.
    try:
        capability_gaps = bundle.provider.unsupported_capabilities(capability_subject)
    except AttributeError:
        # Older third-party providers may not implement the hook; treat
        # as "no gaps" rather than breaking their integration.
        capability_gaps = []
    for reason in capability_gaps:
        changes.insert(
            0,
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=None,
                resource_type="capability",
                title="unsupported-by-provider",
                reason=reason,
            ),
        )

    plan_obj = core_build_plan(bundle.manifest_name, changes, bundle.order)
    setattr(plan_obj, "allow_delete", allow_delete)
    if bundle.k8s_eso is not None:
        setattr(plan_obj, "_k8s_eso_manifest", bundle.k8s_eso)
    elif bundle.terraform is not None:
        setattr(plan_obj, "_terraform_manifest", bundle.terraform)
    _enforce_lock_gate(ctx, plan_obj, manifest_path)
    return plan_obj


def _enforce_lock_gate(ctx: click.Context, plan_obj: Plan, manifest_path: Path) -> None:
    """Apply :func:`check_plan_against_locks` to *plan_obj* and bail on violation.

    Reads ``__lock_intents__`` off ``ctx.obj`` (populated by ``_load_plan_context``
    when a manifest carries any ``lock:`` block) and invokes the gate. The
    ``KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1`` env-var downgrades enforcement to
    warn-mode for the ``plan`` / ``diff`` paths only — apply remains strict.
    """
    intents = ctx.obj.get("_lock_intents") or {}
    if not intents:
        return
    from keeper_manifest.core.errors import LockedResourceError
    from keeper_manifest.core.locks import check_plan_against_locks

    mode_override: Literal["enforce", "warn", "off"] | None = None
    if (
        ctx.obj.get("_lock_plan_warn_only")
        and os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"
    ):
        mode_override = "warn"

    try:
        check_plan_against_locks(
            plan_obj,
            intents,
            manifest_path=str(manifest_path),
            mode_override=mode_override,
        )
    except LockedResourceError as exc:
        _echo_capability_error("lock error", exc)
        sys.exit(EXIT_CAPABILITY)
    except NotImplementedError as exc:
        click.echo(f"capability error: {redact(str(exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)


def _maybe_seed_mock_from_state_manifest(
    ctx: click.Context,
    state_from: Path | None,
    target_manifest_path: Path,
) -> None:
    """Hydrate MockProvider memory from ``state-from`` before planning the target.

    Seeding intentionally supports ``keeper-vault.v1`` only today — the motivating
    case is Craig-review offline lock demos built on omit-based DELETE plates.
    """
    if state_from is None:
        return
    resolved_seed = state_from.expanduser().resolve()
    if not resolved_seed.is_file():
        click.echo(
            f"capability error: --state-from path does not exist ({state_from})",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    if ctx.obj.get("provider", "mock") != "mock":
        click.echo(
            "capability error: state-from is mock-only (--state-from seeds the offline "
            "MockProvider); next_action: use `--provider mock` or omit --state-from",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)

    include_context = {
        key: ctx.obj.pop(key, None)
        for key in (
            "_manifest_include_paths",
            "_merged_manifest_base_path",
            "_merged_manifest_document",
            "_merged_lock_intents",
        )
    }
    try:
        seed_plan = _build_plan(ctx, resolved_seed, allow_delete=True)
        bundle = ctx.obj["_plan_bundle"]
    finally:
        for key, value in include_context.items():
            if value is not None:
                ctx.obj[key] = value
    if bundle.vault is None:
        click.echo(
            "capability error: --state-from seeding supports keeper-vault.v1 manifests "
            "only (offline lock/delete demos against MockProvider vault state); "
            "next_action: use a keeper-vault YAML or omit --state-from",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)

    bundle.provider.apply_plan(seed_plan, dry_run=False)

    mock_provider = bundle.provider
    if isinstance(mock_provider, MockProvider):
        mock_provider.restamp_managed_manifest_name(target_manifest_path.stem)

    ctx.obj.pop("_plan_bundle", None)
    ctx.obj.pop("_lock_intents", None)


def _load_spec_state_manifest_for_mock(
    ctx: click.Context,
    state_from: Path | None,
) -> KeeperManifestSpecManifestV1 | None:
    """Load ``--state-from`` for keeper-manifest-spec mock plan/diff."""
    if state_from is None:
        return None
    resolved_seed = state_from.expanduser().resolve()
    if not resolved_seed.is_file():
        click.echo(
            f"capability error: --state-from path does not exist ({state_from})",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    if ctx.obj.get("provider", "mock") != "mock":
        click.echo(
            "capability error: state-from is mock-only (--state-from seeds offline state); "
            "next_action: use `--provider mock` or omit --state-from",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    try:
        typed = load_declarative_manifest(resolved_seed)
    except Exception as exc:  # noqa: BLE001 - render state-seed errors as capability guidance
        click.echo(
            "capability error: --state-from for keeper-manifest-spec.v1 must be a "
            f"valid keeper-manifest-spec.v1 manifest ({type(exc).__name__})",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    if not isinstance(typed, KeeperManifestSpecManifestV1):
        click.echo(
            "capability error: --state-from for keeper-manifest-spec.v1 requires another "
            "keeper-manifest-spec.v1 manifest; next_action: use a spec manifest or omit "
            "--state-from",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    return typed


# Public alias: same signature as _build_plan; used by tests and shim library.
build_plan = _build_plan


def _dispatch_plan(
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    as_json: bool = False,
    output_format: str | None = None,
    provider_override: str | None = None,
    state_from: Path | None = None,
    notify_webhook: str | None = None,
    dry_run: bool = False,
    explain_plan: bool = False,
) -> None:
    """Extracted body of the ``plan`` command; monkeypatchable by tests."""
    if provider_override is not None:
        ctx.obj["provider"] = provider_override
    log_event(_LOG, "cli.plan.start", manifest=str(manifest_path), allow_delete=allow_delete)
    if notify_webhook:
        try:
            _validate_notify_webhook_url(notify_webhook)
        except CapabilityError as exc:
            _echo_capability_error("capability error", exc)
            sys.exit(EXIT_CAPABILITY)
    try:
        resolved_format = _resolve_plan_output_format(as_json, output_format)
    except CapabilityError as exc:
        _echo_capability_error("capability error", exc)
        sys.exit(EXIT_CAPABILITY)
    if resolved_format != "json":
        warn_if_mock_provider_skips_discovery(ctx.obj.get("provider", "mock"))
    # Plan / diff respect KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1 to downgrade
    # enforcement to a WARN log so dry-run plans don't refuse to render. Apply
    # never honors this — the strict gate stays armed end-to-end.
    ctx.obj["_lock_plan_warn_only"] = os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"
    explain_plan = bool(explain_plan or ctx.obj.pop("_explain_plan", False))

    # ── keeper-manifest-spec.v1 — short-circuit before standard plan ─────────
    try:
        _typed_early_plan = load_declarative_manifest(manifest_path)
    except Exception:
        _typed_early_plan = None
    if isinstance(_typed_early_plan, KeeperManifestSpecManifestV1):
        _state_manifest = _load_spec_state_manifest_for_mock(ctx, state_from)
        from keeper_manifest.providers.keeper_manifest_spec_provider import (
            spec_provider_for_cli as _spec_provider_for_cli_plan,
        )

        _provider_name = ctx.obj.get("provider", "mock")
        try:
            _spec_provider_plan = _spec_provider_for_cli_plan(
                provider_name=_provider_name,
                manifest_name=_typed_early_plan.name,
                folder_uid=ctx.obj.get("folder_uid"),
                state_manifest=_state_manifest,
            )
        except CapabilityError as _exc:
            _echo_capability_error("capability error", _exc)
            sys.exit(EXIT_CAPABILITY)
        try:
            plan_obj = _spec_provider_plan.plan(_typed_early_plan, allow_delete=allow_delete)
        except CapabilityError as _exc:
            _echo_capability_error("provider error", _exc)
            sys.exit(EXIT_CAPABILITY)
        log_event(_LOG, "plan.computed", manifest=str(manifest_path))
        if explain_plan:
            plan_dict = _plan_to_dict(plan_obj, explain=True, allow_delete=allow_delete)
        else:
            plan_dict = _plan_to_dict(plan_obj)
        if resolved_format == "json":
            click.echo(json.dumps(plan_dict, indent=2))
        elif resolved_format == "atlantis":
            click.echo(_render_atlantis_plan(plan_obj, manifest_path))
        elif resolved_format == "github-comment":
            click.echo(_render_github_comment_plan(plan_obj, manifest_path))
        elif explain_plan:
            click.echo(render_explained_plan(plan_obj, allow_delete=allow_delete))
        else:
            click.echo(ctx.obj["renderer"].render_plan(plan_obj))
        if notify_webhook and not dry_run and not plan_obj.is_clean:
            _maybe_notify_webhook(plan_dict, notify_webhook)
        sys.exit(_exit_from_plan(plan_obj))
    # ─────────────────────────────────────────────────────────────────────────

    _maybe_seed_mock_from_state_manifest(ctx, state_from, manifest_path)
    plan_obj = _build_plan(ctx, manifest_path, allow_delete=allow_delete)
    log_event(_LOG, "plan.computed", manifest=str(manifest_path))
    if explain_plan:
        plan_dict = _plan_to_dict(plan_obj, explain=True, allow_delete=allow_delete)
    else:
        plan_dict = _plan_to_dict(plan_obj)
    if resolved_format == "json":
        click.echo(json.dumps(plan_dict, indent=2))
    elif resolved_format == "atlantis":
        click.echo(_render_atlantis_plan(plan_obj, manifest_path))
    elif resolved_format == "github-comment":
        click.echo(_render_github_comment_plan(plan_obj, manifest_path))
    elif explain_plan:
        click.echo(render_explained_plan(plan_obj, allow_delete=allow_delete))
    else:
        click.echo(ctx.obj["renderer"].render_plan(plan_obj))
    if notify_webhook and not dry_run and not plan_obj.is_clean:
        _maybe_notify_webhook(plan_dict, notify_webhook)
    sys.exit(_exit_from_plan(plan_obj))


def _dispatch_diff(
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    state_from: Path | None = None,
) -> None:
    """Extracted body of the ``diff`` command; monkeypatchable by tests."""
    warn_if_mock_provider_skips_discovery(ctx.obj.get("provider", "mock"))
    ctx.obj["_lock_plan_warn_only"] = os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"

    # ── keeper-manifest-spec.v1 — short-circuit before standard diff ─────────
    try:
        _typed_early_diff = load_declarative_manifest(manifest_path)
    except Exception:
        _typed_early_diff = None
    if isinstance(_typed_early_diff, KeeperManifestSpecManifestV1):
        _state_manifest = _load_spec_state_manifest_for_mock(ctx, state_from)
        from keeper_manifest.providers.keeper_manifest_spec_provider import (
            spec_provider_for_cli as _spec_provider_for_cli_diff,
        )

        _provider_name = ctx.obj.get("provider", "mock")
        try:
            _spec_provider_diff = _spec_provider_for_cli_diff(
                provider_name=_provider_name,
                manifest_name=_typed_early_diff.name,
                folder_uid=ctx.obj.get("folder_uid"),
                state_manifest=_state_manifest,
            )
        except CapabilityError as _exc:
            _echo_capability_error("capability error", _exc)
            sys.exit(EXIT_CAPABILITY)
        try:
            _spec_plan_diff = _spec_provider_diff.plan(_typed_early_diff, allow_delete=allow_delete)
        except CapabilityError as _exc:
            _echo_capability_error("provider error", _exc)
            sys.exit(EXIT_CAPABILITY)
        log_event(_LOG, "diff.computed", manifest=str(manifest_path))
        click.echo(ctx.obj["renderer"].render_diff(_spec_plan_diff))
        sys.exit(_exit_from_plan(_spec_plan_diff))
    # ─────────────────────────────────────────────────────────────────────────

    _maybe_seed_mock_from_state_manifest(ctx, state_from, manifest_path)
    plan_obj = _build_plan(ctx, manifest_path, allow_delete=allow_delete)
    log_event(_LOG, "diff.computed", manifest=str(manifest_path))
    click.echo(ctx.obj["renderer"].render_diff(plan_obj))
    sys.exit(_exit_from_plan(plan_obj))


def _build_sharing_changes(
    provider: Any,
    manifest: SharingManifestV1,
    *,
    allow_delete: bool,
) -> list[Change]:
    live_by_type = _sharing_live_rows_by_type(provider.discover())
    manifest_name = getattr(provider, "_manifest_name", None) or "vault-sharing"
    return compute_sharing_diff(
        manifest,
        live_folders=live_by_type["sharing_folder"],
        live_shared_folders=live_by_type["sharing_shared_folder"],
        live_share_records=live_by_type["sharing_record_share"],
        live_share_folders=live_by_type["sharing_share_folder"],
        manifest_name=manifest_name,
        allow_delete=allow_delete,
    )


def _sharing_live_rows_by_type(live: list[LiveRecord]) -> dict[str, list[dict[str, Any]]]:
    rows: dict[str, list[dict[str, Any]]] = {
        "sharing_folder": [],
        "sharing_shared_folder": [],
        "sharing_record_share": [],
        "sharing_share_folder": [],
    }
    for record in live:
        if record.resource_type not in rows:
            continue
        rows[record.resource_type].append(
            {
                "keeper_uid": record.keeper_uid,
                "resource_type": record.resource_type,
                "title": record.title,
                "payload": dict(record.payload),
                "marker": dict(record.marker) if record.marker else None,
            }
        )
    return rows


_REGISTERED_COMMAND_SYMBOLS = register_commands(main)
globals().update(_REGISTERED_COMMAND_SYMBOLS)


# Click group alias for test compatibility
cli = main


if __name__ == "__main__":
    main()
