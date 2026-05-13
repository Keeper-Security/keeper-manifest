# ruff: noqa: F401
"""Keeper PAM Declarative CLI — entry-point module for ``keeper-manifest``.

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
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from importlib import metadata
from pathlib import Path
from typing import Any, cast

import click
from rich.console import Console
from rich.table import Table

from keeper_manifest._obs import configure_json_logging, get_logger, log_event, set_correlation_id
from keeper_manifest.auth import KsmLoginHelper, LoginHelper, load_helper_from_path
from keeper_manifest.cli._precommit import precommit_group
from keeper_manifest.cli._run import run_cmd
from keeper_manifest.cli.cmd_audit import audit_cmd
from keeper_manifest.cli.cmd_bundle import cmd_bundle
from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd
from keeper_manifest.cli.cmd_import_from_keepercmd import import_from_keepercmd_cmd
from keeper_manifest.cli.cmd_pull import pull_cmd
from keeper_manifest.cli.cmd_scan import scan_cmd
from keeper_manifest.cli.cmd_shim_info import shim_info_cmd
from keeper_manifest.cli.cmd_verify import verify_cmd
from keeper_manifest.cli.discover import discover_cmd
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
from keeper_manifest.core.manifest import read_manifest_document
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
from keeper_manifest.core.models_cloud_jit import CloudJitManifestV1
from keeper_manifest.core.models_cmmc import CmmcProfileManifestV1
from keeper_manifest.core.models_compliance import ComplianceBundleManifestV1
from keeper_manifest.core.models_connection_profile import (
    PamConnectionProfileManifestV1,
)
from keeper_manifest.core.models_cspm import CspmRemediationManifestV1
from keeper_manifest.core.models_db_access import DbAccessPolicyManifestV1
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


def _format_capability_error(exc: CapabilityError) -> str:
    """Return a redacted operator-facing CapabilityError message."""
    reason = str(redact(str(exc.reason or "")))
    next_action = str(redact(str(exc.next_action or "")))
    parts: list[str] = []
    if exc.resource_type:
        parts.append(str(exc.resource_type))
    if exc.uid_ref:
        parts.append(f"uid_ref={exc.uid_ref}")
    if exc.live_identifier:
        parts.append(f"live={exc.live_identifier}")
    header = "[" + " ".join(parts) + "] " if parts else ""
    tail = f" Next: {next_action}" if next_action else ""
    return f"{header}{reason}.{tail}"


def _capability_context_lines(exc: CapabilityError) -> list[str]:
    """Return redacted context lines for stderr rendering."""
    context = exc.context or {}
    if not isinstance(context, dict):
        return list(redact_lines([f"  {context}"]))
    redacted_context = redact(context)
    raw_lines = [f"  {key}: {value}" for key, value in redacted_context.items()]
    return list(redact_lines(raw_lines))


def _echo_capability_error(prefix: str, exc: CapabilityError) -> None:
    """Print a CapabilityError without leaking secret-bearing reason/context data."""
    click.echo(f"{prefix}: {_format_capability_error(exc)}", err=True)
    for line in _capability_context_lines(exc):
        click.echo(line, err=True)


def _warn_credential_leakage(manifest_path: Path, *, quiet: bool = False) -> bool:
    """Scan *manifest_path* for plain-text credential values and emit warnings.

    Returns True if the manifest is sealed (``sealed: true`` or sealed filename
    convention), False otherwise.  Always emits warnings to stderr when
    plain-text values are found and the manifest is NOT sealed — a sealed
    manifest's warnings are informational only (operator has acknowledged risk).
    """
    try:
        import yaml as _yaml

        from keeper_manifest.core.sealed import find_credential_values, is_sealed

        raw = _yaml.safe_load(manifest_path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            return False
        sealed = is_sealed(raw, manifest_path)
        findings = find_credential_values(raw)
        if not findings:
            return sealed
        if quiet:
            return sealed
        if sealed:
            click.echo(
                f"\n\u26a0\ufe0f  SEALED MANIFEST — {manifest_path.name} contains "
                f"{len(findings)} plain-text credential value(s).\n"
                "   This file is a one-shot seed. NEVER commit it to git.\n"
                "   Apply once, then delete or encrypt at rest (e.g. SOPS/age).\n",
                err=True,
            )
        else:
            click.echo(
                f"\n\u26a0\ufe0f  SECURITY WARNING — {manifest_path.name} contains "
                f"{len(findings)} plain-text credential value(s):\n",
                err=True,
            )
            for f in findings[:5]:
                click.echo(f"   \u2022 {f.path}  [{f.field_type}]", err=True)
            if len(findings) > 5:
                click.echo(f"   \u2026 and {len(findings) - 5} more.", err=True)
            click.echo(
                "\n   Preferred patterns:\n"
                "   \u2022 Rotated users  → omit 'password' (rotation sets it on first run)\n"
                "   \u2022 Non-rotated    → add 'generate: true' (provider auto-generates)\n"
                "   \u2022 Bulk seed      → add 'sealed: true' at manifest top + "
                "apply with --ack-sealed\n"
                "   \u2022 Snapshot flow  → keeper-manifest export --split-sealed\n",
                err=True,
            )
        return sealed
    except Exception:  # never crash the primary command on a scan failure
        return False


def _resolve_credential_refs_to_tmpfile(manifest_path: Path) -> Path:
    """If *manifest_path* contains any credential refs, resolve them and return
    a path to a temporary file containing the resolved manifest.

    Returns *manifest_path* unchanged when no refs are present.
    The temp file is written to the same directory as the original so that
    relative ``uid_ref`` cross-references resolve correctly.

    Credential values are never logged or printed.  The temp file is
    world-read-protected (mode 0o600).
    """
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
        _os.chmod(tmp_path, 0o600)
        with _os.fdopen(fd, "w", encoding="utf-8") as fh:
            _yaml.dump(resolved, fh, default_flow_style=False, sort_keys=False, allow_unicode=True)

        import atexit  # noqa: PLC0415

        atexit.register(_os.unlink, tmp_path)

        return Path(tmp_path)

    except Exception as exc:  # noqa: BLE001
        click.echo(f"credential-ref resolution failed: {exc}", err=True)
        sys.exit(EXIT_GENERIC)


_MSP_COMMANDER_UNSUPPORTED_REASON = (
    "MSP import and adoption are not implemented on commander provider "
    "(no declarative ownership marker writer for managed companies; see docs/MSP_FAMILY_DESIGN.md)"
)
_ENTERPRISE_IMPORT_UNSUPPORTED_REASON = (
    "keeper-enterprise.v1 import is supported for the mock provider only "
    "(Commander enterprise ownership marker writes are not implemented)"
)
_MSP_MANAGED_COMPANY_RESOURCE = "managed_company"
_ENTERPRISE_COLLECTIONS = ("nodes", "users", "roles", "teams", "enforcements", "aliases")


def _enterprise_live_object_count(live: dict[str, Any]) -> int:
    return sum(len(live.get(collection) or []) for collection in _ENTERPRISE_COLLECTIONS)


def _mock_adopt_managed_companies(self: MockProvider, plan: Plan) -> list[ApplyOutcome]:
    offenders = sorted(
        str(change.uid_ref or change.title or "<unknown>")
        for change in plan.changes
        if change.resource_type != _MSP_MANAGED_COMPANY_RESOURCE
    )
    if offenders:
        joined = ", ".join(offenders)
        raise ValueError(
            "MSP mock adoption only accepts managed_company rows; "
            f"offending uid_refs: {joined}; "
            "next_action: build an MSP-only adoption plan"
        )

    current = {str(row["name"]).casefold(): dict(row) for row in self.discover_managed_companies()}
    outcomes: list[ApplyOutcome] = []
    changed = False
    for change in _msp_plan_changes(plan):
        name = _msp_change_name(change)
        existing = current.get(name.casefold())

        if change.kind is ChangeKind.UPDATE:
            if existing is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=change.keeper_uid or "",
                        action="update",
                        details={"skipped": "record_missing"},
                    )
                )
                continue
            payload = {**existing, **change.after}
            payload["manager"] = str(change.after.get("manager") or plan.manifest_name)
            current[name.casefold()] = payload
            changed = True
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=str(payload.get("mc_enterprise_id") or change.keeper_uid or ""),
                    action="update",
                    details={"marker_written": True},
                )
            )
            continue

        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue

        details: dict[str, Any] = {}
        if change.reason is not None:
            details["reason"] = change.reason
        outcomes.append(
            ApplyOutcome(
                uid_ref=name,
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details=details,
            )
        )

    if changed:
        self.seed_managed_companies(list(current.values()))
    return outcomes


def _commander_adopt_managed_companies(
    self: CommanderCliProvider,
    plan: Plan,
) -> list[ApplyOutcome]:
    raise CapabilityError(_MSP_COMMANDER_UNSUPPORTED_REASON)


def _msp_change_name(change: Change) -> str:
    for payload in (change.after, change.before):
        value = payload.get("name")
        if value is not None:
            return str(value)
    return str(change.uid_ref or change.title)


def _msp_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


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
    epm_policy: EpmPolicyManifestV1 | None
    manifest_name: str
    order: list[str]
    live: list[LiveRecord]
    live_msp: list[dict[str, Any]]
    live_ksm: dict[str, list[dict[str, Any]]]
    live_record_type_defs: list[dict[str, Any]]
    live_enterprise: dict[str, Any] | None
    live_enterprise_api_keys: Any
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
    keeper_drive_m: KeeperDriveManifestV1 | None
    agent_kit_m: AgentKitManifestV1 | None
    policy: PolicyManifestV1 | None
    admin_bootstrap: MspTargetAdminBootstrapManifestV1 | None = None
    live_admin_bootstrap_users: list[dict[str, Any]] = field(default_factory=list)


_PLAN_DISPATCH_ORDER: tuple[str, ...] = (
    "pam",
    "vault",
    "msp",
    "sharing",
    "identity",
    "ksm",
    "events",
    "pam_extended",
    "epm",
    "epm_policy",
    "policy",
    "admin_bootstrap",
    "terraform",
    "k8s_eso",
    "siem",
    "rotation",
    "jit",
    "scim",
    "enterprise",
    "enterprise_api_key",
    "nhi",
    "ai_agent",
    "agentic_skill_policy",
    "agent_memory_policy",
    "mcp_allowlist",
    "privileged_access",
    "workflow",
    "saas_rotation",
    "ai_act",
    "ai_policy",
    "ai_token",
    "cmmc",
    "dora",
    "pqc",
    "itsm_gate",
    "slack_gate",
    "mcp_binding",
    "spiffe",
    "workflow_gate",
    "trust_chain",
    "connection_profile_m",
    "db_access",
    "gateway_ha",
    "tunnel_m",
    "pipeline_env",
    "cloud_jit",
    "compliance_m",
    "cspm",
    "evidence_stream",
    "secret_scanner",
    "keeper_drive_m",
    "agent_kit_m",
)

_PLAN_DISPATCH: dict[str, Any] = {
    "identity": compute_identity_diff,
    "ksm": compute_ksm_diff,
    "events": compute_events_diff,
    "pam_extended": compute_pam_extended_diff,
    "epm_policy": compute_epm_policy_diff,
    "policy": compute_policy_diff,
    "siem": compute_siem_diff,
    "scim": compute_scim_diff,
    "enterprise": compute_enterprise_diff,
    "enterprise_api_key": compute_enterprise_api_key_diff,
    "nhi": compute_nhi_diff,
    "ai_agent": compute_ai_agent_diff,
    "agentic_skill_policy": compute_agentic_skill_policy_diff,
    "agent_memory_policy": compute_agent_memory_policy_diff,
    "mcp_allowlist": compute_mcp_allowlist_diff,
    "privileged_access": compute_privileged_access_diff,
    "workflow": compute_workflow_diff,
    "saas_rotation": compute_saas_rotation_diff,
    "ai_act": compute_ai_act_diff,
    "ai_policy": compute_ai_policy_diff,
    "ai_token": compute_ai_token_diff,
    "cmmc": compute_cmmc_diff,
    "dora": compute_dora_diff,
    "pqc": compute_pqc_diff,
    "itsm_gate": compute_itsm_gate_diff,
    "slack_gate": compute_slack_gate_diff,
    "mcp_binding": compute_mcp_diff,
    "spiffe": compute_spiffe_diff,
    "workflow_gate": compute_workflow_gate_diff,
    "trust_chain": compute_trust_chain_diff,
    "connection_profile_m": compute_connection_profile_diff,
    "db_access": compute_db_access_diff,
    "gateway_ha": compute_gateway_ha_diff,
    "tunnel_m": compute_tunnel_diff,
    "pipeline_env": compute_pipeline_env_diff,
    "cloud_jit": compute_cloud_jit_diff,
    "compliance_m": compute_compliance_diff,
    "cspm": compute_cspm_diff,
    "evidence_stream": compute_evidence_stream_diff,
    "secret_scanner": compute_secret_scanner_diff,
    "keeper_drive_m": compute_keeper_drive_diff,
    "agent_kit_m": compute_agent_kit_diff,
}

_PLAN_EMPTY_STATE_ATTRS = frozenset(
    {
        "identity",
        "events",
        "pam_extended",
        "epm_policy",
        "siem",
        "scim",
        "privileged_access",
    }
)
_PLAN_STATE_ATTRS: dict[str, str] = {
    "ksm": "live_ksm",
    "enterprise": "live_enterprise",
    "enterprise_api_key": "live_enterprise_api_keys",
}

_APPLY_DISPATCH_ORDER: tuple[str, ...] = (
    "msp",
    "jit",
    "rotation",
    "ksm",
    "scim",
    "enterprise",
    "enterprise_api_key",
    "admin_bootstrap",
    "pam_extended",
    "nhi",
    "ai_agent",
    "privileged_access",
    "workflow",
    "saas_rotation",
    "epm_policy",
    "policy",
    "ai_act",
    "ai_policy",
    "ai_token",
    "cmmc",
    "dora",
    "pqc",
    "itsm_gate",
    "slack_gate",
    "mcp_binding",
    "spiffe",
    "workflow_gate",
    "trust_chain",
    "connection_profile_m",
    "db_access",
    "gateway_ha",
    "tunnel_m",
    "pipeline_env",
    "cloud_jit",
    "compliance_m",
    "cspm",
    "evidence_stream",
    "secret_scanner",
    "keeper_drive_m",
    "agent_kit_m",
    "k8s_eso",
    "terraform",
)

_APPLY_DISPATCH: dict[str, str] = {
    "msp": "apply_msp_plan",
    "jit": "apply_jit_plan",
    "rotation": "apply_rotation_plan",
    "ksm": "apply_ksm_plan",
    "scim": "apply_scim_plan",
    "enterprise": "apply_enterprise_plan",
    "enterprise_api_key": "apply_enterprise_api_key_plan",
    "admin_bootstrap": "apply_msp_target_admin_bootstrap_plan",
    "pam_extended": "apply_pam_extended_plan",
    "nhi": "apply_nhi_plan",
    "ai_agent": "apply_ai_agent_plan",
    "privileged_access": "apply_privileged_access_plan",
    "workflow": "apply_workflow_plan",
    "saas_rotation": "apply_saas_rotation_plan",
    "epm_policy": "apply_epm_policy_plan",
    "policy": "apply_policy_plan",
    "ai_act": "apply_ai_act_plan",
    "ai_policy": "apply_ai_policy_plan",
    "ai_token": "apply_ai_token_plan",
    "cmmc": "apply_cmmc_plan",
    "dora": "apply_dora_plan",
    "pqc": "apply_pqc_plan",
    "itsm_gate": "apply_itsm_gate_plan",
    "slack_gate": "apply_slack_gate_plan",
    "mcp_binding": "apply_mcp_binding_plan",
    "spiffe": "apply_spiffe_plan",
    "workflow_gate": "apply_workflow_gate_plan",
    "trust_chain": "apply_trust_chain_plan",
    "connection_profile_m": "apply_connection_profile_m_plan",
    "db_access": "apply_db_access_plan",
    "gateway_ha": "apply_gateway_ha_plan",
    "tunnel_m": "apply_tunnel_m_plan",
    "pipeline_env": "apply_pipeline_env_plan",
    "cloud_jit": "apply_cloud_jit_plan",
    "compliance_m": "apply_compliance_m_plan",
    "cspm": "apply_cspm_plan",
    "evidence_stream": "apply_evidence_stream_plan",
    "secret_scanner": "apply_secret_scanner_plan",
    "keeper_drive_m": "apply_keeper_drive_m_plan",
    "agent_kit_m": "apply_agent_kit_m_plan",
}

_APPLY_REQUIRED_CAPABILITIES: dict[str, tuple[str, str]] = {
    "jit": (
        "jit-access.v1",
        "configure jit_settings via pam project import JSON; see docs/JIT_ACCESS.md",
    ),
    "rotation": (
        "rotation-policy.v1",
        "use `--provider commander` for rotation-policy.v1 apply",
    ),
    "ksm": (
        "KSM",
        "use `--provider commander` for supported KSM app lifecycle rows "
        "or `--provider mock` for full offline simulation",
    ),
    "scim": (
        "keeper-scim.v1",
        "use `--provider commander` for the SCIM apply stub or "
        "`--provider mock` for offline simulation",
    ),
    "enterprise": (
        "keeper-enterprise.v1",
        "use `--provider commander` for Commander stub next_action hints "
        "or `--provider mock` for offline simulation",
    ),
    "enterprise_api_key": (
        ENTERPRISE_API_KEY_FAMILY,
        "use `--provider commander` with a Commander release that provides "
        "public-api-key list/generate/revoke",
    ),
    "admin_bootstrap": (
        MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "use `--provider commander` for Commander apply support "
        "or `--provider mock` for offline simulation",
    ),
    "pam_extended": (
        "keeper-pam-extended.v1",
        "use `--provider commander` for discovery_rules apply "
        "(PAMGatewayActionDiscoverRuleAddCommand); "
        "rotation_schedules remain upstream-gap (per-record only via "
        "'pam rotation edit')",
    ),
    "nhi": (
        "nhi-agent.v1",
        "use `--provider commander` for upstream GA stub diagnostics "
        "or `--provider mock` for offline simulation",
    ),
    "ai_agent": (
        "ai-agent.v1",
        "use `--provider commander` for upstream GA stub diagnostics "
        "or `--provider mock` for offline simulation",
    ),
    "privileged_access": (
        "keeper-privileged-access.v1",
        "use `--provider mock` for offline simulation",
    ),
    "workflow": (
        "keeper-workflow.v1",
        "use `--provider mock` for offline simulation or "
        "`KEEPER_MANIFEST_PREVIEW=1` with commander 17.2.14+",
    ),
    "saas_rotation": (
        "keeper-saas-rotation.v1",
        "use `--provider mock` for offline simulation or "
        "`KEEPER_MANIFEST_PREVIEW=1` with commander 18.0.0+",
    ),
}

_APPLY_NO_FALLBACK_ATTRS = frozenset({"msp", "epm_policy"})
_APPLY_MANIFEST_KWARG_ATTRS = frozenset({"ksm", "enterprise"})
_APPLY_MANIFEST_POSITIONAL_ATTRS = frozenset({"admin_bootstrap"})


def _plan_state_arg(bundle: PlanLoadBundle, attr: str) -> Any:
    if attr in _PLAN_EMPTY_STATE_ATTRS:
        return {}
    state_attr = _PLAN_STATE_ATTRS.get(attr)
    if state_attr is not None:
        return getattr(bundle, state_attr)
    return None


def _dispatch_registered_plan_changes(
    bundle: PlanLoadBundle,
    attr: str,
    *,
    allow_delete: bool,
) -> tuple[list[Change], Any]:
    manifest = getattr(bundle, attr)
    fn = cast("Callable[..., list[Change]]", _PLAN_DISPATCH[attr])
    changes = fn(
        manifest,
        _plan_state_arg(bundle, attr),
        manifest_name=bundle.manifest_name,
        allow_delete=allow_delete,
    )
    return changes, manifest


def _dispatch_plan_changes(
    ctx: click.Context,
    manifest_path: Path,
    bundle: PlanLoadBundle,
    *,
    allow_delete: bool,
) -> tuple[list[Change], Any]:
    for attr in _PLAN_DISPATCH_ORDER:
        if getattr(bundle, attr, None) is None:
            continue
        if attr in _PLAN_DISPATCH:
            return _dispatch_registered_plan_changes(
                bundle,
                attr,
                allow_delete=allow_delete,
            )
        if attr == "pam":
            return (
                compute_diff(
                    bundle.pam,
                    bundle.live,
                    manifest_name=bundle.manifest_name,
                    allow_delete=allow_delete,
                ),
                bundle.pam,
            )
        if attr == "vault":
            return (
                compute_vault_diff(
                    bundle.vault,
                    bundle.live,
                    manifest_name=bundle.manifest_name,
                    allow_delete=allow_delete,
                    live_record_type_defs=bundle.live_record_type_defs,
                ),
                bundle.vault,
            )
        if attr == "msp":
            return (
                compute_msp_diff(
                    bundle.msp,
                    bundle.live_msp,
                    allow_delete=allow_delete,
                ),
                bundle.msp,
            )
        if attr == "sharing":
            return (
                _build_sharing_changes(
                    bundle.provider,
                    bundle.sharing,
                    allow_delete=allow_delete,
                ),
                bundle.sharing,
            )
        if attr == "epm":
            changes = compute_epm_diff(
                bundle.epm,
                {},
                manifest_name=bundle.manifest_name,
                allow_delete=allow_delete,
            )
            if ctx.obj.get("provider", "mock") != "mock":
                raise CapabilityError(
                    reason=(
                        f"{EPM_FAMILY} plan/apply is upstream-gap "
                        "(offline schema/model/diff only; no PEDM tenant write/readback proof)"
                    ),
                    next_action=(
                        "use `keeper-manifest validate` for schema checks; apply waits on a PEDM tenant "
                        "writer proven through MSP managed-company lab context"
                    ),
                )
            return changes, bundle.epm
        if attr == "admin_bootstrap":
            raw_changes = compute_msp_target_admin_bootstrap_diff(
                bundle.admin_bootstrap,
                live_tenant_users=bundle.live_admin_bootstrap_users,
                manifest_name=bundle.manifest_name,
            )
            return (
                [_scrub_admin_bootstrap_password_fields(c) for c in raw_changes],
                bundle.admin_bootstrap,
            )
        if attr == "terraform":
            tf_plan = TerraformProvider(workdir=manifest_path.parent).plan(bundle.terraform)
            return list(tf_plan.changes), bundle.terraform
        if attr == "k8s_eso":
            if ctx.obj.get("provider") == "mock":
                k8s_plan = K8sEsoProvider.offline_plan(bundle.k8s_eso)
            else:
                k8s_plan = K8sEsoProvider().plan(bundle.k8s_eso)
            return list(k8s_plan.changes), bundle.k8s_eso
        if attr == "rotation":
            return _build_rotation_policy_changes(bundle.rotation, bundle.live), bundle.rotation
        if attr == "jit":
            return _build_jit_policy_changes(bundle.jit, bundle.provider), bundle.jit
        break
    raise CapabilityError(
        "plan is not supported for this manifest family; "
        "use `keeper-manifest validate` to check schema only",
        next_action="keeper-manifest validate <path>",
    )


def _missing_apply_method_error(
    attr: str,
    *,
    provider_name: str,
) -> CapabilityError:
    capability_name, next_action = _APPLY_REQUIRED_CAPABILITIES[attr]
    return CapabilityError(
        reason=f"provider {provider_name!r} has no {capability_name} apply support",
        next_action=next_action,
    )


def _dispatch_apply_plan(
    bundle: PlanLoadBundle,
    provider: Any,
    plan_obj: Plan,
    *,
    provider_name: str,
    manifest_path: Path,
    dry_run: bool,
    manifest_workdir: Path | None = None,
) -> list[ApplyOutcome]:
    # manifest_workdir is the source manifest's directory; manifest_path may point to a
    # resolved temp file (SEC-002) in the OS temp dir when credential refs were present.
    workdir = manifest_workdir or manifest_path.parent
    for attr in _APPLY_DISPATCH_ORDER:
        manifest = getattr(bundle, attr, None)
        if manifest is None:
            continue
        if attr == "k8s_eso":
            if provider_name == "mock":
                return provider.apply_plan(plan_obj, dry_run=dry_run)
            return K8sEsoProvider().apply_plan(plan_obj, dry_run=dry_run)
        if attr == "terraform":
            if provider_name == "mock":
                return provider.apply_plan(plan_obj, dry_run=dry_run)
            return TerraformProvider(workdir=workdir).apply_plan(
                plan_obj,
                dry_run=dry_run,
            )

        method_name = _APPLY_DISPATCH[attr]
        if attr in _APPLY_REQUIRED_CAPABILITIES and not hasattr(provider, method_name):
            raise _missing_apply_method_error(attr, provider_name=provider_name)
        if attr in _APPLY_NO_FALLBACK_ATTRS:
            method = getattr(provider, method_name)
        else:
            method = getattr(provider, method_name, None)
            if method is None:
                return provider.apply_plan(plan_obj, dry_run=dry_run)

        if attr in _APPLY_MANIFEST_KWARG_ATTRS:
            return method(plan_obj, dry_run=dry_run, manifest=manifest)
        if attr in _APPLY_MANIFEST_POSITIONAL_ATTRS:
            return method(plan_obj, manifest, dry_run=dry_run)
        return method(plan_obj, dry_run=dry_run)
    return provider.apply_plan(plan_obj, dry_run=dry_run)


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
    default="commander",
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
    """Keeper PAM Declarative SDK.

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
    ctx.obj["renderer"] = RichRenderer()
    ctx.obj["correlation_id"] = set_correlation_id()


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
    # raise at real-apply time — operators would see green plans. See
    # REVIEW.md "Update — second pass / C3".
    try:
        capability_gaps = bundle.provider.unsupported_capabilities(capability_subject)
    except AttributeError:
        # Older third-party providers may not implement the hook; treat
        # as "no gaps" rather than breaking their integration.
        capability_gaps = []
    for reason in capability_gaps:
        from keeper_manifest.core.diff import Change, ChangeKind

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

    mode_override = None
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

    seed_plan = _build_plan(ctx, resolved_seed, allow_delete=True)
    bundle = ctx.obj["_plan_bundle"]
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
) -> None:
    """Extracted body of the ``plan`` command; monkeypatchable by tests."""
    if provider_override is not None:
        ctx.obj["provider"] = provider_override
    log_event(_LOG, "cli.plan.start", manifest=str(manifest_path), allow_delete=allow_delete)
    try:
        resolved_format = _resolve_plan_output_format(as_json, output_format)
    except CapabilityError as exc:
        _echo_capability_error("capability error", exc)
        sys.exit(EXIT_CAPABILITY)
    # Plan / diff respect KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY=1 to downgrade
    # enforcement to a WARN log so dry-run plans don't refuse to render. Apply
    # never honors this — the strict gate stays armed end-to-end.
    ctx.obj["_lock_plan_warn_only"] = os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"
    _maybe_seed_mock_from_state_manifest(ctx, state_from, manifest_path)
    plan_obj = _build_plan(ctx, manifest_path, allow_delete=allow_delete)
    log_event(_LOG, "plan.computed", manifest=str(manifest_path))
    if resolved_format == "json":
        click.echo(json.dumps(_plan_to_dict(plan_obj), indent=2))
    else:
        click.echo(ctx.obj["renderer"].render_plan(plan_obj))
    sys.exit(_exit_from_plan(plan_obj))


def _dispatch_diff(
    ctx: click.Context,
    manifest_path: Path,
    allow_delete: bool,
    state_from: Path | None = None,
) -> None:
    """Extracted body of the ``diff`` command; monkeypatchable by tests."""
    ctx.obj["_lock_plan_warn_only"] = os.environ.get("KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY") == "1"
    _maybe_seed_mock_from_state_manifest(ctx, state_from, manifest_path)
    plan_obj = _build_plan(ctx, manifest_path, allow_delete=allow_delete)
    log_event(_LOG, "diff.computed", manifest=str(manifest_path))
    click.echo(ctx.obj["renderer"].render_diff(plan_obj))
    sys.exit(_exit_from_plan(plan_obj))


def _load_plan_context(ctx: click.Context, manifest_path: Path) -> PlanLoadBundle:
    try:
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
            document = read_manifest_document(manifest_path)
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

    pam: Manifest | None = typed if isinstance(typed, Manifest) else None
    vault: VaultManifestV1 | None = typed if isinstance(typed, VaultManifestV1) else None
    sharing: SharingManifestV1 | None = typed if isinstance(typed, SharingManifestV1) else None
    msp: MspManifestV1 | None = typed if isinstance(typed, MspManifestV1) else None
    identity: IdentityManifestV1 | None = typed if isinstance(typed, IdentityManifestV1) else None
    ksm: KsmManifestV1 | None = typed if isinstance(typed, KsmManifestV1) else None
    pam_extended: PamExtendedManifestV1 | None = (
        typed if isinstance(typed, PamExtendedManifestV1) else None
    )
    epm: EpmManifestV1 | None = typed if isinstance(typed, EpmManifestV1) else None
    terraform: TerraformIntegrationManifestV1 | None = (
        typed if isinstance(typed, TerraformIntegrationManifestV1) else None
    )
    k8s_eso: K8sEsoManifestV1 | None = typed if isinstance(typed, K8sEsoManifestV1) else None
    siem: SiemManifestV1 | None = typed if isinstance(typed, SiemManifestV1) else None
    events: EventsManifestV1 | None = typed if isinstance(typed, EventsManifestV1) else None
    epm_policy: EpmPolicyManifestV1 | None = (
        typed if isinstance(typed, EpmPolicyManifestV1) else None
    )
    rotation: RotationPolicyManifestV1 | None = (
        typed if isinstance(typed, RotationPolicyManifestV1) else None
    )
    jit: JitManifestV1 | None = typed if isinstance(typed, JitManifestV1) else None
    scim: ScimManifestV1 | None = typed if isinstance(typed, ScimManifestV1) else None
    enterprise: EnterpriseManifestV1 | None = (
        typed if isinstance(typed, EnterpriseManifestV1) else None
    )
    enterprise_api_key: EnterpriseApiKeyManifestV1 | None = (
        typed if isinstance(typed, EnterpriseApiKeyManifestV1) else None
    )
    privileged_access: PrivilegedAccessManifestV1 | None = (
        typed if isinstance(typed, PrivilegedAccessManifestV1) else None
    )
    nhi: NhiAgentManifest | None = typed if isinstance(typed, NhiAgentManifest) else None
    ai_agent: AiAgentManifest | None = typed if isinstance(typed, AiAgentManifest) else None
    agentic_skill_policy: AgenticSkillPolicyManifest | None = (
        typed if isinstance(typed, AgenticSkillPolicyManifest) else None
    )
    agent_memory_policy: AgentMemoryPolicyManifest | None = (
        typed if isinstance(typed, AgentMemoryPolicyManifest) else None
    )
    mcp_allowlist: McpAllowlistManifest | None = (
        typed if isinstance(typed, McpAllowlistManifest) else None
    )
    workflow: WorkflowManifestV1 | None = typed if isinstance(typed, WorkflowManifestV1) else None
    saas_rotation: SaaSRotationManifestV1 | None = (
        typed if isinstance(typed, SaaSRotationManifestV1) else None
    )
    ai_act: AiActProfileManifestV1 | None = (
        typed if isinstance(typed, AiActProfileManifestV1) else None
    )
    ai_policy: AiPolicyManifestV1 | None = typed if isinstance(typed, AiPolicyManifestV1) else None
    ai_token: AiTokenManifestV1 | None = typed if isinstance(typed, AiTokenManifestV1) else None
    cmmc: CmmcProfileManifestV1 | None = typed if isinstance(typed, CmmcProfileManifestV1) else None
    dora: DoraProfileManifestV1 | None = typed if isinstance(typed, DoraProfileManifestV1) else None
    pqc: PqcPolicyManifestV1 | None = typed if isinstance(typed, PqcPolicyManifestV1) else None
    itsm_gate: ItsmApprovalGateManifestV1 | None = (
        typed if isinstance(typed, ItsmApprovalGateManifestV1) else None
    )
    slack_gate: SlackApprovalGateManifestV1 | None = (
        typed if isinstance(typed, SlackApprovalGateManifestV1) else None
    )
    mcp_binding: McpSecretsBindingManifestV1 | None = (
        typed if isinstance(typed, McpSecretsBindingManifestV1) else None
    )
    spiffe: SpiffeBindingManifestV1 | None = (
        typed if isinstance(typed, SpiffeBindingManifestV1) else None
    )
    workflow_gate: WorkflowGateManifestV1 | None = (
        typed if isinstance(typed, WorkflowGateManifestV1) else None
    )
    trust_chain: TrustChainManifestV1 | None = (
        typed if isinstance(typed, TrustChainManifestV1) else None
    )
    connection_profile_m: PamConnectionProfileManifestV1 | None = (
        typed if isinstance(typed, PamConnectionProfileManifestV1) else None
    )
    db_access: DbAccessPolicyManifestV1 | None = (
        typed if isinstance(typed, DbAccessPolicyManifestV1) else None
    )
    gateway_ha: GatewayHaManifestV1 | None = (
        typed if isinstance(typed, GatewayHaManifestV1) else None
    )
    tunnel_m: TunnelManifestV1 | None = typed if isinstance(typed, TunnelManifestV1) else None
    pipeline_env: PipelineEphemeralManifestV1 | None = (
        typed if isinstance(typed, PipelineEphemeralManifestV1) else None
    )
    cloud_jit: CloudJitManifestV1 | None = typed if isinstance(typed, CloudJitManifestV1) else None
    compliance_m: ComplianceBundleManifestV1 | None = (
        typed if isinstance(typed, ComplianceBundleManifestV1) else None
    )
    cspm: CspmRemediationManifestV1 | None = (
        typed if isinstance(typed, CspmRemediationManifestV1) else None
    )
    evidence_stream: ContinuousEvidenceStreamManifestV1 | None = (
        typed if isinstance(typed, ContinuousEvidenceStreamManifestV1) else None
    )
    secret_scanner: SecretScannerBridgeManifestV1 | None = (
        typed if isinstance(typed, SecretScannerBridgeManifestV1) else None
    )
    keeper_drive_m: KeeperDriveManifestV1 | None = (
        typed if isinstance(typed, KeeperDriveManifestV1) else None
    )
    agent_kit_m: AgentKitManifestV1 | None = (
        typed if isinstance(typed, AgentKitManifestV1) else None
    )
    policy: PolicyManifestV1 | None = typed if isinstance(typed, PolicyManifestV1) else None
    admin_bootstrap: MspTargetAdminBootstrapManifestV1 | None = (
        typed if isinstance(typed, MspTargetAdminBootstrapManifestV1) else None
    )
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
            raise CapabilityError(
                reason=(
                    f"{EPM_FAMILY} plan/apply is upstream-gap "
                    "(offline schema/model/diff only; no PEDM tenant write/readback proof)"
                ),
                next_action=(
                    "use `keeper-manifest validate` for schema checks; apply waits on a PEDM tenant "
                    "writer proven through MSP managed-company lab context"
                ),
            )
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
        elif keeper_drive_m is not None:
            order = []
        elif agent_kit_m is not None:
            order = []
        elif policy is not None:
            order = policy_apply_order(policy)
        elif admin_bootstrap is not None:
            order = [row.uid_ref for row in admin_bootstrap.admin_bootstraps]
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

    provider = _make_provider(
        ctx,
        manifest_path,
        pam=pam,
        vault=vault,
        sharing=sharing,
        msp=msp,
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
    live_admin_bootstrap_users: list[dict[str, Any]] = []
    if admin_bootstrap is not None:
        # Plan-time discover for msp-target-admin-bootstrap.v1 lives on the
        # _MspTargetAdminBootstrapMixin (CommanderCliProvider) and also on
        # MockProvider's shim wrapper. We delegate to discover_enterprise_for_target_mc
        # via the mixin helper so the live snapshot reflects the target MC
        # tenant (Phase E framing) — see
        # keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py.
        discover_bootstrap_users = getattr(provider, "discover_target_admin_bootstrap_users", None)
        if discover_bootstrap_users is None:
            click.echo(
                f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
                f"has no {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY} discovery support",
                err=True,
            )
            sys.exit(EXIT_CAPABILITY)
        try:
            live_admin_bootstrap_users = discover_bootstrap_users(admin_bootstrap.target_mc)
        except CapabilityError as exc:
            _echo_capability_error("discovery failed", exc)
            sys.exit(EXIT_CAPABILITY)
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
    elif msp is not None:
        try:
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
        and epm_policy is None
        and policy is None
        and enterprise_api_key is None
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


def _rotation_policy_apply_order(manifest: RotationPolicyManifestV1) -> list[str]:
    order: list[str] = []
    seen: set[str] = set()
    for policy in manifest.policies:
        for record_uid_ref in policy.applies_to:
            if record_uid_ref in seen:
                continue
            seen.add(record_uid_ref)
            order.append(record_uid_ref)
    return order


def _build_rotation_policy_changes(
    manifest: RotationPolicyManifestV1,
    live_records: list[LiveRecord] | None = None,
) -> list[Change]:
    live_by_ref = _rotation_live_by_ref(live_records or [])
    changes: list[Change] = []
    owners: dict[str, str] = {}
    for policy in manifest.policies:
        for record_uid_ref in policy.applies_to:
            if record_uid_ref in owners:
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=record_uid_ref,
                        resource_type="rotation_policy",
                        title=policy.name,
                        reason=(
                            f"rotation target {record_uid_ref!r} is claimed by both "
                            f"{owners[record_uid_ref]!r} and {policy.name!r}"
                        ),
                        manifest_name=manifest.name,
                    )
                )
                continue
            owners[record_uid_ref] = policy.name
            live = live_by_ref.get(record_uid_ref)
            changes.append(
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref=record_uid_ref,
                    resource_type="rotation_policy",
                    title=policy.name,
                    keeper_uid=live.keeper_uid if live else None,
                    before=dict(live.payload) if live else {},
                    after=_rotation_policy_payload(policy, record_uid_ref),
                    manifest_name=manifest.name,
                )
            )
    return changes


def _rotation_policy_payload(policy: Any, record_uid_ref: str) -> dict[str, Any]:
    schedule = policy.schedule
    schedule_type = str(getattr(schedule, "type", "") or "").lower()
    payload: dict[str, Any] = {
        "policy_name": policy.name,
        "record_uid_ref": record_uid_ref,
        "enabled": schedule_type != "manual",
    }
    if schedule_type == "cron":
        payload["schedule_type"] = "CRON"
        if getattr(schedule, "cron", None):
            payload["schedule_cron"] = schedule.cron
    elif schedule_type in {"on_use", "manual"}:
        payload["schedule_type"] = "ON_DEMAND"
    else:
        payload["schedule_type"] = "DAILY"
        interval_hours = getattr(schedule, "interval_hours", None)
        interval_count = 1
        if isinstance(interval_hours, int) and interval_hours > 0:
            interval_count = max(1, interval_hours // 24) if interval_hours % 24 == 0 else 1
        schedule_json: dict[str, Any] = {
            "type": "DAILY",
            "intervalCount": interval_count,
        }
        if getattr(schedule, "window_start", None):
            schedule_json["utcTime"] = schedule.window_start
        payload["schedule_json"] = schedule_json
    password = getattr(policy, "password", None)
    if password is not None:
        payload["password_policy"] = password.model_dump(mode="python", exclude_none=True)
    return payload


def _rotation_live_by_ref(live_records: list[LiveRecord]) -> dict[str, LiveRecord]:
    out: dict[str, LiveRecord] = {}
    for record in live_records:
        out.setdefault(record.keeper_uid, record)
        out.setdefault(record.title, record)
        marker = record.marker or {}
        uid_ref = marker.get("uid_ref")
        if isinstance(uid_ref, str) and uid_ref:
            out.setdefault(uid_ref, record)
    return out


def _rotation_policy_missing_targets(
    manifest: RotationPolicyManifestV1,
    live_records: list[LiveRecord],
) -> list[str]:
    live_by_ref = _rotation_live_by_ref(live_records)
    return [
        target for target in _rotation_policy_apply_order(manifest) if target not in live_by_ref
    ]


def _jit_apply_order(manifest: JitManifestV1) -> list[str]:
    order: list[str] = []
    seen: set[str] = set()
    for policy in manifest.policies:
        for resource in policy.resources:
            uid = resource.uid_ref
            if uid in seen:
                continue
            seen.add(uid)
            order.append(uid)
    return order


def _jit_binding_payload(policy: Any, resource: Any) -> dict[str, Any]:
    return {
        "policy_name": policy.name,
        "uid_ref": resource.uid_ref,
        "role": resource.role,
        "justification_required": resource.justification_required,
        "window": policy.window.model_dump(mode="python"),
        "approval": policy.approval.model_dump(mode="python"),
        "audit_log": policy.audit_log,
        "auto_revoke": policy.auto_revoke,
        "description": policy.description,
    }


def _build_jit_policy_changes(manifest: JitManifestV1, provider: Any) -> list[Change]:
    from keeper_manifest.core.preview import detect_jit_rotation_on_release, preview_is_enabled

    snapshot: dict[str, dict[str, Any]] = {}
    snap_fn = getattr(provider, "jit_bindings_snapshot", None)
    if callable(snap_fn):
        snapshot = dict(snap_fn())

    changes: list[Change] = []
    rotation_hits = detect_jit_rotation_on_release(manifest.model_dump(by_alias=True))
    if rotation_hits and not preview_is_enabled():
        for hit in rotation_hits:
            changes.append(
                Change(
                    kind=ChangeKind.CONFLICT,
                    uid_ref="",
                    resource_type="jit_access",
                    title=manifest.name,
                    reason=(
                        f"{hit}; set KEEPER_MANIFEST_PREVIEW=1 to explicitly opt in "
                        "to the preview-gated apply path"
                    ),
                    manifest_name=manifest.name,
                )
            )
    owners: dict[str, str] = {}
    for policy in manifest.policies:
        for resource in policy.resources:
            uid_ref = resource.uid_ref
            if uid_ref in owners:
                changes.append(
                    Change(
                        kind=ChangeKind.CONFLICT,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        reason=(
                            f"jit target {uid_ref!r} is claimed by both "
                            f"{owners[uid_ref]!r} and {policy.name!r}"
                        ),
                        manifest_name=manifest.name,
                    )
                )
                continue
            owners[uid_ref] = policy.name
            desired = _jit_binding_payload(policy, resource)
            before = snapshot.get(uid_ref)
            if before is None:
                changes.append(
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        after=desired,
                        manifest_name=manifest.name,
                    )
                )
            elif before == desired:
                changes.append(
                    Change(
                        kind=ChangeKind.NOOP,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        before=dict(before),
                        after=dict(desired),
                        reason="jit binding matches mock state",
                        manifest_name=manifest.name,
                    )
                )
            else:
                changes.append(
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref=uid_ref,
                        resource_type="jit_access",
                        title=policy.name,
                        keeper_uid=None,
                        before=dict(before),
                        after=dict(desired),
                        manifest_name=manifest.name,
                    )
                )
    return changes


def _make_provider(
    ctx: click.Context,
    manifest_path: Path,
    *,
    pam: Manifest | None = None,
    vault: VaultManifestV1 | None = None,
    sharing: SharingManifestV1 | None = None,
    msp: MspManifestV1 | None = None,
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
    elif scim is not None:
        manifest_name = scim.name
    elif workflow is not None:
        manifest_name = "keeper-workflow"
    elif saas_rotation is not None:
        manifest_name = "keeper-saas-rotation"
    elif policy is not None:
        manifest_name = policy.name
    else:
        manifest_name = manifest_path.stem
    if provider_name == "mock" and ksm is not None:
        return ctx.obj.setdefault("_ksm_provider_instance", KsmMockProvider(manifest_name))
    if provider_name == "mock":
        return ctx.obj.setdefault("_provider_instance", MockProvider(manifest_name))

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
            ("ksm", ksm, True),
            ("enterprise", enterprise, True),
            ("enterprise_api_key", enterprise_api_key, True),
            ("rotation", rotation, True),
            ("jit", jit, True),
            ("scim", scim, True),
            ("privileged_access", privileged_access, True),
            ("nhi", nhi, True),
            ("ai_agent", ai_agent, True),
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


def _resolve_plan_output_format(as_json: bool, output_format: str | None) -> str:
    if output_format is None:
        return "json" if as_json else "table"

    normalized = output_format.strip().lower()
    if normalized in {"json", "table"}:
        return normalized

    raise CapabilityError(
        reason=(
            f"plan output format `{output_format}` is not implemented "
            "(supported formats: json, table)"
        ),
        next_action="use `--json`, `--format json`, or `--format table`",
    )


def _exit_from_plan(plan_obj: Plan) -> int:
    if plan_obj.conflicts:
        return EXIT_CONFLICT
    if plan_obj.is_clean:
        return EXIT_OK
    return EXIT_CHANGES


def _plan_to_dict(plan_obj: Plan) -> dict:
    return {
        "manifest_name": redact(plan_obj.manifest_name),
        "summary": {
            "create": len(plan_obj.creates),
            "update": len(plan_obj.updates),
            "delete": len(plan_obj.deletes),
            "conflict": len(plan_obj.conflicts),
            "noop": len(plan_obj.noops),
        },
        "order": plan_obj.order,
        "changes": [
            {
                "kind": change.kind.value,
                "uid_ref": redact(change.uid_ref),
                "resource_type": change.resource_type,
                "title": redact(change.title),
                "keeper_uid": redact(change.keeper_uid),
                "before": redact(change.before),
                "after": redact(change.after),
                "reason": redact(change.reason),
            }
            for change in plan_obj.changes
        ],
    }


@main.command("live-smoke")
@click.option(
    "--ksm-record-uid",
    required=True,
    envvar="KEEPER_LIVE_KSM_RECORD_UID",
    help="UID of the Keeper record holding the KSM bootstrap config",
)
@click.option(
    "--ksm-config",
    type=click.Path(path_type=Path),
    envvar="KEEPER_LIVE_KSM_CONFIG",
    help=(
        "Output path for the KSM config file produced by phase_bootstrap. "
        "If omitted, defaults to <workdir>/ksm.config. NOT a substitute for "
        "--ksm-record-uid (which is required and identifies the bootstrap record)."
    ),
)
@click.option(
    "--manifest",
    "manifest_path",
    required=True,
    type=click.Path(exists=True, path_type=Path),
    help="Smoke manifest to apply + diff",
)
@click.option(
    "--workdir",
    type=click.Path(path_type=Path),
    default=Path("./.live-smoke"),
    show_default=True,
    help="Working directory for transcripts + per-run artefacts",
)
@click.option(
    "--evidence-out",
    type=click.Path(path_type=Path),
    required=True,
    help="Where to write the sanitized proof transcript JSON",
)
@click.option(
    "--schema-family",
    required=True,
    help="Schema family being proven (e.g. pam-environment, keeper-vault)",
)
@click.option(
    "--schema-version",
    default="v1",
    show_default=True,
    help="Schema version being proven",
)
@click.option(
    "--commander-pin",
    default=None,
    help="Commander pin SHA; defaults to reading .commander-pin",
)
@click.pass_context
def live_smoke(
    ctx: click.Context,
    ksm_record_uid: str,
    ksm_config: Path | None,
    manifest_path: Path,
    workdir: Path,
    evidence_out: Path,
    schema_family: str,
    schema_version: str,
    commander_pin: str | None,
) -> None:
    """Run the live-tenant smoke loop and write a sanitized proof transcript.

    Phases: bootstrap-ksm → login → apply → diff (clean re-plan) → cleanup.

    Skipped without an active KSM-provisioned tenant. Sanitization in
    `keeper_manifest.cli._live.transcript` strips secrets, fingerprints UIDs;
    `secret_leak_check` is the post-write belt-and-braces grep.
    """
    from keeper_manifest.cli._live.runbook import iter_default_phases, make_workdir_cleanup
    from keeper_manifest.cli._live.transcript import (
        Transcript,
        secret_leak_check,
    )

    if commander_pin is None:
        pin_path = Path(__file__).resolve().parents[2] / ".commander-pin"
        commander_pin = pin_path.read_text().strip() if pin_path.exists() else "unknown"

    workdir.mkdir(parents=True, exist_ok=True)
    empty = workdir / "_smoke_empty.yml"
    if not empty.exists():
        empty.write_text('version: "1"\nname: _smoke_placeholder\nschema: pam-environment.v1\n')

    import hashlib as _hashlib

    ksm_app_name = (
        "keeper-manifest-live-" + _hashlib.sha256(str(workdir).encode("utf-8")).hexdigest()[:20]
    )[:64]
    cleanup_fn = make_workdir_cleanup(workdir=workdir, ksm_app_name=ksm_app_name)

    transcript = Transcript(
        schema_family=schema_family,
        schema_version=schema_version,
        commander_pin=commander_pin,
    )
    for phase in iter_default_phases(
        ksm_record_uid=ksm_record_uid,
        ksm_config_path=ksm_config,
        manifest_path=manifest_path,
        workdir=workdir,
        cleanup_callable=cleanup_fn,
    ):
        transcript.add_phase(phase)
        click.echo(f"[live-smoke] {phase.name}: {phase.status} ({phase.elapsed_ms}ms)")

    transcript.finalize()
    written_path = transcript.write(evidence_out)
    leaks = secret_leak_check(
        written_path.read_text(),
        env_keys=("KEEPER_CONFIG", "KEEPER_LIVE_KSM_CONFIG", "KEEPER_LOGIN_TOKEN"),
    )
    if leaks:
        click.echo(
            f"live-smoke: SECRET LEAK DETECTED — refusing to leave evidence file. warnings={leaks}",
            err=True,
        )
        written_path.unlink(missing_ok=True)
        sys.exit(EXIT_GENERIC)
    click.echo(f"[live-smoke] transcript: {written_path}")
    summary = transcript.summary()
    if summary["failed"] > 0:
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)


_MCP_HELP = "Run the Keeper Manifest MCP (Model Context Protocol) server."


@main.group("mcp", help=_MCP_HELP)
def mcp_cli() -> None:
    """MCP server commands."""


main.add_command(cmd_bundle)
main.add_command(drift_watch_cmd)
main.add_command(discover_cmd)
main.add_command(scan_cmd)
main.add_command(run_cmd, name="run")
main.add_command(verify_cmd, name="verify")
main.add_command(pull_cmd, name="pull")
main.add_command(audit_cmd, name="audit")
main.add_command(import_from_keepercmd_cmd, name="import-from-keepercmd")
main.add_command(shim_info_cmd, name="shim-info")
main.add_command(precommit_group)

from keeper_manifest.cli.cmd_ksm_ref import ksm_ref_group  # noqa: E402

main.add_command(ksm_ref_group, name="ksm-ref")

from keeper_manifest.cli.cmd_migrate import migrate_group  # noqa: E402

main.add_command(migrate_group, name="migrate")

from keeper_manifest.cli.cmd_report import _make_provider_from_ctx, report_cli  # noqa: E402

main.add_command(report_cli, name="report")

from keeper_manifest.cli.cmd_validate import validate  # noqa: E402

main.add_command(validate)

from keeper_manifest.cli.cmd_misc import (  # noqa: E402
    _dispatch_run_commander,
    bootstrap_ksm_cmd,
    doctor,
    export_cmd,
    orient,
    run_commander,
    spiffe_verify,
    webui,
)

main.add_command(doctor)
main.add_command(orient)
main.add_command(webui)
main.add_command(spiffe_verify)
main.add_command(export_cmd)
main.add_command(bootstrap_ksm_cmd)
main.add_command(run_commander)

from keeper_manifest.cli.cmd_plan import diff, import_, plan  # noqa: E402

main.add_command(plan)
main.add_command(diff)
main.add_command(import_)

from keeper_manifest.cli.cmd_apply import apply  # noqa: E402

main.add_command(apply)


@mcp_cli.command("serve")
def mcp_serve() -> None:
    """Start the Keeper Manifest MCP stdio server (JSON-RPC).

    The MCP server ships in the sibling ``keeper-manifest-mcp-server``
    distribution. This command auto-detects that package and dispatches
    to its entry point. If the package is not installed, you'll see a
    clear install hint.
    """
    try:
        from keeper_manifest_mcp_server.server import main as mcp_main  # noqa: PLC0415
    except ImportError as exc:
        click.echo(
            "The MCP server ships in a separate distribution.\n"
            "Install it with: pip install keeper-manifest-mcp-server\n"
            f"  detail: {exc}",
            err=True,
        )
        sys.exit(EXIT_GENERIC)
    mcp_main()


# ---------------------------------------------------------------------------
# refusal check


@main.command("refusal")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--max-age-days", default=90, show_default=True, help="Max allowed credential age in days."
)
@click.option(
    "--require-class", is_flag=True, default=False, help="Require secret_class on all resources."
)
@click.option("--json", "emit_json", is_flag=True, default=False)
@click.option("--exit-zero", is_flag=True, default=False, help="Always exit 0 (CI report mode).")
def refusal_check(
    path: str,
    max_age_days: int,
    require_class: bool,
    emit_json: bool,
    exit_zero: bool,
) -> None:
    """Run refusal policy checks on a manifest. Exit 2 if any ERROR violations found."""
    import yaml  # noqa: PLC0415

    from keeper_manifest.core.refusal import DEFAULT_PREDICATES, RefusalRunner  # noqa: PLC0415

    raw = Path(path).read_text(encoding="utf-8")
    doc = yaml.safe_load(raw) or {}
    if not isinstance(doc, dict):
        click.echo("manifest must parse to a mapping", err=True)
        sys.exit(EXIT_GENERIC)

    predicates = list(DEFAULT_PREDICATES)
    from keeper_manifest.core.refusal import refuse_missing_class  # noqa: PLC0415

    if refuse_missing_class not in predicates:
        predicates.append(refuse_missing_class)

    runner = RefusalRunner(
        predicates,
        max_age_days=max_age_days,
        required=require_class,
    )
    violations = runner.check(doc)

    if emit_json:
        import dataclasses  # noqa: PLC0415

        click.echo(json.dumps([dataclasses.asdict(v) for v in violations]))
        if exit_zero:
            sys.exit(EXIT_OK)
        has_error = any(v.severity == "error" for v in violations)
        has_warning = any(v.severity == "warning" for v in violations)
        if has_error:
            sys.exit(2)
        if has_warning:
            sys.exit(EXIT_GENERIC)
        sys.exit(EXIT_OK)

    console = Console()
    if not violations:
        console.print("[green]✓ No refusal violations[/green]")
        sys.exit(EXIT_OK)

    table = Table(show_header=True, header_style="bold")
    table.add_column("Severity")
    table.add_column("uid_ref")
    table.add_column("Predicate")
    table.add_column("Reason")

    _SEVERITY_COLOR = {"error": "red", "warning": "yellow", "info": "blue"}
    for v in violations:
        color = _SEVERITY_COLOR.get(v.severity, "white")
        table.add_row(
            f"[{color}]{v.severity}[/{color}]",
            v.uid_ref,
            v.predicate,
            v.reason,
        )
    console.print(table)

    if exit_zero:
        sys.exit(EXIT_OK)

    has_error = any(v.severity == "error" for v in violations)
    has_warning = any(v.severity == "warning" for v in violations)
    if has_error:
        sys.exit(2)
    if has_warning:
        sys.exit(EXIT_GENERIC)
    sys.exit(EXIT_OK)


# ---------------------------------------------------------------------------
# panic-revoke


@main.command("panic-revoke")
@click.argument("uid_ref")
@click.option(
    "--manifest",
    "manifest_path",
    required=True,
    type=click.Path(exists=True),
    help="Manifest file to annotate.",
)
@click.option("--reason", required=True, help="Reason for revocation (required for audit trail).")
@click.option("--dry-run", is_flag=True, default=False)
def panic_revoke(
    uid_ref: str,
    manifest_path: str,
    reason: str,
    dry_run: bool,
) -> None:
    """Mark a resource for emergency revocation in the manifest. Writes a YAML comment block."""
    import datetime  # noqa: PLC0415

    file_path = Path(manifest_path)
    text = file_path.read_text(encoding="utf-8")

    timestamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    annotation = (
        f"# PANIC-REVOKE: {uid_ref}\n"
        f"# Reason: {reason}\n"
        f"# Timestamp: {timestamp}\n"
        f"# Action required: rotate or delete this resource immediately\n"
    )

    # Find the line containing uid_ref and insert comment block above it
    lines = text.splitlines(keepends=True)
    insert_idx: int | None = None
    for i, line in enumerate(lines):
        if uid_ref in line:
            insert_idx = i
            break

    if insert_idx is None:
        click.echo(f"uid_ref {uid_ref!r} not found in manifest", err=True)
        sys.exit(EXIT_GENERIC)

    annotated_lines = lines[:insert_idx] + [annotation] + lines[insert_idx:]
    annotated_text = "".join(annotated_lines)

    console = Console()
    if dry_run:
        click.echo(annotation, nl=False)
        console.print(f"[yellow]dry-run: annotation NOT written for {uid_ref}[/yellow]")
        sys.exit(EXIT_OK)

    file_path.write_text(annotated_text, encoding="utf-8")
    console.print(f"[red]⚠ Panic revoke annotation added for {uid_ref}[/red]")
    sys.exit(EXIT_OK)


# Click group alias for test compatibility
cli = main


if __name__ == "__main__":
    main()
