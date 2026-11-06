"""Apply dispatch runner for CLI manifests."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from keeper_manifest.core import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.models_enterprise_api_key import ENTERPRISE_API_KEY_FAMILY
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider
from keeper_manifest.providers.terraform_provider import TerraformProvider

from .registry import DispatchRegistry

if TYPE_CHECKING:
    from keeper_manifest.cli.main import PlanLoadBundle


_APPLY_REQUIRED_CAPABILITIES: dict[str, tuple[str, str]] = {
    "identity": (
        "keeper-integrations-identity.v1",
        "use `--provider commander` with domain, scim, automator, and public-api-key commands",
    ),
    "jit": (
        "jit-access.v1",
        "use Commander 18.x with PAM workflow + pam access user provision workaround",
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
        "use `--provider commander` for SCIM endpoint push/list apply or "
        "`--provider mock` for offline simulation",
    ),
    "enterprise": (
        "keeper-enterprise.v1",
        "use `--provider commander` for Commander enterprise apply "
        "or `--provider mock` for offline simulation",
    ),
    "enterprise_api_key": (
        ENTERPRISE_API_KEY_FAMILY,
        "use `--provider commander` with a Commander release that provides "
        "public-api-key list/generate/revoke",
    ),
    "events": (
        "keeper-integrations-events.v1",
        "use `--provider commander` with audit-alert and public-api-key commands",
    ),
    "admin_bootstrap": (
        MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "use `--provider commander` for Commander apply support "
        "or `--provider mock` for offline simulation",
    ),
    "pam_extended": (
        "keeper-pam-extended.v1",
        "use `--provider commander` for discovery_rules apply "
        "(PAMGatewayActionDiscoverRuleAddCommand/UpdateCommand/RemoveCommand); "
        "rotation_schedules remain upstream-gap (per-record only via "
        "'pam rotation edit')",
    ),
    "nhi": (
        "nhi-agent.v1",
        "use `--provider commander` for KSM-backed NHI inventory/apply "
        "or `--provider mock` for offline simulation",
    ),
    "ai_agent": (
        "ai-agent.v1",
        "use `--provider commander` for upstream GA diagnostics "
        "or `--provider mock` for offline simulation",
    ),
    "privileged_access": (
        "keeper-privileged-access.v1",
        "use `--provider commander` with PAMAccessUserProvisionCommand / "
        "PAMAccessGroupAddUserCommand or `--provider mock` for offline simulation",
    ),
    "workflow": (
        "keeper-workflow.v1",
        "use `--provider commander` with WorkflowCreateCommand/UpdateCommand "
        "or `--provider mock` for offline simulation",
    ),
    "saas_rotation": (
        "keeper-saas-rotation.v1",
        "use `--provider commander` with PAM SaaS config/set/update commands "
        "or `--provider mock` for offline simulation",
    ),
    "secrets_sync": (
        "keeper-secrets-sync.v1",
        "use `--provider commander` with pam universal-sync-config "
        "or `--provider mock` for offline simulation",
    ),
    "email": (
        "keeper-email.v1",
        "use `--provider commander` with email-config create/list/delete support",
    ),
    "siem": (
        "keeper-siem.v1",
        "use `--provider commander` for audit-alert apply or "
        "`--provider mock` for offline simulation",
    ),
}

_APPLY_NO_FALLBACK_ATTRS = frozenset({"msp", "epm_policy"})
_APPLY_MANIFEST_KWARG_ATTRS = frozenset({"ksm", "enterprise"})
_APPLY_MANIFEST_POSITIONAL_ATTRS = frozenset({"admin_bootstrap"})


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
    registry = DispatchRegistry()
    for attr in registry.apply_order:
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

        method_name = registry.apply_dispatch[attr]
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
