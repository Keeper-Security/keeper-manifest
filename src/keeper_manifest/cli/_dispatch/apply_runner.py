"""Apply dispatch runner for CLI manifests."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

import click

from keeper_manifest.core import CapabilityError
from keeper_manifest.core.capabilities import (
    DISPATCH_ATTR_TO_FAMILY,
    get_family_descriptor,
    require_static_family_support,
)
from keeper_manifest.core.domains.enterprise.models_enterprise_api_key import (
    ENTERPRISE_API_KEY_FAMILY,
)
from keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
)
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import assert_outcomes_postconditions
from keeper_manifest.core.planner import Plan, PreparedPlan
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
    if attr in _APPLY_REQUIRED_CAPABILITIES:
        capability_name, next_action = _APPLY_REQUIRED_CAPABILITIES[attr]
        return CapabilityError(
            reason=f"provider {provider_name!r} has no {capability_name} apply support",
            next_action=next_action,
        )
    family_id = DISPATCH_ATTR_TO_FAMILY.get(attr, attr)
    desc = get_family_descriptor(family_id)
    return CapabilityError(
        reason=f"provider {provider_name!r} has no {family_id} apply support",
        next_action=(
            (desc.refusal_next_action if desc is not None else None)
            or f"use `--provider commander` for {family_id} apply or `--provider mock` for offline simulation"
        ),
    )


def _dispatch_apply_plan_bound(
    bundle: PlanLoadBundle,
    provider: Any,
    plan_obj: Plan | PreparedPlan,
    *,
    provider_name: str,
    manifest_path: Path,
    dry_run: bool,
    allow_terraform_execution: bool = False,
    manifest_workdir: Path | None = None,
) -> list[ApplyOutcome]:
    if isinstance(plan_obj, PreparedPlan):
        from keeper_manifest.providers._commander.provider_helpers import (
            _is_local_terraform_bundle,
        )

        context_fn = (
            None
            if _is_local_terraform_bundle(provider, bundle)
            else getattr(provider, "_context_identity_for_params", None)
        )
        plan_obj.assert_ready_for_apply(
            dry_run=dry_run,
            expected_manifest_name=bundle.manifest_name,
            expected_context=context_fn() if callable(context_fn) else None,
        )
    if isinstance(plan_obj, PreparedPlan):
        from keeper_manifest.providers.mock import MockProvider

        if isinstance(provider, MockProvider) or (
            getattr(bundle, "gateway_ha", None) is None and provider_name != "service"
        ):
            if any(step.bound_target_uid for step in plan_obj.steps):
                raise CapabilityError(
                    reason="native Plan bridge cannot enforce prepared bound target UIDs; refusing before effects"
                )
            # Nonremote compatibility adapter. Native prepared pilots retain
            # the original PreparedPlan and its bound target guards.
            plan_obj = plan_obj.to_plan()
    outcomes = _dispatch_apply_plan_unchecked(
        bundle,
        provider,
        plan_obj,
        provider_name=provider_name,
        manifest_path=manifest_path,
        dry_run=dry_run,
        allow_terraform_execution=allow_terraform_execution,
        manifest_workdir=manifest_workdir,
    )
    assert_outcomes_postconditions(outcomes, dry_run=dry_run)
    return outcomes


def _dispatch_apply_plan_unchecked(
    bundle: PlanLoadBundle,
    provider: Any,
    plan_obj: Plan | PreparedPlan,
    *,
    provider_name: str,
    manifest_path: Path,
    dry_run: bool,
    allow_terraform_execution: bool = False,
    manifest_workdir: Path | None = None,
) -> list[ApplyOutcome]:
    # manifest_workdir is the source manifest's directory; manifest_path may point to a
    # resolved temp file (SEC-002) in the OS temp dir when credential refs were present.
    if provider_name != "mock":
        runtime_profile = (
            provider.commander_capability_profile()
            if (provider_name == "commander" and hasattr(provider, "commander_capability_profile"))
            else None
        )
        for slot_attr, family_id in DISPATCH_ATTR_TO_FAMILY.items():
            slot_val = getattr(bundle, slot_attr, None)
            if slot_val is None:
                continue
            require_static_family_support(provider_name, family_id, "apply")
            if runtime_profile is not None:
                decision = runtime_profile.evaluate_family(
                    family_id,
                    "apply",
                    manifest=slot_val,
                )
                if not decision.supported:
                    raise CapabilityError(
                        reason=decision.reason or f"provider 'commander' cannot apply {family_id}",
                        next_action=decision.next_action or "install keepercommander>=18.0.0,<19",
                    )

    workdir = manifest_workdir or manifest_path.parent
    registry = DispatchRegistry()
    for attr in registry.apply_order:
        manifest = getattr(bundle, attr, None)
        if manifest is None:
            continue
        if attr == "k8s_eso":
            if provider_name == "mock":
                return provider.apply_plan(plan_obj, dry_run=dry_run)
            return K8sEsoProvider().apply_plan(
                plan_obj.to_plan() if isinstance(plan_obj, PreparedPlan) else plan_obj,
                dry_run=dry_run,
            )
        if attr == "terraform":
            if provider_name == "mock":
                return provider.apply_plan(plan_obj, dry_run=dry_run)
            if not dry_run and not allow_terraform_execution:
                raise click.ClickException(
                    "Refusing to execute Terraform workspace code during apply. "
                    "Only pass --allow-terraform-execution for a trusted workspace."
                )
            tf_plan = plan_obj.to_plan() if isinstance(plan_obj, PreparedPlan) else plan_obj
            if getattr(tf_plan, "_terraform_manifest", None) is None:
                raise CapabilityError(
                    reason="Terraform plan is missing bound source manifest",
                    next_action="rebuild the plan from the target manifest before applying",
                )
            return TerraformProvider(
                workdir=workdir,
                allow_execution=allow_terraform_execution,
            ).apply_plan(
                tf_plan,
                dry_run=dry_run,
            )

        if isinstance(plan_obj, Plan):
            plan_obj._mock_target_mc = getattr(manifest, "target_mc", None) or ""  # type: ignore[attr-defined]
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


def _dispatch_apply_plan_for_context(
    bundle: Any,
    provider: Any,
    plan_obj: Any,
    *,
    provider_name: Any,
    manifest_path: Any,
    dry_run: Any,
    allow_terraform_execution: Any = False,
    manifest_workdir: Any = None,
    mc_params: Any = None,
) -> Any:
    import click

    from keeper_manifest.core.checkpoint import ApplyRunSession
    from keeper_manifest.providers._commander.provider_helpers import (
        _bundle_target_mc,
        _durable_context_for_bundle,
        _durable_context_for_provider,
        _is_local_terraform_bundle,
    )

    ctx = click.get_current_context(silent=True)
    parent = (
        ctx.obj.get("_apply_run_session") if ctx is not None and isinstance(ctx.obj, dict) else None
    )
    previous = {
        name: (hasattr(provider, name), getattr(provider, name, None))
        for name in ("_apply_run_session", "_apply_manifest_path")
    }
    target_mc = _bundle_target_mc(bundle)
    is_local_tf = _is_local_terraform_bundle(provider, bundle)
    effective_workdir = manifest_workdir or (
        Path(manifest_path).parent if manifest_path is not None else None
    )
    try:
        if parent is not None and not dry_run:
            assert ctx is not None
            from keeper_manifest.core.apply_state import _apply_namespace

            fallback = next(
                (
                    key
                    for key in DispatchRegistry().apply_order
                    if getattr(bundle, key, None) is not None
                ),
                "pam",
            )
            namespace = _apply_namespace(bundle, fallback)
            if is_local_tf:
                identity = _durable_context_for_bundle(
                    provider,
                    bundle,
                    provider_name,
                    workdir=effective_workdir,
                )
            else:
                identity = _durable_context_for_provider(
                    provider,
                    provider_name,
                    mc_params=mc_params,
                    target_mc=target_mc,
                )
            admitted = ctx.obj.get("_apply_plan_context_identity")
            if admitted is not None and admitted.key() != identity.key():
                raise CapabilityError(reason="apply account/context changed after planning")
            view = parent.registry.for_scope(identity, namespace)
            context_fn = (
                None if is_local_tf else getattr(provider, "_context_identity_for_params", None)
            )
            if provider_name == "service":
                from keeper_manifest.core.interfaces import ContextIdentity

                def context_fn() -> Any:
                    return ContextIdentity(
                        provider="service", folder_uid=provider._require_folder()
                    )
            elif mc_params is not None and callable(context_fn):
                raw_context_fn = context_fn

                def context_fn() -> Any:
                    return raw_context_fn(
                        mc_params,
                        target_mc=str(target_mc) if target_mc is not None else None,
                    )

            current_runtime = context_fn() if callable(context_fn) else None
            session = ApplyRunSession(
                parent.journal,
                view,
                parent.source_path,
                parent.source_digest,
                identity,
                namespace,
                runtime_context=current_runtime,
                _identity_resolver=(
                    (
                        lambda: _durable_context_for_bundle(
                            provider,
                            bundle,
                            provider_name,
                            workdir=effective_workdir,
                        )
                    )
                    if is_local_tf
                    else (
                        lambda: _durable_context_for_provider(
                            provider,
                            provider_name,
                            mc_params=mc_params,
                            target_mc=target_mc,
                        )
                    )
                ),
                _runtime_resolver=context_fn if callable(context_fn) else None,
            )
            provider._apply_run_session = session
            provider._apply_manifest_path = str(parent.source_path)
            if provider_name == "service":
                return provider._apply_plan_with_run_session(
                    plan_obj, dry_run=dry_run, run_session=session
                )
        return _dispatch_apply_plan_bound(
            bundle,
            provider,
            plan_obj,
            provider_name=provider_name,
            manifest_path=manifest_path,
            dry_run=dry_run,
            allow_terraform_execution=allow_terraform_execution,
            manifest_workdir=manifest_workdir,
        )
    finally:
        for name, (existed, value) in previous.items():
            if existed:
                setattr(provider, name, value)
            elif hasattr(provider, name):
                delattr(provider, name)


def _dispatch_apply_plan(
    bundle: Any,
    provider: Any,
    plan_obj: Any,
    *,
    provider_name: str,
    manifest_path: Path,
    dry_run: bool,
    allow_terraform_execution: bool = False,
    manifest_workdir: Path | None = None,
) -> Any:
    from keeper_manifest.providers._commander.provider_helpers import _with_resolved_mc

    return _with_resolved_mc(
        provider,
        bundle,
        provider_name,
        lambda mc_params=None: _dispatch_apply_plan_for_context(
            bundle,
            provider,
            plan_obj,
            provider_name=provider_name,
            manifest_path=manifest_path,
            dry_run=dry_run,
            allow_terraform_execution=allow_terraform_execution,
            manifest_workdir=manifest_workdir,
            mc_params=mc_params,
        ),
    )
