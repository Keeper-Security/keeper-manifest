"""Plan dispatch runners for CLI manifests."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

import click

from keeper_manifest.core import (
    Change,
    ChangeKind,
    compute_diff,
    compute_msp_diff,
)
from keeper_manifest.core.domains.msp.msp_target_admin_bootstrap_diff import (
    compute_msp_target_admin_bootstrap_diff,
)
from keeper_manifest.core.domains.msp.msp_target_admin_bootstrap_diff import (
    scrub_password_fields as _scrub_admin_bootstrap_password_fields,
)
from keeper_manifest.core.domains.pam.epm_diff import compute_epm_diff, compute_epm_policy_diff
from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider
from keeper_manifest.providers.terraform_provider import TerraformProvider

from .registry import DispatchRegistry

if TYPE_CHECKING:
    from keeper_manifest.cli.main import PlanLoadBundle


_PLAN_EMPTY_STATE_ATTRS: frozenset[str] = frozenset()
_PLAN_STATE_ATTRS: dict[str, str] = {
    "ksm": "live_ksm",
    "policy": "live_policies",
    "scim": "live_scim_endpoints",
    "enterprise": "live_enterprise",
    "enterprise_api_key": "live_enterprise_api_keys",
    "identity": "live_identity_configuration",
    "events": "live_events_configuration",
    "workflow": "live_workflows",
    "workflow_gate": "live_workflow_gates",
    "siem": "live_siem_alerts",
    "saas_rotation": "live_saas_rotation",
    "secrets_sync": "live_secrets_sync",
    "email": "live_email_configs",
    "tunnel_m": "live_tunnel_configs",
    "connection_profile_m": "live_connection_profiles",
    "gateway_ha": "live_gateway_ha",
    "privileged_access": "live_privileged_access",
    "pam_extended": "live_pam_extended",
    "keeper_drive_m": "live_keeper_drive",
    "epm_policy": "live_epm_policy_rules",
}


def observe_vault_trash(provider: Any, *, is_mock: bool) -> Any:
    """Read Keeper Trash as an explicit verified or unavailable ``TrashObservation``."""
    from keeper_manifest.core.interfaces import TrashObservation  # noqa: PLC0415
    from keeper_manifest.core.redact import redact  # noqa: PLC0415

    explicit_fixture = getattr(provider, "_trashed_records", None)
    if explicit_fixture is not None:
        if isinstance(explicit_fixture, TrashObservation):
            return explicit_fixture
        if isinstance(explicit_fixture, Exception):
            reason = str(redact(str(explicit_fixture))) or type(explicit_fixture).__name__
            return TrashObservation.unavailable(reason)
        if isinstance(explicit_fixture, (list, tuple)):
            return TrashObservation.verified_records(explicit_fixture)
        return TrashObservation.unavailable(
            "invalid _trashed_records fixture; expected list of records"
        )

    trash_reader = getattr(provider, "discover_trashed_records", None)
    if callable(trash_reader):
        try:
            rows = trash_reader()
        except Exception as exc:  # noqa: BLE001
            reason = str(redact(str(exc))) or type(exc).__name__
            return TrashObservation.unavailable(reason)
        if isinstance(rows, TrashObservation):
            return rows
        if isinstance(rows, (list, tuple)):
            return TrashObservation.verified_records(rows)
        return TrashObservation.unavailable("Trash discovery returned an unexpected payload type")

    if is_mock:
        return TrashObservation.verified_records(())
    return TrashObservation.unavailable(
        f"live provider {type(provider).__name__} does not implement discover_trashed_records()"
    )


def _plan_state_arg(bundle: PlanLoadBundle, attr: str) -> Any:
    if attr in getattr(bundle, "family_live_state", {}):
        return bundle.family_live_state[attr]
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
    registry = DispatchRegistry()
    fn = cast("Callable[..., list[Change]]", registry.plan_dispatch[attr])
    extra_kwargs: dict[str, Any] = {}
    if attr == "gateway_ha":
        obs = getattr(bundle, "live_gateway_ha_observation", None)
        if obs is not None:
            import time  # noqa: PLC0415

            extra_kwargs["observation"] = obs
            extra_kwargs["now_monotonic"] = time.monotonic()
            provider_obj = getattr(bundle, "provider", None)
            ctx_fn = getattr(provider_obj, "_context_identity_for_params", None)
            if callable(ctx_fn):
                get_params_fn = getattr(provider_obj, "_get_keeper_params", None)
                active_params = getattr(provider_obj, "_keeper_params", None)
                if callable(get_params_fn):
                    try:
                        active_params = get_params_fn()
                    except Exception:  # noqa: BLE001
                        active_params = getattr(provider_obj, "_keeper_params", None)
                extra_kwargs["expected_context"] = ctx_fn(active_params)
    changes = fn(
        manifest,
        _plan_state_arg(bundle, attr),
        manifest_name=bundle.manifest_name,
        allow_delete=allow_delete,
        **extra_kwargs,
    )
    return changes, manifest


def _dispatch_plan_changes(
    ctx: click.Context,
    manifest_path: Path,
    bundle: PlanLoadBundle,
    *,
    allow_delete: bool,
) -> tuple[list[Change], Any]:
    registry = DispatchRegistry()
    for attr in registry.plan_order:
        if getattr(bundle, attr, None) is None:
            continue
        if attr == "epm_policy":
            assert bundle.epm_policy is not None
            changes = list(bundle.live_epm_policy_conflicts)
            changes.extend(
                compute_epm_policy_diff(
                    bundle.epm_policy,
                    bundle.live_epm_policy_rules,
                    manifest_name=bundle.manifest_name,
                    allow_delete=allow_delete,
                )
            )
            return changes, bundle.epm_policy
        if attr in registry.plan_dispatch:
            changes, manifest = _dispatch_registered_plan_changes(
                bundle, attr, allow_delete=allow_delete
            )
            if (
                ctx.obj.get("provider", "mock") != "mock"
                and attr in {"nhi", "ai_agent", "pipeline_env", "spiffe"}
                and any(change.kind in (ChangeKind.UPDATE, ChangeKind.DELETE) for change in changes)
            ):
                from keeper_manifest.core.errors import CapabilityError

                raise CapabilityError(
                    reason=f"{attr} UPDATE/DELETE lifecycle lacks verified native identity/readback",
                    next_action="use keeper-ksm.v1 for managed client lifecycle or mock mode for offline rehearsal",
                )
            return changes, manifest
        if attr == "pam":
            assert bundle.pam is not None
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
            from keeper_manifest.cli.main import compute_vault_diff as _compute_vault_diff

            assert bundle.vault is not None
            is_mock = str(ctx.obj.get("provider", "mock")) == "mock"
            trash_observation = observe_vault_trash(bundle.provider, is_mock=is_mock)
            return (
                _compute_vault_diff(
                    bundle.vault,
                    bundle.live,
                    manifest_name=bundle.manifest_name,
                    allow_delete=allow_delete,
                    live_record_type_defs=bundle.live_record_type_defs,
                    trash_observation=trash_observation,
                ),
                bundle.vault,
            )
        if attr == "msp":
            assert bundle.msp is not None
            return (
                compute_msp_diff(
                    bundle.msp,
                    bundle.live_msp,
                    allow_delete=allow_delete,
                ),
                bundle.msp,
            )
        if attr == "sharing":
            from keeper_manifest.cli.main import _build_sharing_changes

            assert bundle.sharing is not None
            return (
                _build_sharing_changes(
                    bundle.provider,
                    bundle.sharing,
                    allow_delete=allow_delete,
                    manifest_name=bundle.manifest_name,
                ),
                bundle.sharing,
            )
        if attr == "epm":
            assert bundle.epm is not None
            changes = compute_epm_diff(
                bundle.epm,
                bundle.live_epm_policies,
                manifest_name=bundle.manifest_name,
                allow_delete=allow_delete,
            )
            return changes, bundle.epm
        if attr == "admin_bootstrap":
            assert bundle.admin_bootstrap is not None
            raw_changes = compute_msp_target_admin_bootstrap_diff(
                bundle.admin_bootstrap,
                live_tenant_users=cast(
                    list[Mapping[str, Any]],
                    bundle.live_admin_bootstrap_users,
                ),
                manifest_name=bundle.manifest_name,
            )
            return (
                [_scrub_admin_bootstrap_password_fields(c) for c in raw_changes],
                bundle.admin_bootstrap,
            )
        if attr == "terraform":
            assert bundle.terraform is not None
            workdir = ctx.obj.get("_manifest_workdir") or manifest_path.parent
            offline = str(ctx.obj.get("provider", "mock")) == "mock"
            initialized = (Path(workdir) / ".terraform").exists()
            if offline or not initialized:
                tf_plan = TerraformProvider.offline_plan(bundle.terraform, workdir=workdir)
            elif not ctx.obj.get("_allow_terraform_execution", False):
                raise click.ClickException(
                    "Refusing to execute Terraform workspace code during planning. "
                    "Only pass --allow-terraform-execution for a trusted workspace."
                )
            else:
                tf_plan = TerraformProvider(
                    workdir=workdir,
                    allow_execution=True,
                ).plan(
                    bundle.terraform,
                    offline=False,
                )
            tf_digest = getattr(tf_plan, "_terraform_workspace_digest", None)
            if isinstance(tf_digest, str) and tf_digest.strip():
                ctx.obj["_terraform_workspace_digest"] = tf_digest.strip().lower()
            return list(tf_plan.changes), bundle.terraform
        if attr == "k8s_eso":
            assert bundle.k8s_eso is not None
            if ctx.obj.get("provider") == "mock":
                k8s_plan = K8sEsoProvider.offline_plan(bundle.k8s_eso)
            else:
                k8s_plan = K8sEsoProvider().plan(bundle.k8s_eso)
            ctx.obj["_k8s_eso_live_bindings"] = dict(
                getattr(k8s_plan, "_k8s_eso_live_bindings", None) or {}
            )
            return list(k8s_plan.changes), bundle.k8s_eso
        if attr == "rotation":
            from keeper_manifest.cli.main import _build_rotation_policy_changes

            assert bundle.rotation is not None
            return (
                _build_rotation_policy_changes(
                    bundle.rotation,
                    bundle.live_rotation_policies,
                ),
                bundle.rotation,
            )
        if attr == "jit":
            from keeper_manifest.cli.main import _build_jit_policy_changes

            assert bundle.jit is not None
            provider_name = str(ctx.obj.get("provider") or "mock")
            if provider_name != "mock" and not callable(
                getattr(bundle.provider, "jit_bindings_snapshot", None)
            ):
                raise CapabilityError(
                    reason=(
                        f"jit-access.v1 native planning/apply on provider {provider_name!r} "
                        "is unsupported without verified live readback"
                    ),
                    resource_type="jit-access.v1",
                    next_action=(
                        "use --provider mock for offline validation, or compose live JIT "
                        "controls with keeper-workflow.v1 and keeper-privileged-access.v1"
                    ),
                )
            return _build_jit_policy_changes(bundle.jit, bundle.provider), bundle.jit
        break
    raise CapabilityError(
        "plan is not supported for this manifest family; "
        "use `keeper-manifest validate` to check schema only",
        next_action="keeper-manifest validate <path>",
    )
