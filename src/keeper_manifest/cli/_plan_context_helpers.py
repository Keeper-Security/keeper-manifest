"""Manifest slot unpacking, execution order builders, and live discovery helpers for CLI plan context."""

from __future__ import annotations

import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import click

from keeper_manifest.cli.output import _echo_capability_error
from keeper_manifest.core import (
    CapabilityError,
    Change,
    ChangeKind,
)
from keeper_manifest.core.domains.enterprise.models_enterprise_api_key import (
    ENTERPRISE_API_KEY_FAMILY,
)
from keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.domains.pam.models_epm import (
    EpmPolicyManifestV1,
)
from keeper_manifest.core.interfaces import LiveRecord, ObservedSnapshot

from ._plan_context_order import (
    _MANIFEST_SLOT_LOADERS,
    _PLAN_MANIFEST_NAME_RESOLVERS,
    _PLAN_ORDER_BUILDERS,
    _build_plan_execution_order,
    _load_plan_typed_manifest,
    _load_plan_typed_manifest_unsupported_fallback,
    _manifest_name_email,
    _manifest_name_from_stem,
    _manifest_name_manifest_spec,
    _manifest_name_siem,
    _plan_manifest_slot_loader,
    _plan_order_admin_bootstrap,
    _plan_order_automator,
    _plan_order_device_approval,
    _plan_order_empty,
    _plan_order_enterprise,
    _plan_order_enterprise_api_key,
    _plan_order_epm,
    _plan_order_epm_policy,
    _plan_order_events,
    _plan_order_identity,
    _plan_order_jit,
    _plan_order_k8s_eso,
    _plan_order_ksm,
    _plan_order_manifest_spec,
    _plan_order_msp,
    _plan_order_pam,
    _plan_order_pam_extended,
    _plan_order_policy,
    _plan_order_rotation,
    _plan_order_saas_rotation,
    _plan_order_scim,
    _plan_order_secrets_sync,
    _plan_order_sharing,
    _plan_order_terraform,
    _plan_order_uid_ref_iter,
    _plan_order_vault,
    _plan_order_workflow,
    _PlanManifestSlots,
    _read_plan_lock_intents,
    _resolve_plan_manifest_name,
    _unpack_typed_manifest,
)

EXIT_GENERIC = 1
EXIT_SCHEMA = 2
EXIT_REF = 3
EXIT_CAPABILITY = 5

try:
    from keeper_manifest.core.domains.pam.models_pam_extended import (
        PAM_EXTENDED_FAMILY,
        PamExtendedManifestV1,
    )
except ImportError:
    PAM_EXTENDED_FAMILY = "keeper-pam-extended.v1"  # type: ignore[assignment]

    class PamExtendedManifestV1:  # type: ignore[no-redef]
        """Stub for stripped private module."""


def _load_admin_bootstrap_context(
    ctx: click.Context,
    provider: Any,
    admin_bootstrap: MspTargetAdminBootstrapManifestV1,
) -> list[dict[str, Any]]:
    # Plan-time discover for msp-target-admin-bootstrap.v1 lives on the
    # _MspTargetAdminBootstrapMixin (CommanderCliProvider) and also on
    # MockProvider's shim wrapper. We delegate to discover_enterprise_for_target_mc
    # via the mixin helper so the live snapshot reflects the target MC
    # tenant (Phase E framing) - see
    # keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap.py.
    discover_bootstrap_manifest = getattr(provider, "discover_msp_target_admin_bootstrap", None)
    discover_bootstrap_users = getattr(provider, "discover_target_admin_bootstrap_users", None)
    if discover_bootstrap_manifest is None and discover_bootstrap_users is None:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(
            f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
            f"has no {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY} discovery support"
        )
        sys.exit(EXIT_CAPABILITY)
    try:
        if discover_bootstrap_manifest is not None:
            return discover_bootstrap_manifest(admin_bootstrap)
        assert discover_bootstrap_users is not None
        return discover_bootstrap_users(admin_bootstrap.target_mc)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_optional_plan_state(
    provider: Any,
    method_name: str,
    manifest: Any,
) -> dict[str, Any]:
    discover = getattr(provider, method_name, None)
    if discover is None:
        return {}
    try:
        snapshot = discover(manifest)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)
    return dict(snapshot or {})


def _epm_policy_live_rules_from_snapshot(
    snapshot: Mapping[str, Any],
    manifest: EpmPolicyManifestV1,
    *,
    manifest_name: str,
) -> tuple[dict[str, Any], list[Change]]:
    rows = snapshot.get("policies") or []
    if not isinstance(rows, list):
        return {}, []

    from keeper_manifest.core.boundaries.identity import index_unique_by_key  # noqa: PLC0415

    desired_by_name = {
        name: policy.model_dump(mode="python", exclude_unset=True)
        for name, policy in index_unique_by_key(
            manifest.policies,
            key=lambda policy: str(policy.name),
            entity_label="EPM policy",
            hint="ensure EPM policy names are unique within the manifest",
        ).items()
    }
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        name = row.get("name") or row.get("policy_name")
        uid_ref = row.get("uid_ref") or name
        key = str(name if name in desired_by_name else uid_ref)
        desired = desired_by_name.get(str(name), {})
        payload: dict[str, Any] = {}
        for desired_field in desired:
            value = row.get(desired_field)
            if value is not None:
                payload[desired_field] = value
        if payload:
            # Always preserve identity, ownership marker, and core live diff fields so
            # updates target by real keeper_uid and enable/control/status drift stays visible.
            for meta_key in (
                "keeper_uid",
                "policy_uid",
                "uid_ref",
                "marker",
                "manager",
                "policy_type",
                "control",
                "default_effect",
                "status",
                "enable",
            ):
                if meta_key not in payload and row.get(meta_key) is not None:
                    payload[meta_key] = row[meta_key]
        else:
            payload = dict(row)
        grouped.setdefault(key, []).append(payload)

    live: dict[str, Any] = {}
    conflicts: list[Change] = []
    for key, values in grouped.items():
        if len(values) == 1:
            live[key] = values[0]
            continue
        conflicts.append(
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref=key,
                resource_type="epm_policy_rule",
                title=key,
                before={"key": key, "count": len(values)},
                reason=f"duplicate live EPM policy key: {key}",
                manifest_name=manifest_name,
            )
        )
    return live, conflicts


@dataclass
class _PlanLiveState:
    live: list[LiveRecord] = field(default_factory=list)
    live_msp: list[dict[str, Any]] = field(default_factory=list)
    live_ksm: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    live_record_type_defs: list[dict[str, Any]] = field(default_factory=list)
    live_enterprise: dict[str, Any] | None = None
    live_enterprise_api_keys: Any = field(default_factory=lambda: {"api_keys": []})
    live_identity_configuration: dict[str, Any] = field(default_factory=dict)
    live_events_configuration: dict[str, Any] = field(default_factory=dict)
    live_rotation_policies: dict[str, Any] = field(default_factory=dict)
    live_policies: dict[str, Any] = field(default_factory=dict)
    live_saas_rotation: dict[str, Any] = field(default_factory=dict)
    live_secrets_sync: dict[str, Any] = field(default_factory=dict)
    live_email_configs: dict[str, Any] = field(default_factory=dict)
    live_scim_endpoints: dict[str, Any] = field(default_factory=dict)
    live_tunnel_configs: dict[str, Any] = field(default_factory=dict)
    live_connection_profiles: dict[str, Any] = field(default_factory=dict)
    live_gateway_ha: dict[str, Any] | None = None
    live_gateway_ha_observation: ObservedSnapshot[Any] | None = None
    live_privileged_access: dict[str, Any] = field(default_factory=dict)
    live_pam_extended: dict[str, Any] = field(default_factory=dict)
    live_keeper_drive: dict[str, Any] = field(default_factory=dict)
    live_workflows: dict[str, Any] = field(default_factory=dict)
    live_workflow_gates: dict[str, Any] = field(default_factory=dict)
    live_siem_alerts: dict[str, Any] = field(default_factory=dict)
    live_epm_policies: dict[str, Any] = field(default_factory=dict)
    live_epm_policy_rules: dict[str, Any] = field(default_factory=dict)
    live_epm_policy_conflicts: list[Change] = field(default_factory=list)
    live_admin_bootstrap_users: list[dict[str, Any]] = field(default_factory=list)


def _discover_plan_ksm_state(ctx: click.Context, provider: Any) -> dict[str, list[dict[str, Any]]]:
    try:
        discover_ksm_state = provider.discover_ksm_state
    except AttributeError:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(
            f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} has no KSM discovery support"
        )
        sys.exit(EXIT_CAPABILITY)
    try:
        return discover_ksm_state()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_msp_state(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> list[dict[str, Any]]:
    assert slots.msp is not None
    try:
        discover_msp = getattr(provider, "discover_msp", None)
        if discover_msp is not None:
            return list(discover_msp(slots.msp) or [])
        return provider.discover_managed_companies()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_enterprise_state(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    *,
    manifest_name: str | None = None,
) -> dict[str, Any] | None:
    assert slots.enterprise is not None
    if (
        manifest_name
        and hasattr(provider, "_manifest_name")
        and not getattr(provider, "_manifest_name", None)
    ):
        try:
            provider._manifest_name = manifest_name
        except Exception:  # noqa: BLE001 - read-only custom test provider stub
            pass
    try:
        discover_ent = provider.discover_enterprise
    except AttributeError:
        from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

        km_output.emit_err(
            f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
            "has no keeper-enterprise.v1 discovery support"
        )
        sys.exit(EXIT_CAPABILITY)
    framed_discover = getattr(provider, "discover_enterprise_for_target_mc", None)
    try:
        if framed_discover is not None and slots.enterprise.target_mc is not None:
            return framed_discover(slots.enterprise.target_mc)
        return discover_ent()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_enterprise_api_keys(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> Any:
    discover_api_keys = getattr(provider, "discover_enterprise_api_keys", None)
    if discover_api_keys is None:
        if ctx.obj.get("provider", "mock") != "mock":
            from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

            km_output.emit_err(
                f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
                f"has no {ENTERPRISE_API_KEY_FAMILY} discovery support"
            )
            sys.exit(EXIT_CAPABILITY)
        return {"api_keys": []}
    try:
        return {"api_keys": discover_api_keys()}
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_workflow_gates(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> dict[str, Any]:
    assert slots.workflow_gate is not None
    discover_workflow_gates = getattr(provider, "discover_workflow_gates", None)
    if discover_workflow_gates is None:
        if ctx.obj.get("provider", "mock") != "mock":
            from keeper_manifest.core.boundaries import output as km_output  # noqa: PLC0415

            km_output.emit_err(
                f"discovery failed: provider {ctx.obj.get('provider', 'mock')!r} "
                "has no workflow-gate.v1 discovery support"
            )
            sys.exit(EXIT_CAPABILITY)
        return {}
    try:
        return discover_workflow_gates(slots.workflow_gate)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_siem_alerts(
    ctx: click.Context, provider: Any, slots: _PlanManifestSlots
) -> dict[str, Any]:
    assert slots.siem is not None
    discover_siem_alerts = getattr(provider, "discover_siem_alerts", None)
    if discover_siem_alerts is None:
        return {}
    try:
        return discover_siem_alerts(slots.siem)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)


def _discover_plan_epm_policy_state(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    *,
    manifest_name: str,
) -> tuple[dict[str, Any], dict[str, Any], list[Change]]:
    assert slots.epm_policy is not None
    live_epm_policies = _discover_optional_plan_state(
        provider,
        "discover_epm_policies",
        slots.epm_policy,
    )
    live_epm_policy_rules, live_epm_policy_conflicts = _epm_policy_live_rules_from_snapshot(
        live_epm_policies,
        slots.epm_policy,
        manifest_name=manifest_name,
    )
    return live_epm_policies, live_epm_policy_rules, live_epm_policy_conflicts


_GENERIC_LIVE_SKIP_SLOT_ATTRS: tuple[str, ...] = (
    "sharing",
    "pam_extended",
    "privileged_access",
    "nhi",
    "ai_agent",
    "agentic_skill_policy",
    "agent_memory_policy",
    "mcp_allowlist",
    "rotation",
    "jit",
    "scim",
    "saas_rotation",
    "secrets_sync",
    "email",
    "tunnel_m",
    "epm",
    "epm_policy",
    "policy",
    "enterprise_api_key",
    "device_approval",
    "automator",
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
    "trust_chain",
    "db_access",
    "pipeline_env",
    "cloud_jit",
    "compliance_m",
    "cspm",
    "evidence_stream",
    "secret_scanner",
    "agent_kit_m",
    "terraform",
    "k8s_eso",
    "manifest_spec_m",
)


def _should_discover_generic_live(slots: _PlanManifestSlots) -> bool:
    return all(getattr(slots, attr) is None for attr in _GENERIC_LIVE_SKIP_SLOT_ATTRS)


_PlanLiveDiscoveryHandler = Callable[
    [click.Context, Any, _PlanManifestSlots, _PlanLiveState, str], None
]


def _plan_live_optional_handler(
    slot_attr: str,
    state_field: str,
    discover_method: str,
) -> _PlanLiveDiscoveryHandler:
    def _handler(
        _ctx: click.Context,
        provider: Any,
        slots: _PlanManifestSlots,
        state: _PlanLiveState,
        _manifest_name: str,
    ) -> None:
        manifest = getattr(slots, slot_attr)
        assert manifest is not None
        setattr(
            state,
            state_field,
            _discover_optional_plan_state(provider, discover_method, manifest),
        )

    return _handler


def _live_discover_admin_bootstrap(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    assert slots.admin_bootstrap is not None
    state.live_admin_bootstrap_users = _load_admin_bootstrap_context(
        ctx, provider, slots.admin_bootstrap
    )


def _live_discover_ksm(
    ctx: click.Context,
    provider: Any,
    _slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_ksm = _discover_plan_ksm_state(ctx, provider)


def _live_discover_msp(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_msp = _discover_plan_msp_state(ctx, provider, slots)


def _live_discover_enterprise(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    manifest_name: str,
) -> None:
    state.live_enterprise = _discover_plan_enterprise_state(
        ctx, provider, slots, manifest_name=manifest_name
    )


def _live_discover_enterprise_api_keys(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_enterprise_api_keys = _discover_plan_enterprise_api_keys(ctx, provider, slots)


def _live_discover_epm_policy(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    manifest_name: str,
) -> None:
    (
        state.live_epm_policies,
        state.live_epm_policy_rules,
        state.live_epm_policy_conflicts,
    ) = _discover_plan_epm_policy_state(ctx, provider, slots, manifest_name=manifest_name)


def _live_discover_workflow_gates(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_workflow_gates = _discover_plan_workflow_gates(ctx, provider, slots)


def _live_discover_siem(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    state.live_siem_alerts = _discover_plan_siem_alerts(ctx, provider, slots)


def _live_discover_gateway_ha(
    _ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    assert slots.gateway_ha is not None
    discover = getattr(provider, "discover_gateway_ha", None)
    if discover is None:
        state.live_gateway_ha = None
        state.live_gateway_ha_observation = None
        return
    try:
        setattr(provider, "_last_gateway_ha_observation", None)
    except (AttributeError, TypeError):
        pass
    try:
        snapshot = discover(slots.gateway_ha)
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)
    if not isinstance(snapshot, Mapping):
        bad_state_err = CapabilityError.from_command(
            family="gateway-ha.v1",
            command="pam gateway list",
            reason=(
                "gateway-ha.v1 live discovery returned malformed state "
                f"(expected mapping, got {type(snapshot).__name__})"
            ),
            resource_type="gateway_ha_cluster",
            next_action="verify Keeper Commander gateway discovery support and retry",
        )
        _echo_capability_error("discovery failed", bad_state_err)
        sys.exit(EXIT_CAPABILITY)
    normalized = dict(snapshot)
    state.live_gateway_ha = normalized
    obs = getattr(provider, "_last_gateway_ha_observation", None)
    if isinstance(obs, ObservedSnapshot):
        state.live_gateway_ha_observation = obs
    else:
        state.live_gateway_ha_observation = ObservedSnapshot(
            items=normalized,
            status="complete",
            verified_empty=(len(normalized) == 0),
            source="provider:discover_gateway_ha",
        )


def _live_discover_scim(
    _ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    manifest = slots.scim
    assert manifest is not None
    has_structural = bool(manifest.nodes or manifest.roles or manifest.teams or manifest.users)
    endpoints: Any = {}
    if manifest.endpoints or not has_structural:
        endpoints = _discover_optional_plan_state(provider, "discover_scim_endpoints", manifest)
    if not has_structural:
        state.live_scim_endpoints = dict(endpoints) if isinstance(endpoints, Mapping) else {}
        return
    discover_structural = getattr(provider, "_discover_scim_structural_state", None)
    if discover_structural is None:
        state.live_scim_endpoints = dict(endpoints) if isinstance(endpoints, Mapping) else {}
        return
    try:
        try:
            structural = discover_structural(manifest_name=_manifest_name)
        except TypeError:
            structural = discover_structural()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)
    if not isinstance(structural, Mapping):
        err = CapabilityError.from_command(
            family="keeper-scim.v1",
            command="query_enterprise",
            reason=(
                "keeper-scim.v1 structural discovery returned malformed state "
                f"(expected mapping, got {type(structural).__name__})"
            ),
            next_action="verify Commander enterprise discovery support and retry",
        )
        _echo_capability_error("discovery failed", err)
        sys.exit(EXIT_CAPABILITY)
    merged: dict[str, Any] = {}
    if isinstance(endpoints, Mapping) and endpoints:
        merged["endpoints"] = dict(endpoints)
    for key in ("nodes", "roles", "teams", "users"):
        rows = structural.get(key)
        if isinstance(rows, list):
            merged[key] = rows
    state.live_scim_endpoints = merged


def _live_discover_generic(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    state: _PlanLiveState,
    _manifest_name: str,
) -> None:
    try:
        state.live = provider.discover()
    except CapabilityError as exc:
        _echo_capability_error("discovery failed", exc)
        sys.exit(EXIT_CAPABILITY)
    if slots.vault is not None:
        state.live, state.live_record_type_defs = _vault_live_inputs(state.live)


_PLAN_LIVE_DISCOVERY_BUILDERS: list[tuple[str, _PlanLiveDiscoveryHandler]] = [
    ("admin_bootstrap", _live_discover_admin_bootstrap),
    (
        "identity",
        _plan_live_optional_handler(
            "identity", "live_identity_configuration", "discover_identity_configuration"
        ),
    ),
    (
        "events",
        _plan_live_optional_handler(
            "events", "live_events_configuration", "discover_events_configuration"
        ),
    ),
    ("ksm", _live_discover_ksm),
    (
        "pam_extended",
        _plan_live_optional_handler("pam_extended", "live_pam_extended", "discover_pam_extended"),
    ),
    ("msp", _live_discover_msp),
    ("enterprise", _live_discover_enterprise),
    ("enterprise_api_key", _live_discover_enterprise_api_keys),
    (
        "workflow",
        _plan_live_optional_handler("workflow", "live_workflows", "discover_workflows"),
    ),
    (
        "epm",
        _plan_live_optional_handler("epm", "live_epm_policies", "discover_epm_policies"),
    ),
    ("epm_policy", _live_discover_epm_policy),
    ("workflow_gate", _live_discover_workflow_gates),
    ("siem", _live_discover_siem),
    (
        "rotation",
        _plan_live_optional_handler(
            "rotation", "live_rotation_policies", "discover_rotation_policies"
        ),
    ),
    (
        "policy",
        _plan_live_optional_handler("policy", "live_policies", "discover_policies"),
    ),
    (
        "saas_rotation",
        _plan_live_optional_handler(
            "saas_rotation", "live_saas_rotation", "discover_saas_rotation"
        ),
    ),
    (
        "secrets_sync",
        _plan_live_optional_handler("secrets_sync", "live_secrets_sync", "discover_secrets_sync"),
    ),
    (
        "email",
        _plan_live_optional_handler("email", "live_email_configs", "discover_email_configs"),
    ),
    ("scim", _live_discover_scim),
    (
        "tunnel_m",
        _plan_live_optional_handler("tunnel_m", "live_tunnel_configs", "discover_tunnel_configs"),
    ),
    (
        "connection_profile_m",
        _plan_live_optional_handler(
            "connection_profile_m",
            "live_connection_profiles",
            "discover_connection_profile_m",
        ),
    ),
    ("gateway_ha", _live_discover_gateway_ha),
    (
        "privileged_access",
        _plan_live_optional_handler(
            "privileged_access", "live_privileged_access", "discover_privileged_access"
        ),
    ),
    (
        "keeper_drive_m",
        _plan_live_optional_handler("keeper_drive_m", "live_keeper_drive", "discover_keeper_drive"),
    ),
]


def _discover_plan_live_state(
    ctx: click.Context,
    provider: Any,
    slots: _PlanManifestSlots,
    *,
    manifest_name: str,
) -> _PlanLiveState:
    state = _PlanLiveState()
    for attr, handler in _PLAN_LIVE_DISCOVERY_BUILDERS:
        if getattr(slots, attr) is not None:
            handler(ctx, provider, slots, state, manifest_name)
            return state
    if _should_discover_generic_live(slots):
        _live_discover_generic(ctx, provider, slots, state, manifest_name)
    return state


def _slots_to_provider_kwargs(slots: _PlanManifestSlots) -> dict[str, Any]:
    return {
        "pam": slots.pam,
        "vault": slots.vault,
        "sharing": slots.sharing,
        "msp": slots.msp,
        "identity": slots.identity,
        "events": slots.events,
        "ksm": slots.ksm,
        "rotation": slots.rotation,
        "jit": slots.jit,
        "scim": slots.scim,
        "enterprise": slots.enterprise,
        "enterprise_api_key": slots.enterprise_api_key,
        "privileged_access": slots.privileged_access,
        "nhi": slots.nhi,
        "ai_agent": slots.ai_agent,
        "workflow": slots.workflow,
        "saas_rotation": slots.saas_rotation,
        "secrets_sync": slots.secrets_sync,
        "email": slots.email,
        "ai_act": slots.ai_act,
        "ai_policy": slots.ai_policy,
        "ai_token": slots.ai_token,
        "cmmc": slots.cmmc,
        "dora": slots.dora,
        "pqc": slots.pqc,
        "itsm_gate": slots.itsm_gate,
        "slack_gate": slots.slack_gate,
        "mcp_binding": slots.mcp_binding,
        "spiffe": slots.spiffe,
        "workflow_gate": slots.workflow_gate,
        "trust_chain": slots.trust_chain,
        "connection_profile_m": slots.connection_profile_m,
        "db_access": slots.db_access,
        "gateway_ha": slots.gateway_ha,
        "tunnel_m": slots.tunnel_m,
        "pipeline_env": slots.pipeline_env,
        "cloud_jit": slots.cloud_jit,
        "compliance_m": slots.compliance_m,
        "cspm": slots.cspm,
        "evidence_stream": slots.evidence_stream,
        "secret_scanner": slots.secret_scanner,
        "device_approval": slots.device_approval,
        "automator": slots.automator,
        "keeper_drive_m": slots.keeper_drive_m,
        "agent_kit_m": slots.agent_kit_m,
        "policy": slots.policy,
        "pam_extended": slots.pam_extended,
        "epm": slots.epm,
        "epm_policy": slots.epm_policy,
        "siem": slots.siem,
        "agentic_skill_policy": slots.agentic_skill_policy,
        "agent_memory_policy": slots.agent_memory_policy,
        "mcp_allowlist": slots.mcp_allowlist,
        "admin_bootstrap": slots.admin_bootstrap,
        "manifest_spec_m": slots.manifest_spec_m,
        "terraform": slots.terraform,
        "k8s_eso": slots.k8s_eso,
    }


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

    Returns ``{}`` when no candidate matches - the apply path's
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


__all__ = [
    "EXIT_CAPABILITY",
    "EXIT_GENERIC",
    "EXIT_REF",
    "EXIT_SCHEMA",
    "PAM_EXTENDED_FAMILY",
    "PamExtendedManifestV1",
    "_GENERIC_LIVE_SKIP_SLOT_ATTRS",
    "_MANIFEST_SLOT_LOADERS",
    "_PLAN_LIVE_DISCOVERY_BUILDERS",
    "_PLAN_MANIFEST_NAME_RESOLVERS",
    "_PLAN_ORDER_BUILDERS",
    "_PlanLiveDiscoveryHandler",
    "_PlanLiveState",
    "_PlanManifestSlots",
    "_build_plan_execution_order",
    "_discover_optional_plan_state",
    "_discover_plan_enterprise_api_keys",
    "_discover_plan_enterprise_state",
    "_discover_plan_epm_policy_state",
    "_discover_plan_ksm_state",
    "_discover_plan_live_state",
    "_discover_plan_msp_state",
    "_discover_plan_siem_alerts",
    "_discover_plan_workflow_gates",
    "_epm_policy_live_rules_from_snapshot",
    "_live_discover_admin_bootstrap",
    "_live_discover_enterprise",
    "_live_discover_enterprise_api_keys",
    "_live_discover_epm_policy",
    "_live_discover_generic",
    "_live_discover_ksm",
    "_live_discover_msp",
    "_live_discover_siem",
    "_live_discover_workflow_gates",
    "_load_admin_bootstrap_context",
    "_load_plan_typed_manifest",
    "_load_plan_typed_manifest_unsupported_fallback",
    "_manifest_name_email",
    "_manifest_name_from_stem",
    "_manifest_name_manifest_spec",
    "_manifest_name_siem",
    "_plan_live_optional_handler",
    "_plan_manifest_slot_loader",
    "_plan_order_admin_bootstrap",
    "_plan_order_automator",
    "_plan_order_device_approval",
    "_plan_order_empty",
    "_plan_order_enterprise",
    "_plan_order_enterprise_api_key",
    "_plan_order_epm",
    "_plan_order_epm_policy",
    "_plan_order_events",
    "_plan_order_identity",
    "_plan_order_jit",
    "_plan_order_k8s_eso",
    "_plan_order_ksm",
    "_plan_order_manifest_spec",
    "_plan_order_msp",
    "_plan_order_pam",
    "_plan_order_pam_extended",
    "_plan_order_policy",
    "_plan_order_rotation",
    "_plan_order_saas_rotation",
    "_plan_order_scim",
    "_plan_order_secrets_sync",
    "_plan_order_sharing",
    "_plan_order_terraform",
    "_plan_order_uid_ref_iter",
    "_plan_order_vault",
    "_plan_order_workflow",
    "_read_plan_lock_intents",
    "_resolve_plan_manifest_name",
    "_serialise_first_manifest",
    "_should_discover_generic_live",
    "_slots_to_provider_kwargs",
    "_unpack_typed_manifest",
    "_vault_live_inputs",
]


__all__ = [
    "_MANIFEST_SLOT_LOADERS",
    "_PLAN_MANIFEST_NAME_RESOLVERS",
    "_PLAN_ORDER_BUILDERS",
    "_PlanLiveState",
    "_PlanManifestSlots",
    "_build_plan_execution_order",
    "_discover_optional_plan_state",
    "_discover_plan_enterprise_api_keys",
    "_discover_plan_enterprise_state",
    "_discover_plan_epm_policy_state",
    "_discover_plan_ksm_state",
    "_discover_plan_live_state",
    "_discover_plan_msp_state",
    "_discover_plan_siem_alerts",
    "_discover_plan_workflow_gates",
    "_epm_policy_live_rules_from_snapshot",
    "_live_discover_admin_bootstrap",
    "_live_discover_enterprise",
    "_live_discover_enterprise_api_keys",
    "_live_discover_epm_policy",
    "_live_discover_gateway_ha",
    "_live_discover_generic",
    "_live_discover_ksm",
    "_live_discover_msp",
    "_live_discover_siem",
    "_live_discover_workflow_gates",
    "_load_admin_bootstrap_context",
    "_load_plan_typed_manifest",
    "_load_plan_typed_manifest_unsupported_fallback",
    "_manifest_name_email",
    "_manifest_name_from_stem",
    "_manifest_name_manifest_spec",
    "_manifest_name_siem",
    "_plan_live_optional_handler",
    "_plan_manifest_slot_loader",
    "_plan_order_admin_bootstrap",
    "_plan_order_automator",
    "_plan_order_device_approval",
    "_plan_order_empty",
    "_plan_order_enterprise",
    "_plan_order_enterprise_api_key",
    "_plan_order_epm",
    "_plan_order_epm_policy",
    "_plan_order_events",
    "_plan_order_identity",
    "_plan_order_jit",
    "_plan_order_k8s_eso",
    "_plan_order_ksm",
    "_plan_order_manifest_spec",
    "_plan_order_msp",
    "_plan_order_pam",
    "_plan_order_pam_extended",
    "_plan_order_policy",
    "_plan_order_rotation",
    "_plan_order_saas_rotation",
    "_plan_order_scim",
    "_plan_order_secrets_sync",
    "_plan_order_sharing",
    "_plan_order_terraform",
    "_plan_order_uid_ref_iter",
    "_plan_order_vault",
    "_plan_order_workflow",
    "_read_plan_lock_intents",
    "_resolve_plan_manifest_name",
    "_serialise_first_manifest",
    "_should_discover_generic_live",
    "_slots_to_provider_kwargs",
    "_unpack_typed_manifest",
    "_vault_live_inputs",
]
