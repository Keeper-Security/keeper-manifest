"""Handler for the ``msp-environment.v1`` Commander resource family.

Holds the Commander-touching MSP logic previously carried by
``keeper_manifest.providers._commander_mixins.msp._MspMixin``. All
provider state and cross-method dispatch is constructor-injected as
callables so class- or instance-level monkeypatches on
``CommanderCliProvider`` keep working exactly as before the extraction.

Module-level threading state (``_MSP_CONTEXT_LOCK``, ``_MSP_THREAD_LOCAL``)
lives here so the handler owns the implementation; the wrapper module
re-exports them for any legacy import paths.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import conflict_outcome, noop_outcome, outcome
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander.msp import (
    _msp_add_command_kwargs,
    _msp_change_name,
    _msp_find_target,
    _msp_guard_update_name_collision,
    _msp_plan_changes,
    _msp_target_mc,
    _msp_update_command_kwargs,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
    _is_enterprise_session_invalidated,
    _record_enterprise_session_queried,
)
from keeper_manifest.providers.commander_cli import (
    _MSP_APPLY_UNSUPPORTED_REASON,
    _MSP_CREATE_ONLY_UNSUPPORTED_REASON,
    _MSP_MANAGED_COMPANY_RESOURCE_TYPES,
    ConflictError,
)

LOGGER = logging.getLogger(__name__)

_MSP_CONTEXT_LOCK = threading.RLock()
_MSP_THREAD_LOCAL = threading.local()

GetKeeperParams = Callable[[], Any]
WithKeeperSessionRefresh = Callable[[Callable[[], Any]], Any]
DiscoverManagedCompanies = Callable[[], list[dict[str, Any]]]
InvalidateKeeperParams = Callable[[], None]


def _needs_enterprise_hydration(params: Any) -> bool:
    if not hasattr(params, "enterprise"):
        return False
    enterprise = params.enterprise
    return (
        not isinstance(enterprise, dict)
        or "managed_companies" not in enterprise
        or _is_enterprise_session_invalidated(params)
    )


def _require_msp_ownership(
    params: Any,
    *,
    manifest_name: str,
    mc_id: str,
    change: Any,
    name: str,
    created_mc_ids: set[str] | None = None,
) -> None:
    """Fail closed unless *mc_id* was created in-run or owned by *manifest_name* in MSP sidecar."""
    if created_mc_ids and mc_id in created_mc_ids:
        return
    from keeper_manifest.core.domains.vault._diff_helpers import (  # noqa: PLC0415
        _owned_by_current_manifest,
    )
    from keeper_manifest.providers._commander.msp_ownership import (  # noqa: PLC0415
        load_msp_markers,
    )

    markers = load_msp_markers(params)
    marker = markers.get(mc_id)
    if not _owned_by_current_manifest(
        marker,
        uid_ref=change.uid_ref or name,
        manifest_name=manifest_name,
        resource_type=change.resource_type,
    ):
        raise CapabilityError(
            reason=(
                f"MSP managed_company {mc_id!r} is not owned by manifest "
                f"{manifest_name!r} in MSP ownership sidecar"
            ),
            uid_ref=change.uid_ref or name,
            resource_type=change.resource_type,
            next_action="adopt the managed company before updating or deleting it",
        )


def _scalar_binding(value: Any) -> Any:
    if value is None or isinstance(value, (str, bytes, int, float, bool)):
        return value
    return ("obj", id(value))


def _parent_session_fingerprint(params: Any) -> tuple[Any, ...]:
    """Capture immutable auth-identifying fields from parent ``KeeperParams``."""
    return (
        _scalar_binding(getattr(params, "user", None)),
        _scalar_binding(getattr(params, "session_token", None)),
        _scalar_binding(getattr(params, "server", None)),
        _scalar_binding(getattr(params, "enterprise_id", None)),
    )


def _clear_mc_cache_globals(msp_mod: Any) -> None:
    """Clear Commander's module-global MC credential cache to prevent cross-session reuse."""
    mc_params_dict = getattr(msp_mod, "mc_params_dict", None)
    if isinstance(mc_params_dict, dict):
        mc_params_dict.clear()
    if hasattr(msp_mod, "msp_params"):
        try:
            msp_mod.msp_params = None
        except (AttributeError, TypeError):
            pass


def _clear_active_mc_thread_binding() -> None:
    _MSP_THREAD_LOCAL.in_mc_context = False
    _MSP_THREAD_LOCAL.active_mc_aliases = set()
    _MSP_THREAD_LOCAL.active_parent_params = None
    _MSP_THREAD_LOCAL.active_parent_snapshot = None
    _MSP_THREAD_LOCAL.active_mc_id = None
    _MSP_THREAD_LOCAL.active_mc_params = None


def _resolve_mc_from_list(
    mc: str | int,
    managed_companies: list[Any],
) -> tuple[str | None, str | None]:
    mc_str = str(mc)
    mc_id_key = mc_str.strip()
    mc_norm = mc_id_key.casefold()
    mc_is_int = isinstance(mc, int) and not isinstance(mc, bool)
    id_matches: list[tuple[str, str | None]] = []
    name_matches: list[tuple[str, str | None]] = []
    for comp in managed_companies:
        if not isinstance(comp, dict):
            continue
        comp_id = comp.get("mc_enterprise_id")
        if comp_id is None:
            continue
        comp_id_str = str(comp_id)
        comp_name = comp.get("mc_enterprise_name") or comp.get("name")
        comp_name_norm = str(comp_name).strip().casefold() if comp_name else None
        if comp_id_str == mc_id_key:
            id_matches.append((comp_id_str, comp_name_norm))
        if comp_name_norm and comp_name_norm == mc_norm:
            name_matches.append((comp_id_str, comp_name_norm))

    unique_id_matches = list(dict(id_matches).items())
    unique_name_matches = list(dict(name_matches).items())

    if len(unique_id_matches) > 1:
        raise CapabilityError(
            reason=(
                f"ambiguous managed company ID {mc!r}: multiple entries share "
                f"mc_enterprise_id {mc_id_key!r}"
            ),
            next_action="inspect managed_companies in Keeper MSP Admin before retrying",
        )
    if mc_is_int and len(unique_id_matches) == 1:
        return unique_id_matches[0]
    if len(unique_name_matches) > 1:
        ids = sorted(m[0] for m in unique_name_matches)
        raise CapabilityError(
            reason=(
                f"ambiguous managed company name {mc!r}: matches multiple managed "
                f"companies ({', '.join(ids)})"
            ),
            next_action="specify the explicit numeric mc_enterprise_id instead of the name",
        )
    if (
        len(unique_id_matches) == 1
        and len(unique_name_matches) == 1
        and unique_id_matches[0][0] != unique_name_matches[0][0]
    ):
        raise CapabilityError(
            reason=(
                f"ambiguous managed company target {mc!r}: matches both numeric ID "
                f"{unique_id_matches[0][0]} and named MC {unique_name_matches[0][0]}"
            ),
            next_action="specify the explicit integer mc_enterprise_id to disambiguate",
        )
    if len(unique_id_matches) == 1:
        return unique_id_matches[0]
    if len(unique_name_matches) == 1:
        return unique_name_matches[0]
    return None, None


class MspHandler:
    """Commander plan/apply + MC-context switcher for ``msp-environment.v1``.

    Cross-method dispatch routes through injected provider-bound callables so
    monkeypatched provider methods stay effective, mirroring the historical
    mixin's dynamic ``self`` dispatch.
    """

    def __init__(
        self,
        *,
        get_keeper_params: GetKeeperParams,
        with_keeper_session_refresh: WithKeeperSessionRefresh,
        discover_managed_companies: DiscoverManagedCompanies,
        invalidate_keeper_params: InvalidateKeeperParams,
    ) -> None:
        self._get_keeper_params = get_keeper_params
        self._with_keeper_session_refresh = with_keeper_session_refresh
        self._discover_managed_companies = discover_managed_companies
        self._invalidate_keeper_params = invalidate_keeper_params

    def with_mc_context(self, mc: str | int, fn: Callable[[Any], Any]) -> Any:
        """Run ``fn(mc_params)`` with the Commander session switched to a managed company.

        Wraps ``Commander/keepercommander/commands/msp.py`` switching state:

        1. Verifies no MC switch is already active (Commander rejects nested switches -
           ``SwitchToMcCommand.execute`` raises ``CommandError`` when
           ``current_mc_id is not None``).
        2. Calls ``SwitchToMcCommand().execute(msp_params, mc=str(mc))`` which logs in to
           the managed company, populates the module globals
           ``current_mc_id`` / ``mc_params_dict`` / ``msp_params``.
        3. Looks up the MC-scoped ``KeeperParams`` via
           ``mc_params_dict[current_mc_id]`` and passes it to ``fn``.
        4. Restores the MSP session in a ``finally`` clause via
           ``SwitchToMspCommand().execute(msp_params)``.

        Not thread-safe - Commander's switching globals are module-scoped. The
        keeper-manifest apply path is serial, so this is fine.

        ``mc`` accepts an MC name (case-insensitive in Commander) or a numeric
        ``mc_enterprise_id`` (int or numeric string); both are forwarded to
        ``SwitchToMcCommand`` as ``str``.

        Special-case - the case-insensitive literal ``"msp"`` (after stripping
        whitespace) is the documented sentinel meaning "the MSP-parent
        enterprise itself, not any managed company". When ``mc`` matches the
        sentinel, ``with_mc_context`` short-circuits: no Commander switch is
        attempted, ``fn`` receives the cached MSP-parent ``KeeperParams``
        directly, and no switch-back is needed (Commander would otherwise
        raise ``Managed Company "msp" not found`` because the parent is not
        a managed company by definition). This is the only path that lets
        ``msp-target-admin-bootstrap.v1`` / ``keeper-enterprise.v1`` manifests
        target ``target_mc: msp`` without bespoke per-call-site sentinel
        handling sprinkled across every plan/apply mixin.
        """
        if isinstance(mc, str) and mc.strip().lower() == "msp":
            msp_parent_params = self._get_keeper_params()
            enterprise = getattr(msp_parent_params, "enterprise", None)
            managed_companies_to_check: list[Any] = []
            if isinstance(enterprise, dict) and not _needs_enterprise_hydration(msp_parent_params):
                managed_companies_to_check = list(enterprise.get("managed_companies") or [])
            elif hasattr(msp_parent_params, "enterprise"):
                # Cold, missing managed_companies, or invalidated enterprise cache:
                # hydrate live managed companies before allowing the "msp" parent sentinel.
                managed_companies_to_check = list(self._discover_managed_companies() or [])
            msp_named_ids = sorted(
                {
                    str(comp.get("mc_enterprise_id"))
                    for comp in managed_companies_to_check
                    if isinstance(comp, dict)
                    and comp.get("mc_enterprise_id") is not None
                    and str(comp.get("mc_enterprise_name") or comp.get("name") or "")
                    .strip()
                    .casefold()
                    == "msp"
                }
            )
            if msp_named_ids:
                raise CapabilityError(
                    reason=(
                        f"ambiguous managed company target {mc!r}: matches both the MSP "
                        f"parent sentinel and managed company id(s) {', '.join(msp_named_ids)}"
                    ),
                    next_action=(
                        "pass the explicit numeric mc_enterprise_id to target the managed "
                        "company, or rename the managed company so 'msp' is unambiguous"
                    ),
                )
            return fn(msp_parent_params)

        try:
            from keeper_manifest.providers._commander_facade import (
                import_commander_attr,
                import_commander_module,
            )

            _msp_mod = import_commander_module("keepercommander.commands.msp")
            SwitchToMcCommand = import_commander_attr(
                "keepercommander.commands.msp", "SwitchToMcCommand"
            )
            SwitchToMspCommand = import_commander_attr(
                "keepercommander.commands.msp", "SwitchToMspCommand"
            )
        except (ImportError, AttributeError) as exc:
            raise CapabilityError(
                reason=f"Commander MSP switching commands unavailable: {exc}",
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.msp.SwitchToMcCommand and "
                    "SwitchToMspCommand"
                ),
            ) from exc

        with _MSP_CONTEXT_LOCK:
            msp_params = self._get_keeper_params()

            # Resolve desired mc to mc_id (and canonical name) before switching,
            # because SwitchToMcCommand mutates params.enterprise to the MC tree
            # which no longer carries the parent's `managed_companies` list.
            mc_str = str(mc)
            mc_id_key = mc_str.strip()
            mc_norm = mc_id_key.casefold()
            mc_is_int = isinstance(mc, int) and not isinstance(mc, bool)
            resolved_mc_id: str | None = None
            resolved_mc_name: str | None = None
            if (
                hasattr(msp_params, "enterprise")
                and isinstance(msp_params.enterprise, dict)
                and "managed_companies" in msp_params.enterprise
                and not _is_enterprise_session_invalidated(msp_params)
            ):
                resolved_mc_id, resolved_mc_name = _resolve_mc_from_list(
                    mc, list(msp_params.enterprise.get("managed_companies") or [])
                )

            active_mc_id = getattr(_msp_mod, "current_mc_id", None)
            active_mc_id_str = str(active_mc_id) if active_mc_id is not None else None

            in_mc_context = getattr(_MSP_THREAD_LOCAL, "in_mc_context", False)

            already_switched = False
            if active_mc_id_str is not None:
                if (mc_is_int and active_mc_id_str == mc_id_key) or (
                    resolved_mc_id is not None and active_mc_id_str == resolved_mc_id
                ):
                    already_switched = True

            if already_switched:
                active_parent_params = getattr(_MSP_THREAD_LOCAL, "active_parent_params", None)
                active_parent_snapshot = getattr(_MSP_THREAD_LOCAL, "active_parent_snapshot", None)
                active_bound_mc_id = getattr(_MSP_THREAD_LOCAL, "active_mc_id", None)
                active_bound_mc_params = getattr(_MSP_THREAD_LOCAL, "active_mc_params", None)
                if (
                    not in_mc_context
                    or active_parent_params is None
                    or msp_params is not active_parent_params
                    or _parent_session_fingerprint(msp_params) != active_parent_snapshot
                    or active_bound_mc_id != active_mc_id_str
                ):
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            f"Refusing to reuse active managed company "
                            f"current_mc_id={active_mc_id_str!r}: cached MC context is not bound "
                            "to the current parent session"
                        ),
                        next_action=(
                            "exit the active MC context (`switch-to-msp`) and clear Commander "
                            "mc_params_dict before retrying"
                        ),
                    )
                mc_params_dict = getattr(_msp_mod, "mc_params_dict", None) or {}
                mc_params = mc_params_dict.get(active_mc_id)
                if mc_params is None or mc_params is not active_bound_mc_params:
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            f"Commander mc_params_dict entry for current_mc_id={active_mc_id_str!r} "
                            "is missing or does not match the active parent-bound MC session"
                        ),
                        next_action="exit active MC context and try again",
                    )
                old_in_mc = getattr(_MSP_THREAD_LOCAL, "in_mc_context", False)
                try:
                    _MSP_THREAD_LOCAL.in_mc_context = True
                    return fn(mc_params)
                finally:
                    _MSP_THREAD_LOCAL.in_mc_context = old_in_mc

            if in_mc_context:
                raise CapabilityError.from_command(
                    family="msp-environment.v1",
                    command="SwitchToMcCommand",
                    reason=(
                        f"Commander session is already switched to managed company "
                        f"current_mc_id={active_mc_id_str!r}; nested switch-to-mc "
                        "is rejected by Commander"
                    ),
                    next_action=(
                        "exit the active MC context (`switch-to-msp`) before calling "
                        "_with_mc_context, or refactor the caller to share a single MC scope"
                    ),
                )

            if getattr(_msp_mod, "current_mc_id", None) is not None:
                try:
                    SwitchToMspCommand().execute(msp_params)
                except Exception as restore_exc:
                    self._invalidate_keeper_params()
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMspCommand",
                        reason=f"Failed to clear active MC context before switching: {restore_exc}",
                        next_action="Re-authenticate or restart session",
                        exc=restore_exc,
                    ) from restore_exc

            # ``Commander/keepercommander/commands/msp.py:SwitchToMcCommand.execute``
            # reads ``params.enterprise['managed_companies']`` directly and crashes
            # with ``TypeError: 'NoneType' object is not subscriptable`` when the
            # in-process session has not yet hydrated the enterprise dict (fresh
            # KsmLoginHelper-backed login hits this on the first MC switch in a
            # process - apply paths previously worked only because plan-time
            # ``discover_enterprise`` warmed it up first). Mirror the warmup that
            # ``discover_managed_companies`` does so the switch is safe whether
            # ``with_mc_context`` runs cold (Phase E ``discover_enterprise`` framing
            # path) or after a prior in-process query (legacy apply path).
            #
            # ``hasattr`` gates the warmup to genuine ``KeeperParams`` instances
            # (or any object exposing an ``enterprise`` attribute slot). Test
            # fixtures that pass a bare ``object()`` for ``msp_params`` -
            # together with FakeSwitch implementations that never read
            # ``params.enterprise`` - are unaffected.
            if _needs_enterprise_hydration(msp_params):
                try:
                    from keeper_manifest.providers._commander_facade import import_commander_module

                    _api_mc_warmup = import_commander_module("keepercommander.api")
                except ImportError as exc:
                    raise CapabilityError(
                        reason=f"_with_mc_context requires keepercommander: {exc}",
                        next_action="pip install 'keepercommander>=18.0.0,<19'",
                    ) from exc
                try:
                    _api_mc_warmup.query_enterprise(msp_params)
                    _record_enterprise_session_queried(msp_params)
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            f"MSP enterprise warmup before switching to {mc!r} failed: "
                            f"{type(exc).__name__}: {exc}"
                        ),
                        next_action=(
                            "verify MSP admin login and enterprise permissions before switching "
                            "into a managed company"
                        ),
                        exc=exc,
                    ) from exc
                if isinstance(msp_params.enterprise, dict):
                    resolved_mc_id, resolved_mc_name = _resolve_mc_from_list(
                        mc, list(msp_params.enterprise.get("managed_companies") or [])
                    )
            saved_server = getattr(msp_params, "server", None) or (
                msp_params.config.get("server")
                if isinstance(getattr(msp_params, "config", None), dict)
                else None
            )
            if (
                hasattr(msp_params, "server")
                and not getattr(msp_params, "server", None)
                and saved_server
            ):
                try:
                    msp_params.server = saved_server
                except (AttributeError, TypeError):
                    pass
            result: Any = None
            original_exc: Exception | None = None
            parent_snapshot = _parent_session_fingerprint(msp_params)
            try:
                _MSP_THREAD_LOCAL.in_mc_context = True
                switch_attempts = 0
                while True:
                    try:
                        # C311: Commander keys mc_params_dict only by MC ID without binding
                        # entries to the parent session. Clear stale cached MC credentials
                        # before every fresh switch so a new parent session can never reuse
                        # a prior session's cached MC KeeperParams.
                        _clear_mc_cache_globals(_msp_mod)
                        if hasattr(msp_params, "server") and not getattr(
                            msp_params, "server", None
                        ):
                            msp_params.server = saved_server or "keepersecurity.com"
                        SwitchToMcCommand().execute(msp_params, mc=resolved_mc_id or str(mc))
                        break
                    except CapabilityError:
                        raise
                    except Exception as exc:
                        exc_text = f"{type(exc).__name__}: {exc}".lower()
                        is_throttle_or_session = (
                            "throttl" in exc_text
                            or "rate limit" in exc_text
                            or "too many requests" in exc_text
                            or "session_token_expired" in exc_text
                            or (
                                isinstance(exc, TypeError)
                                and "nonetype" in exc_text
                                and (
                                    getattr(msp_params, "server", None) is None or "str" in exc_text
                                )
                            )
                        )
                        if is_throttle_or_session and switch_attempts < 1:
                            switch_attempts += 1
                            LOGGER.warning(
                                "SwitchToMcCommand for %r hit %s; restoring server/session and retrying once",
                                mc,
                                type(exc).__name__,
                            )
                            self._invalidate_keeper_params()
                            try:
                                from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
                                    import_commander_module,
                                )

                                _msp_retry_mod = import_commander_module(
                                    "keepercommander.commands.msp"
                                )

                                _clear_mc_cache_globals(_msp_retry_mod)
                                setattr(_msp_retry_mod, "current_mc_id", None)
                            except ImportError:
                                pass
                            msp_params = self._get_keeper_params()
                            parent_snapshot = _parent_session_fingerprint(msp_params)
                            if hasattr(msp_params, "server") and not getattr(
                                msp_params, "server", None
                            ):
                                try:
                                    msp_params.server = saved_server or "keepersecurity.com"
                                except (AttributeError, TypeError):
                                    pass
                            if _needs_enterprise_hydration(msp_params):
                                from keeper_manifest.providers._commander_facade import (
                                    keeper_api_module,
                                )

                                _api_mc_retry = keeper_api_module()

                                _api_mc_retry.query_enterprise(msp_params)
                                _record_enterprise_session_queried(msp_params)
                            if hasattr(msp_params, "enterprise") and isinstance(
                                msp_params.enterprise, dict
                            ):
                                resolved_mc_id, resolved_mc_name = _resolve_mc_from_list(
                                    mc, list(msp_params.enterprise.get("managed_companies") or [])
                                )
                            continue
                        raise CapabilityError.from_command(
                            family="msp-environment.v1",
                            command="SwitchToMcCommand",
                            reason=(
                                f"Managed company switch failed for {mc!r}: {type(exc).__name__}: {exc}"
                            ),
                            next_action=(
                                "verify the managed-company name/id is visible in `msp-info` and "
                                "the MSP admin has permissions to switch into it"
                            ),
                            exc=exc,
                        ) from exc
                active_mc_id = getattr(_msp_mod, "current_mc_id", None)
                if active_mc_id is None:
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            "Commander SwitchToMcCommand returned without setting current_mc_id; "
                            f"managed-company {mc!r} did not load"
                        ),
                        next_action=(
                            "verify the managed-company name/id is visible in `msp-info` and "
                            "the MSP admin has permissions to switch into it"
                        ),
                    )
                active_mc_id_text = str(active_mc_id).strip()
                expected_mc_id = resolved_mc_id
                if expected_mc_id is None and (
                    mc_is_int or (mc_id_key.isascii() and mc_id_key.isdigit())
                ):
                    expected_mc_id = mc_id_key
                if expected_mc_id is not None and active_mc_id_text != str(expected_mc_id).strip():
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            f"Commander switched to unexpected current_mc_id={active_mc_id_text!r}; "
                            f"expected managed company id={expected_mc_id!r}"
                        ),
                        next_action="verify the managed-company target id/name and retry",
                    )
                recorded_msp_params = getattr(_msp_mod, "msp_params", None)
                if recorded_msp_params is not None and recorded_msp_params is not msp_params:
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            "Commander msp_params global does not match the active parent session; "
                            "refusing to run MC-scoped callback"
                        ),
                        next_action="re-authenticate and clear Commander MSP globals before retrying",
                    )
                aliases = {mc_norm, active_mc_id_text.casefold()}
                if resolved_mc_id:
                    aliases.add(resolved_mc_id.strip().casefold())
                if resolved_mc_name:
                    aliases.add(resolved_mc_name)
                _MSP_THREAD_LOCAL.active_mc_aliases = aliases
                mc_params_dict = getattr(_msp_mod, "mc_params_dict", None) or {}
                mc_params = mc_params_dict.get(active_mc_id)
                if mc_params is None:
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            "Commander mc_params_dict is missing the just-switched managed "
                            f"company id={active_mc_id!r}; cannot run MC-scoped fn"
                        ),
                        next_action=(
                            "inspect Commander logs for login_and_get_mc_params_login_v3 "
                            "errors against the target MC"
                        ),
                    )
                mc_params_ent_id = getattr(mc_params, "enterprise_id", None)
                if (
                    mc_params_ent_id is not None
                    and str(mc_params_ent_id).strip() != active_mc_id_text
                ):
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            f"Commander mc_params.enterprise_id={mc_params_ent_id!r} does not match "
                            f"current_mc_id={active_mc_id_text!r}; refusing to run MC-scoped fn"
                        ),
                        next_action="re-authenticate and clear Commander MSP globals before retrying",
                    )
                mc_params_current_id = getattr(mc_params, "current_mc_id", None)
                if (
                    mc_params_current_id is not None
                    and str(mc_params_current_id).strip() != active_mc_id_text
                ):
                    raise CapabilityError.from_command(
                        family="msp-environment.v1",
                        command="SwitchToMcCommand",
                        reason=(
                            f"Commander mc_params.current_mc_id={mc_params_current_id!r} does not "
                            f"match current_mc_id={active_mc_id_text!r}; refusing to run MC-scoped fn"
                        ),
                        next_action="re-authenticate and clear Commander MSP globals before retrying",
                    )
                _MSP_THREAD_LOCAL.active_parent_params = msp_params
                _MSP_THREAD_LOCAL.active_parent_snapshot = parent_snapshot
                _MSP_THREAD_LOCAL.active_mc_id = active_mc_id_text
                _MSP_THREAD_LOCAL.active_mc_params = mc_params
                result = fn(mc_params)
            except Exception as exc:
                original_exc = exc
                raise
            finally:
                _clear_active_mc_thread_binding()
                # A failed switch may leave the healthy parent session untouched.
                try:
                    if getattr(_msp_mod, "current_mc_id", None) is not None:
                        SwitchToMspCommand().execute(msp_params)
                except Exception as restore_exc:
                    self._invalidate_keeper_params()
                    if original_exc is not None:
                        LOGGER.warning(
                            "MC context restore failed after an earlier exception; "
                            "invalidated cached Keeper params"
                        )
                    else:
                        raise CapabilityError.from_command(
                            family="msp-environment.v1",
                            command="SwitchToMspCommand",
                            reason=f"Failed to restore MSP context after MC operation: {restore_exc}",
                            next_action="Re-authenticate or restart session",
                            exc=restore_exc,
                        ) from restore_exc
                finally:
                    _clear_mc_cache_globals(_msp_mod)
            return result

    def apply_msp_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply ``msp-environment.v1`` managed-company changes via Commander msp-add/update/remove."""
        changes = _msp_plan_changes(plan)
        if not changes:
            raise CapabilityError.from_command(
                family="msp-environment.v1",
                reason=_MSP_APPLY_UNSUPPORTED_REASON,
                next_action=(
                    "apply an msp-environment.v1 manifest that contains at least one "
                    "managed_company create/update/delete change; "
                    "see docs/COMMANDER.md for the msp-add / msp-update / msp-remove API"
                ),
            )

        unsupported = [
            change
            for change in changes
            if change.resource_type not in _MSP_MANAGED_COMPANY_RESOURCE_TYPES
        ]
        if unsupported:
            first = unsupported[0]
            raise CapabilityError(
                reason=_MSP_CREATE_ONLY_UNSUPPORTED_REASON,
                uid_ref=first.uid_ref,
                resource_type=first.resource_type,
                next_action=(
                    "apply only managed_company create/update/delete rows with Commander; "
                    "use mock provider for unsupported MSP family rows"
                ),
            )

        _ensure_keepercommander_version_for_apply()
        created_mc_ids: set[str] = set()
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            name = _msp_change_name(change)

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    conflict_outcome(
                        change,
                        details={"reason": change.reason or ""},
                        keeper_uid=change.keeper_uid or "",
                        uid_ref=change.uid_ref or name,
                    )
                )
                continue

            if change.kind not in (ChangeKind.CREATE, ChangeKind.UPDATE, ChangeKind.DELETE):
                details: dict[str, Any] = {"dry_run": dry_run}
                if change.reason is not None:
                    details["reason"] = change.reason
                outcomes.append(
                    noop_outcome(
                        change,
                        details,
                        keeper_uid=change.keeper_uid or "",
                        uid_ref=change.uid_ref or name,
                    )
                )
                continue

            if change.kind is ChangeKind.DELETE:
                if getattr(plan, "allow_delete", False) is not True:
                    raise CapabilityError(
                        reason="MSP managed-company delete requires allow_delete=True",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="rerun plan/apply with --allow-delete before deleting MSP managed companies",
                    )

                planned_mc_id = _msp_target_mc(change)
                if dry_run:
                    live_rows = self._discover_managed_companies()
                    existing = _msp_find_target(live_rows, change, name=name)
                    kwargs = {"mc": _msp_target_mc(change, existing), "force": True}
                    mc_id = str(kwargs["mc"])
                    outcomes.append(
                        outcome(
                            change,
                            "delete",
                            {"dry_run": True, "kwargs": kwargs},
                            keeper_uid=mc_id,
                            uid_ref=change.uid_ref or name,
                        )
                    )
                    continue

                try:
                    from keeper_manifest.providers._commander_facade import import_commander_attr

                    MSPRemoveCommand = import_commander_attr(
                        "keepercommander.commands.msp", "MSPRemoveCommand"
                    )
                except (ImportError, AttributeError) as exc:
                    raise CapabilityError(
                        reason=f"Commander MSPRemoveCommand is unavailable: {exc}",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="upgrade keepercommander to a version that provides keepercommander.commands.msp.MSPRemoveCommand",
                    ) from exc

                command = MSPRemoveCommand()
                if not hasattr(command, "execute"):
                    raise CapabilityError(
                        reason="Commander MSPRemoveCommand has no execute(params, **kwargs) API",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="need MSPRemoveCommand.execute(params, mc, force)",
                    )

                # Warm/refresh session and re-read live MC rows immediately before delete
                # so we never replay MSPRemoveCommand once dispatched.
                def _prepare_delete() -> list[dict[str, Any]]:
                    self._get_keeper_params()
                    return self._discover_managed_companies()

                try:
                    pre_delete_rows = self._with_keeper_session_refresh(_prepare_delete)
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError(
                        reason=(
                            f"MSP managed-company delete pre-check failed: "
                            f"{type(exc).__name__}: {exc}"
                        ),
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="verify MSP admin session and re-plan before deleting managed companies",
                    ) from exc

                existing = _msp_find_target(pre_delete_rows, change, name=name)
                if existing is None:
                    raise CapabilityError(
                        reason=(
                            f"MSP managed-company delete pre-check did not find "
                            f"mc_enterprise_id={planned_mc_id}"
                        ),
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="refresh plan from live MSP state before deleting managed companies",
                    )
                mc_id = _msp_target_mc(change, existing)
                if mc_id != planned_mc_id:
                    raise CapabilityError(
                        reason=(
                            f"MSP managed-company delete target changed from "
                            f"mc_enterprise_id={planned_mc_id} to {mc_id}"
                        ),
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="refresh plan from live MSP state before deleting managed companies",
                    )
                kwargs = {"mc": mc_id, "force": True}
                params = self._get_keeper_params()
                _require_msp_ownership(
                    params,
                    manifest_name=plan.manifest_name,
                    mc_id=mc_id,
                    change=change,
                    name=name,
                    created_mc_ids=created_mc_ids,
                )

                # Execute once directly without _with_keeper_session_refresh to prevent
                # ambiguous replay of a destructive delete.
                try:
                    command.execute(params, **kwargs)
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError(
                        reason=f"MSP managed-company delete failed: {type(exc).__name__}: {exc}",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            "verify whether mc_enterprise_id="
                            f"{mc_id} was removed in Keeper MSP before retrying with --allow-delete"
                        ),
                    ) from exc

                try:
                    post_delete_rows = self._discover_managed_companies()
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError(
                        reason=(
                            f"MSP managed-company delete post-delete readback failed: "
                            f"{type(exc).__name__}: {exc}"
                        ),
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            f"inspect mc_enterprise_id={mc_id} in Keeper MSP before retrying"
                        ),
                    ) from exc
                if _msp_find_target(post_delete_rows, change, name=name) is not None:
                    raise CapabilityError(
                        reason=(
                            f"MSP managed-company delete post-delete readback still found "
                            f"mc_enterprise_id={mc_id}"
                        ),
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            f"inspect mc_enterprise_id={mc_id} in Keeper MSP; "
                            "do not assume the delete succeeded"
                        ),
                    )

                outcomes.append(
                    outcome(
                        change,
                        "delete",
                        {"dry_run": False, "mc_enterprise_id": mc_id, "kwargs": kwargs},
                        keeper_uid=mc_id,
                        uid_ref=change.uid_ref or name,
                    )
                )
                continue

            live_rows = self._discover_managed_companies()

            if change.kind is ChangeKind.CREATE:
                duplicate = next(
                    (
                        row
                        for row in live_rows
                        if str(row.get("name", "")).casefold() == name.casefold()
                    ),
                    None,
                )
                if duplicate is not None:
                    raise ConflictError(
                        reason=f"managed company {name!r} already exists; refusing create",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        live_identifier=str(
                            duplicate.get("mc_enterprise_id") or duplicate.get("name") or name
                        ),
                        next_action="refresh plan from live MSP state or rename the managed company",
                        context={"live": duplicate},
                    )

                kwargs = _msp_add_command_kwargs(change)
                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "create",
                            {"dry_run": True, "kwargs": kwargs},
                            keeper_uid="",
                            uid_ref=change.uid_ref or name,
                        )
                    )
                    continue

                try:
                    from keeper_manifest.providers._commander_facade import import_commander_attr

                    MSPAddCommand = import_commander_attr(
                        "keepercommander.commands.msp", "MSPAddCommand"
                    )
                except (ImportError, AttributeError) as exc:
                    raise CapabilityError(
                        reason=f"Commander MSPAddCommand is unavailable: {exc}",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="upgrade keepercommander to a version that provides keepercommander.commands.msp.MSPAddCommand",
                    ) from exc

                def _run_create(
                    change: Any = change, kwargs: Any = kwargs, name: Any = name
                ) -> Any:
                    params = self._get_keeper_params()
                    command = MSPAddCommand()
                    if not hasattr(command, "execute"):
                        raise CapabilityError(
                            reason="Commander MSPAddCommand has no execute(params, **kwargs) API",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action=(
                                "need MSPAddCommand.execute(params, name, plan, seats, "
                                "file_plan, addon, node)"
                            ),
                        )
                    return command.execute(params, **kwargs)

                try:
                    mc_id = self._with_keeper_session_refresh(_run_create)
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError(
                        reason=f"MSP managed-company create failed: {type(exc).__name__}: {exc}",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            "verify MSP admin permissions, plan/file_plan/addon permits, "
                            "and root node access"
                        ),
                    ) from exc

                if mc_id is None:
                    raise CapabilityError(
                        reason="Commander MSPAddCommand returned no managed-company id",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            "inspect Commander warnings for invalid plan/file_plan/addon permits "
                            "or missing MSP root node"
                        ),
                    )
                created_mc_ids.add(str(mc_id))
                outcomes.append(
                    outcome(
                        change,
                        "create",
                        {"dry_run": False, "mc_enterprise_id": mc_id, "kwargs": kwargs},
                        keeper_uid=str(mc_id),
                        uid_ref=change.uid_ref or name,
                    )
                )

            elif change.kind is ChangeKind.UPDATE:
                existing = _msp_find_target(live_rows, change, name=name)
                _msp_guard_update_name_collision(
                    live_rows=live_rows,
                    change=change,
                    existing=existing,
                    name=name,
                )
                kwargs = _msp_update_command_kwargs(change, existing)
                mc_id = _msp_target_mc(change, existing)
                if dry_run:
                    outcomes.append(
                        outcome(
                            change,
                            "update",
                            {"dry_run": True, "kwargs": kwargs},
                            keeper_uid=mc_id,
                            uid_ref=change.uid_ref or name,
                        )
                    )
                    continue

                try:
                    from keeper_manifest.providers._commander_facade import import_commander_attr

                    MSPUpdateCommand = import_commander_attr(
                        "keepercommander.commands.msp", "MSPUpdateCommand"
                    )
                except (ImportError, AttributeError) as exc:
                    raise CapabilityError(
                        reason=f"Commander MSPUpdateCommand is unavailable: {exc}",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action="upgrade keepercommander to a version that provides keepercommander.commands.msp.MSPUpdateCommand",
                    ) from exc

                def _run_update(
                    change: Any = change, kwargs: Any = kwargs, name: Any = name
                ) -> Any:
                    params = self._get_keeper_params()
                    _require_msp_ownership(
                        params,
                        manifest_name=plan.manifest_name,
                        mc_id=mc_id,
                        change=change,
                        name=name,
                        created_mc_ids=created_mc_ids,
                    )
                    command = MSPUpdateCommand()
                    if not hasattr(command, "execute"):
                        raise CapabilityError(
                            reason="Commander MSPUpdateCommand has no execute(params, **kwargs) API",
                            uid_ref=change.uid_ref or name,
                            resource_type=change.resource_type,
                            next_action=(
                                "need MSPUpdateCommand.execute(params, mc, name, plan, seats, "
                                "file_plan, add_addon, remove_addon, node)"
                            ),
                        )
                    return command.execute(params, **kwargs)

                try:
                    self._with_keeper_session_refresh(_run_update)
                except CapabilityError:
                    raise
                except Exception as exc:
                    raise CapabilityError(
                        reason=f"MSP managed-company update failed: {type(exc).__name__}: {exc}",
                        uid_ref=change.uid_ref or name,
                        resource_type=change.resource_type,
                        next_action=(
                            "verify MSP admin permissions, target managed-company id/name, "
                            "and plan/file_plan/addon permits"
                        ),
                    ) from exc

                outcomes.append(
                    outcome(
                        change,
                        "update",
                        {"dry_run": False, "mc_enterprise_id": mc_id, "kwargs": kwargs},
                        keeper_uid=mc_id,
                        uid_ref=change.uid_ref or name,
                    )
                )
        return outcomes


__all__ = ["_MSP_CONTEXT_LOCK", "_MSP_THREAD_LOCAL", "MspHandler"]
