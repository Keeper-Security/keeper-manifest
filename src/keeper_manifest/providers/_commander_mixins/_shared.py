"""Shared tiny helpers re-used across _commander_mixins modules.

All functions use deferred imports to avoid circular-import issues
(the mixin modules are imported by commander_cli.py).
"""

from __future__ import annotations

import hashlib
import itertools
import time
import weakref
from dataclasses import dataclass, field
from datetime import UTC
from typing import Any

from keeper_manifest.core.interfaces import ContextIdentity, SessionReadiness

_SYNC_DOWN_TS_ATTR = "_km_last_sync_down_ts"
_ENTERPRISE_QUERY_TS_ATTR = "_km_last_enterprise_query_ts"
_VAULT_SYNCED_ATTR = "_km_vault_synced"
_ENTERPRISE_QUERIED_ATTR = "_km_enterprise_queried"
_SESSION_TRACKING_ATTR = "_km_session_tracking"
_REPORT_ENTERPRISE_CTX_ATTR = "_km_report_enterprise_ctx_key"
_NEXT_SESSION_STATE_ID = itertools.count(1)


def _record_obs_metric(
    name: str,
    amount: int = 1,
    *,
    stage: str | None = None,
    outcome: str | None = None,
) -> None:
    try:
        from keeper_manifest import _obs  # noqa: PLC0415

        metric_fn = getattr(_obs, "record_metric", None)
        if callable(metric_fn):
            metric_fn(name, amount, stage=stage, outcome=outcome)
    except (ImportError, AttributeError, TypeError, ValueError):
        pass


def _extract_session_fingerprint(params: Any) -> str:
    raw_val = getattr(params, "session_token", None)
    if isinstance(raw_val, str):
        return raw_val.strip()
    if isinstance(raw_val, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw_val).strip()
        return f"b:{raw_bytes.hex()}" if raw_bytes else ""
    return ""


@dataclass
class _SessionTrackingState:
    readiness_by_context: dict[tuple[str, str, str, str, str, str, int], SessionReadiness] = field(
        default_factory=dict
    )
    last_session_token: str | None = None
    token_generation: int = 0
    vault_invalidated: bool = False
    enterprise_invalidated: bool = False
    active_vault_owner: tuple[str, str, str, str, str, str, int] | None = None
    active_enterprise_owner: tuple[str, str, str, str, str, str, int] | None = None
    enterprise_loader_owner: tuple[int, str, str, str, str, str] | None = None
    last_bound_provider: str = ""
    last_bound_folder_uid: str = ""
    last_bound_provider_generation: int = 0
    instance_id: int = field(default_factory=_NEXT_SESSION_STATE_ID.__next__)


_FALLBACK_SESSION_TRACKING: weakref.WeakKeyDictionary[Any, _SessionTrackingState] = (
    weakref.WeakKeyDictionary()
)


def _get_session_tracking(params: Any) -> _SessionTrackingState | None:
    if params is None:
        return None
    existing = getattr(params, _SESSION_TRACKING_ATTR, None)
    if isinstance(existing, _SessionTrackingState):
        return existing
    try:
        if params in _FALLBACK_SESSION_TRACKING:
            return _FALLBACK_SESSION_TRACKING[params]
    except TypeError:
        pass
    state = _SessionTrackingState()
    try:
        setattr(params, _SESSION_TRACKING_ATTR, state)
        return state
    except (AttributeError, TypeError):
        pass
    try:
        _FALLBACK_SESSION_TRACKING[params] = state
        return state
    except TypeError:
        return None


def _resolve_sdk_identity(params: Any) -> str:
    override = getattr(params, "_km_sdk_identity", None)
    if isinstance(override, str) and override:
        return override
    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        keepercommander = import_commander_module("keepercommander")

        ver = getattr(keepercommander, "__version__", None)
        if ver:
            return str(ver)
    except (ImportError, AttributeError, TypeError):
        pass
    return "unknown"


def _resolve_active_target_mc(params: Any, explicit_target_mc: str | None = None) -> str:
    if explicit_target_mc is not None:
        return str(explicit_target_mc)
    mc_attr = getattr(params, "mc_enterprise_id", None)
    if mc_attr is not None and str(mc_attr).strip():
        return str(mc_attr).strip()
    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        _msp_mod = import_commander_module("keepercommander.commands.msp")

        current_mc = getattr(_msp_mod, "current_mc_id", None)
        mc_dict = getattr(_msp_mod, "mc_params_dict", None) or {}
        if current_mc is not None and mc_dict.get(current_mc) is params:
            return str(current_mc)
    except (ImportError, AttributeError, TypeError):
        pass
    return ""


def _build_context_identity_for_params(
    params: Any,
    *,
    provider_id: str = "",
    folder_uid: str = "",
    target_mc: str | None = None,
    provider_generation: int = 0,
    state: _SessionTrackingState | None = None,
    provider: Any = None,
) -> ContextIdentity:
    if provider is not None:
        ctx_fn = getattr(provider, "_context_identity_for_params", None)
        if callable(ctx_fn):
            resolved_ctx = ctx_fn(params)
            if isinstance(resolved_ctx, ContextIdentity):
                return resolved_ctx
    if state is None:
        state = _get_session_tracking(params)
    fingerprint = _extract_session_fingerprint(params)
    if state is not None and fingerprint:
        if state.last_session_token is None:
            state.last_session_token = fingerprint
        elif state.last_session_token != fingerprint:
            state.last_session_token = fingerprint
            state.token_generation += 1
    token_gen = state.token_generation if state is not None else 0
    principal = str(getattr(params, "user", None) or "")
    ent_id = getattr(params, "enterprise_id", None)
    if ent_id is None:
        ent_id = getattr(params, "tenant_id", None)
    tenant_id = str(ent_id) if ent_id is not None else ""
    resolved_folder = folder_uid or str(getattr(params, "_km_folder_uid", None) or "")
    if state is not None and provider_id and provider_id != "standalone":
        state.last_bound_provider = provider_id
        state.last_bound_folder_uid = resolved_folder
        state.last_bound_provider_generation = provider_generation
    return ContextIdentity(
        principal=principal,
        tenant_id=tenant_id,
        target_mc=_resolve_active_target_mc(params, target_mc),
        folder_uid=resolved_folder,
        provider=provider_id or "standalone",
        sdk_identity=_resolve_sdk_identity(params),
        session_generation=provider_generation + token_gen,
    )


def _effective_context(
    params: Any,
    context: ContextIdentity | None,
    state: _SessionTrackingState | None,
) -> ContextIdentity:
    if context is None:
        inherited_provider = state.last_bound_provider if state is not None else ""
        inherited_folder = state.last_bound_folder_uid if state is not None else ""
        inherited_gen = state.last_bound_provider_generation if state is not None else 0
        return _build_context_identity_for_params(
            params,
            provider_id=inherited_provider,
            folder_uid=inherited_folder,
            provider_generation=inherited_gen,
            state=state,
        )
    if state is not None and context.provider and context.provider != "standalone":
        state.last_bound_provider = context.provider
        state.last_bound_folder_uid = context.folder_uid
    fingerprint = _extract_session_fingerprint(params)
    fingerprint_rotated = False
    if state is not None and fingerprint:
        if state.last_session_token is None:
            state.last_session_token = fingerprint
        elif state.last_session_token != fingerprint:
            state.last_session_token = fingerprint
            state.token_generation += 1
            fingerprint_rotated = True
    if not fingerprint_rotated:
        return context
    return ContextIdentity(
        principal=context.principal,
        tenant_id=context.tenant_id,
        target_mc=context.target_mc,
        folder_uid=context.folder_uid,
        provider=context.provider,
        sdk_identity=context.sdk_identity,
        session_generation=context.session_generation + 1,
    )


def _is_live_commander_params(params: Any) -> bool:
    """Return True when ``params`` carries a non-empty string or bytes ``session_token``."""
    return bool(_extract_session_fingerprint(params))


def _is_enterprise_session_invalidated(params: Any) -> bool:
    """Return True if ``params`` was explicitly invalidated since its last enterprise query."""
    state = _get_session_tracking(params)
    return bool(state is not None and state.enterprise_invalidated)


def _session_token_sha256(params: Any) -> str:
    raw_token = getattr(params, "session_token", None)
    if not raw_token:
        return ""
    if isinstance(raw_token, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw_token)
    else:
        raw_bytes = str(raw_token).encode("utf-8", errors="surrogatepass")
    return hashlib.sha256(raw_bytes).hexdigest()


def _enterprise_loader_owner_key(
    params: Any,
    *,
    context: ContextIdentity | None = None,
) -> tuple[int, str, str, str, str, str]:
    ent_id = getattr(params, "enterprise_id", None)
    if ent_id is None:
        ent_id = getattr(params, "tenant_id", None)
    tenant_str = (
        str(ent_id) if ent_id is not None else (context.tenant_id if context is not None else "")
    )
    principal_str = str(
        getattr(params, "user", None) or (context.principal if context is not None else "")
    )
    mc_str = _resolve_active_target_mc(params) or (context.target_mc if context is not None else "")
    return (
        id(params),
        principal_str,
        str(getattr(params, "server", None) or ""),
        _session_token_sha256(params),
        tenant_str,
        mc_str,
    )


def _get_recorded_enterprise_loader_owner(
    params: Any,
) -> tuple[int, str, str, str, str, str] | None:
    state = _get_session_tracking(params)
    return state.enterprise_loader_owner if state is not None else None


def _set_recorded_enterprise_loader_owner(
    params: Any,
    owner_key: tuple[int, str, str, str, str, str] | None,
) -> None:
    state = _get_session_tracking(params)
    if state is not None:
        state.enterprise_loader_owner = owner_key


def _reset_enterprise_state_on_owner_switch(
    params: Any,
    state: _SessionTrackingState | None,
    eff_ctx: ContextIdentity,
    loader_owner: tuple[int, str, str, str, str, str],
) -> bool:
    if (
        state is None
        or state.enterprise_loader_owner is None
        or state.enterprise_loader_owner == loader_owner
    ):
        return False
    for attr in ("enterprise", "enterprise_loader", _REPORT_ENTERPRISE_CTX_ATTR):
        if hasattr(params, attr):
            try:
                setattr(params, attr, None)
            except (AttributeError, TypeError):
                pass
    state.enterprise_loader_owner = None
    _clear_enterprise_plane_before_refresh(params, state, eff_ctx)
    return True


def _record_enterprise_session_queried(
    params: Any,
    *,
    context: ContextIdentity | None = None,
    now_monotonic: float | None = None,
) -> None:
    """Record a successful ``api.query_enterprise(params)`` against ``context``."""
    now = time.monotonic() if now_monotonic is None else now_monotonic
    state = _get_session_tracking(params)
    owner_key: tuple[int, str, str, str, str, str] | None = None
    if state is not None:
        eff_ctx = _effective_context(params, context, state)
        entry = state.readiness_by_context.get(eff_ctx.cache_key)
        if entry is None:
            entry = SessionReadiness(context=eff_ctx)
            state.readiness_by_context[eff_ctx.cache_key] = entry
        if _is_live_commander_params(params):
            entry.mark_authenticated(now_monotonic=now)
        entry.mark_enterprise_ready(now_monotonic=now)
        state.enterprise_invalidated = False
        state.active_enterprise_owner = eff_ctx.cache_key
        owner_key = _enterprise_loader_owner_key(params, context=eff_ctx)
        state.enterprise_loader_owner = owner_key
    else:
        owner_key = _enterprise_loader_owner_key(params, context=context)
    for attr, val in (
        (_ENTERPRISE_QUERIED_ATTR, True),
        (_ENTERPRISE_QUERY_TS_ATTR, now),
        (_REPORT_ENTERPRISE_CTX_ATTR, owner_key),
    ):
        try:
            setattr(params, attr, val)
        except (AttributeError, TypeError):
            pass


def _clear_vault_plane_before_refresh(
    params: Any,
    state: _SessionTrackingState | None,
    eff_ctx: ContextIdentity,
) -> None:
    if state is not None:
        state.vault_invalidated = True
        state.active_vault_owner = None
        entry = state.readiness_by_context.get(eff_ctx.cache_key)
        if entry is not None:
            entry.invalidate_vault()
    for attr, val in ((_SYNC_DOWN_TS_ATTR, None), (_VAULT_SYNCED_ATTR, False)):
        try:
            setattr(params, attr, val)
        except (AttributeError, TypeError):
            pass


def _clear_enterprise_plane_before_refresh(
    params: Any,
    state: _SessionTrackingState | None,
    eff_ctx: ContextIdentity,
) -> None:
    if state is not None:
        state.enterprise_invalidated = True
        state.active_enterprise_owner = None
        entry = state.readiness_by_context.get(eff_ctx.cache_key)
        if entry is not None:
            entry.invalidate_enterprise()
    for attr, val in ((_ENTERPRISE_QUERY_TS_ATTR, None), (_ENTERPRISE_QUERIED_ATTR, False)):
        try:
            setattr(params, attr, val)
        except (AttributeError, TypeError):
            pass


_MISSING_SENTINEL = object()


def _invoke_query_enterprise(api_mod: Any, params: Any) -> bool:
    """Invoke ``api_mod.query_enterprise(params)`` and verify enterprise hydration succeeded."""
    q_fn = getattr(api_mod, "query_enterprise", None)
    if not callable(q_fn):
        return True
    is_real_commander_qe = (
        getattr(q_fn, "__module__", "") == "keepercommander.api"
        and hasattr(api_mod, "qe")
        and getattr(getattr(q_fn, "__code__", None), "co_filename", None)
        == getattr(api_mod, "__file__", "")
        and getattr(getattr(q_fn, "__code__", None), "co_name", "") == "query_enterprise"
        and "force" in getattr(getattr(q_fn, "__code__", None), "co_varnames", ())
    )
    if is_real_commander_qe:
        # Reset even an empty dictionary so the loader restarts pagination. Call
        # the current propagating seam, including overrides, without the API
        # wrapper that suppresses errors after partial enterprise writes.
        if getattr(params, "enterprise", None) is not None:
            params.enterprise = None
        try:
            api_mod.qe(params, tree_key=None)
        except Exception:
            # Preserve the no-write failure contract while propagating failures
            # after any partial hydration, including an empty dictionary.
            if getattr(params, "enterprise", _MISSING_SENTINEL) is None:
                return False
            raise
    else:
        q_fn(params)
    ent_after = getattr(params, "enterprise", _MISSING_SENTINEL)
    if ent_after is None:
        return False
    return True


def _ensure_vault_session_synced(
    params: Any,
    *,
    force: bool = False,
    ttl_seconds: float | None = None,
    context: ContextIdentity | None = None,
) -> bool:
    """Ensure ``api.sync_down(params)`` has hydrated Vault caches for the active context.

    Offline unit-test stubs without a live string ``session_token`` are left
    untouched unless ``force=True`` so mocked ``record_cache`` / ``folder_cache``
    fixtures never trigger network calls.
    """
    if params is None:
        return False
    if not force and not _is_live_commander_params(params):
        return False

    state = _get_session_tracking(params)
    eff_ctx = _effective_context(params, context, state)
    now = time.monotonic()

    if not force and state is not None and not state.vault_invalidated:
        existing = state.readiness_by_context.get(eff_ctx.cache_key)
        if (
            existing is not None
            and state.active_vault_owner == eff_ctx.cache_key
            and existing.is_vault_fresh(eff_ctx, now_monotonic=now, ttl_seconds=ttl_seconds)
        ):
            _record_obs_metric("sync_down_coalesced", 1, stage="sync_down", outcome="coalesced")
            _record_obs_metric("cache_hits", 1, stage="sync_down", outcome="cache_hit")
            return False
        if existing is None and not state.readiness_by_context and ttl_seconds is None:
            has_warm_vault = (
                (
                    getattr(params, "root_folder", None) is not None
                    and bool(getattr(params, "folder_cache", None))
                    and isinstance(getattr(params, _SYNC_DOWN_TS_ATTR, None), (int, float))
                )
                or bool(getattr(params, "record_cache", None))
                or getattr(params, _VAULT_SYNCED_ATTR, False) is True
            )
            if has_warm_vault:
                seeded = SessionReadiness(context=eff_ctx)
                seeded.mark_authenticated(now_monotonic=now)
                seeded.mark_vault_ready(
                    now_monotonic=getattr(params, _SYNC_DOWN_TS_ATTR, None)
                    if isinstance(getattr(params, _SYNC_DOWN_TS_ATTR, None), (int, float))
                    else None
                )
                state.readiness_by_context[eff_ctx.cache_key] = seeded
                state.active_vault_owner = eff_ctx.cache_key
                try:
                    setattr(params, _VAULT_SYNCED_ATTR, True)
                except (AttributeError, TypeError):
                    pass
                _record_obs_metric("sync_down_coalesced", 1, stage="sync_down", outcome="coalesced")
                _record_obs_metric("cache_hits", 1, stage="sync_down", outcome="cache_hit")
                return False

    _clear_vault_plane_before_refresh(params, state, eff_ctx)
    from keeper_manifest.providers._commander_facade import keeper_api_module  # noqa: PLC0415

    api = keeper_api_module()

    if hasattr(api, "sync_down"):
        api.sync_down(params)
    synced_at = time.monotonic()
    if state is not None:
        post_ctx = _effective_context(params, context, state)
        for target_ctx in {eff_ctx, post_ctx}:
            entry = state.readiness_by_context.get(target_ctx.cache_key)
            if entry is None:
                entry = SessionReadiness(context=target_ctx)
                state.readiness_by_context[target_ctx.cache_key] = entry
            entry.mark_authenticated(now_monotonic=synced_at)
            entry.mark_vault_ready(now_monotonic=synced_at)
        state.vault_invalidated = False
        state.active_vault_owner = post_ctx.cache_key
    for attr, val in ((_VAULT_SYNCED_ATTR, True), (_SYNC_DOWN_TS_ATTR, synced_at)):
        try:
            setattr(params, attr, val)
        except (AttributeError, TypeError):
            pass
    _record_obs_metric("sync_down_executed", 1, stage="sync_down", outcome="ok")
    _record_obs_metric("cache_misses", 1, stage="sync_down", outcome="cache_miss")
    return True


def _ensure_enterprise_session_queried(
    params: Any,
    *,
    force: bool = False,
    ttl_seconds: float | None = None,
    context: ContextIdentity | None = None,
) -> bool:
    """Ensure ``api.query_enterprise(params)`` has hydrated enterprise state for the active context.

    Offline unit-test stubs without a live string ``session_token`` are left
    untouched unless ``force=True``.
    """
    if params is None:
        return False
    if not force and not _is_live_commander_params(params):
        return False

    state = _get_session_tracking(params)
    eff_ctx = _effective_context(params, context, state)
    loader_owner = _enterprise_loader_owner_key(params, context=eff_ctx)
    owner_switched = _reset_enterprise_state_on_owner_switch(params, state, eff_ctx, loader_owner)
    now = time.monotonic()

    if not force and not owner_switched and state is not None and not state.enterprise_invalidated:
        existing = state.readiness_by_context.get(eff_ctx.cache_key)
        if (
            existing is not None
            and state.active_enterprise_owner == eff_ctx.cache_key
            and getattr(params, "enterprise", _MISSING_SENTINEL) is not None
            and existing.is_enterprise_fresh(eff_ctx, now_monotonic=now, ttl_seconds=ttl_seconds)
        ):
            if state.enterprise_loader_owner is None:
                state.enterprise_loader_owner = loader_owner
            _record_obs_metric(
                "enterprise_queries_coalesced", 1, stage="enterprise_query", outcome="coalesced"
            )
            _record_obs_metric("cache_hits", 1, stage="enterprise_query", outcome="cache_hit")
            return False
        seeded_ent = getattr(params, "enterprise", None)
        if (
            existing is None
            and not state.readiness_by_context
            and ttl_seconds is None
            and (
                (isinstance(seeded_ent, dict) and bool(seeded_ent))
                or getattr(params, _ENTERPRISE_QUERIED_ATTR, False) is True
            )
        ):
            seeded = SessionReadiness(context=eff_ctx)
            seeded.mark_authenticated(now_monotonic=now)
            last_ts = getattr(params, _ENTERPRISE_QUERY_TS_ATTR, None)
            seeded.mark_enterprise_ready(
                now_monotonic=float(last_ts) if isinstance(last_ts, (int, float)) else None
            )
            state.readiness_by_context[eff_ctx.cache_key] = seeded
            state.active_enterprise_owner = eff_ctx.cache_key
            state.enterprise_loader_owner = loader_owner
            _record_obs_metric(
                "enterprise_queries_coalesced", 1, stage="enterprise_query", outcome="coalesced"
            )
            _record_obs_metric("cache_hits", 1, stage="enterprise_query", outcome="cache_hit")
            return False

    _clear_enterprise_plane_before_refresh(params, state, eff_ctx)
    had_preseeded_loader = getattr(params, "enterprise_loader", None) is not None
    if state is not None:
        state.enterprise_loader_owner = loader_owner
    from keeper_manifest.providers._commander_facade import keeper_api_module  # noqa: PLC0415

    api = keeper_api_module()

    try:
        queried_ok = _invoke_query_enterprise(api, params)
    except Exception:
        if not had_preseeded_loader and hasattr(params, "enterprise_loader"):
            try:
                params.enterprise_loader = None
            except (AttributeError, TypeError):
                pass
            if state is not None:
                state.enterprise_loader_owner = None
        raise
    if not queried_ok:
        if not had_preseeded_loader and hasattr(params, "enterprise_loader"):
            try:
                params.enterprise_loader = None
            except (AttributeError, TypeError):
                pass
            if state is not None:
                state.enterprise_loader_owner = None
        return False
    queried_at = time.monotonic()
    _record_enterprise_session_queried(params, context=eff_ctx, now_monotonic=queried_at)
    if state is not None:
        post_ctx = _effective_context(params, context, state)
        if post_ctx != eff_ctx:
            _record_enterprise_session_queried(params, context=post_ctx, now_monotonic=queried_at)
    _record_obs_metric("enterprise_queries_executed", 1, stage="enterprise_query", outcome="ok")
    _record_obs_metric("cache_misses", 1, stage="enterprise_query", outcome="cache_miss")
    return True


def _ensure_keepercommander_version_for_apply() -> None:
    """Proxy - delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    _cli_m._ensure_keepercommander_version_for_apply()


def _hydrate_enterprise_session(
    params: Any,
    *,
    force: bool = False,
    ttl_seconds: float | None = None,
    context: ContextIdentity | None = None,
) -> None:
    """Populate ``params.enterprise`` via Commander when missing, invalidated, context-changed, or TTL-expired."""
    if params is None:
        return
    state = _get_session_tracking(params)
    eff_ctx = _effective_context(params, context, state)
    loader_owner = _enterprise_loader_owner_key(params, context=eff_ctx)
    owner_switched = _reset_enterprise_state_on_owner_switch(params, state, eff_ctx, loader_owner)
    now = time.monotonic()
    enterprise = getattr(params, "enterprise", None)

    if not force and not owner_switched and isinstance(enterprise, dict):
        if state is not None and not state.enterprise_invalidated:
            existing = state.readiness_by_context.get(eff_ctx.cache_key)
            if (
                existing is not None
                and state.active_enterprise_owner == eff_ctx.cache_key
                and existing.is_enterprise_fresh(
                    eff_ctx, now_monotonic=now, ttl_seconds=ttl_seconds
                )
            ):
                if state.enterprise_loader_owner is None:
                    state.enterprise_loader_owner = loader_owner
                _record_obs_metric(
                    "enterprise_queries_coalesced",
                    1,
                    stage="enterprise_query",
                    outcome="coalesced",
                )
                _record_obs_metric("cache_hits", 1, stage="enterprise_query", outcome="cache_hit")
                return
            if existing is None and not state.readiness_by_context:
                last_ts = getattr(params, _ENTERPRISE_QUERY_TS_ATTR, None)
                if ttl_seconds is None:
                    seeded = SessionReadiness(context=eff_ctx)
                    seeded.mark_enterprise_ready(
                        now_monotonic=float(last_ts) if isinstance(last_ts, (int, float)) else None
                    )
                    state.readiness_by_context[eff_ctx.cache_key] = seeded
                    state.active_enterprise_owner = eff_ctx.cache_key
                    state.enterprise_loader_owner = loader_owner
                    _record_obs_metric(
                        "enterprise_queries_coalesced",
                        1,
                        stage="enterprise_query",
                        outcome="coalesced",
                    )
                    _record_obs_metric(
                        "cache_hits", 1, stage="enterprise_query", outcome="cache_hit"
                    )
                    return
                if isinstance(last_ts, (int, float)) and 0.0 <= (now - last_ts) < ttl_seconds:
                    seeded = SessionReadiness(context=eff_ctx)
                    seeded.mark_enterprise_ready(now_monotonic=float(last_ts))
                    state.readiness_by_context[eff_ctx.cache_key] = seeded
                    state.active_enterprise_owner = eff_ctx.cache_key
                    state.enterprise_loader_owner = loader_owner
                    _record_obs_metric(
                        "enterprise_queries_coalesced",
                        1,
                        stage="enterprise_query",
                        outcome="coalesced",
                    )
                    _record_obs_metric(
                        "cache_hits", 1, stage="enterprise_query", outcome="cache_hit"
                    )
                    return

    _clear_enterprise_plane_before_refresh(params, state, eff_ctx)
    had_preseeded_loader = getattr(params, "enterprise_loader", None) is not None
    if state is not None:
        state.enterprise_loader_owner = loader_owner
    from keeper_manifest.providers._commander_facade import keeper_api_module  # noqa: PLC0415

    api = keeper_api_module()

    try:
        hydrated_ok = _invoke_query_enterprise(api, params)
    except Exception:
        if not had_preseeded_loader and hasattr(params, "enterprise_loader"):
            try:
                params.enterprise_loader = None
            except (AttributeError, TypeError):
                pass
            if state is not None:
                state.enterprise_loader_owner = None
        raise
    if not hydrated_ok:
        if not had_preseeded_loader and hasattr(params, "enterprise_loader"):
            try:
                params.enterprise_loader = None
            except (AttributeError, TypeError):
                pass
            if state is not None:
                state.enterprise_loader_owner = None
        return
    queried_at = time.monotonic()
    _record_enterprise_session_queried(params, context=eff_ctx, now_monotonic=queried_at)
    if state is not None:
        post_ctx = _effective_context(params, context, state)
        if post_ctx != eff_ctx:
            _record_enterprise_session_queried(params, context=post_ctx, now_monotonic=queried_at)
    _record_obs_metric("enterprise_queries_executed", 1, stage="enterprise_query", outcome="ok")
    _record_obs_metric("cache_misses", 1, stage="enterprise_query", outcome="cache_miss")


def _invalidate_enterprise_session_cache(params: Any) -> None:
    """Invalidate cached enterprise session state after a mutating operation."""
    state = _get_session_tracking(params)
    if state is not None:
        state.enterprise_invalidated = True
        state.active_enterprise_owner = None
        for entry in state.readiness_by_context.values():
            entry.invalidate_enterprise()
    for attr, val in ((_ENTERPRISE_QUERY_TS_ATTR, None), (_ENTERPRISE_QUERIED_ATTR, False)):
        try:
            setattr(params, attr, val)
        except (AttributeError, TypeError):
            pass


def _coalesced_sync_down(
    params: Any,
    *,
    api_mod: Any = None,
    force: bool = False,
    ttl_seconds: float = 5.0,
    context: ContextIdentity | None = None,
) -> bool:
    """Run ``api.sync_down(params)`` at most once per ``ttl_seconds`` unless ``force=True``.

    Returns ``True`` if ``sync_down`` executed, or ``False`` if coalesced.
    """
    state = _get_session_tracking(params)
    eff_ctx = _effective_context(params, context, state)
    now = time.monotonic()
    if not force and ttl_seconds > 0:
        if state is not None and not state.vault_invalidated:
            existing = state.readiness_by_context.get(eff_ctx.cache_key)
            if (
                existing is not None
                and state.active_vault_owner == eff_ctx.cache_key
                and existing.is_vault_fresh(eff_ctx, now_monotonic=now, ttl_seconds=ttl_seconds)
            ):
                _record_obs_metric("sync_down_coalesced", 1, stage="sync_down", outcome="coalesced")
                _record_obs_metric("cache_hits", 1, stage="sync_down", outcome="cache_hit")
                return False
            if existing is None and not state.readiness_by_context:
                last_ts = getattr(params, _SYNC_DOWN_TS_ATTR, None)
                if isinstance(last_ts, (int, float)) and 0.0 <= (now - last_ts) < ttl_seconds:
                    seeded = SessionReadiness(context=eff_ctx)
                    seeded.mark_vault_ready(now_monotonic=float(last_ts))
                    state.readiness_by_context[eff_ctx.cache_key] = seeded
                    state.active_vault_owner = eff_ctx.cache_key
                    _record_obs_metric(
                        "sync_down_coalesced", 1, stage="sync_down", outcome="coalesced"
                    )
                    _record_obs_metric("cache_hits", 1, stage="sync_down", outcome="cache_hit")
                    return False
        elif state is None:
            last_ts = getattr(params, _SYNC_DOWN_TS_ATTR, None)
            if isinstance(last_ts, (int, float)) and 0.0 <= (now - last_ts) < ttl_seconds:
                _record_obs_metric("sync_down_coalesced", 1, stage="sync_down", outcome="coalesced")
                _record_obs_metric("cache_hits", 1, stage="sync_down", outcome="cache_hit")
                return False
    _clear_vault_plane_before_refresh(params, state, eff_ctx)
    if api_mod is None:
        from keeper_manifest.providers._commander_facade import keeper_api_module  # noqa: PLC0415

        api_mod = keeper_api_module()
    if hasattr(api_mod, "sync_down"):
        api_mod.sync_down(params)
    synced_at = time.monotonic()
    if state is not None:
        post_ctx = _effective_context(params, context, state)
        for target_ctx in {eff_ctx, post_ctx}:
            entry = state.readiness_by_context.get(target_ctx.cache_key)
            if entry is None:
                entry = SessionReadiness(context=target_ctx)
                state.readiness_by_context[target_ctx.cache_key] = entry
            if _is_live_commander_params(params):
                entry.mark_authenticated(now_monotonic=synced_at)
            entry.mark_vault_ready(now_monotonic=synced_at)
        state.vault_invalidated = False
        state.active_vault_owner = post_ctx.cache_key
    for attr, val in ((_SYNC_DOWN_TS_ATTR, synced_at), (_VAULT_SYNCED_ATTR, True)):
        try:
            setattr(params, attr, val)
        except (AttributeError, TypeError):
            pass
    _record_obs_metric("sync_down_executed", 1, stage="sync_down", outcome="ok")
    _record_obs_metric("cache_misses", 1, stage="sync_down", outcome="cache_miss")
    return True


def _invalidate_sync_down_cache(params: Any) -> None:
    """Clear the coalesced ``sync_down`` timestamp on ``params`` after mutations."""
    state = _get_session_tracking(params)
    if state is not None:
        state.vault_invalidated = True
        state.active_vault_owner = None
        for entry in state.readiness_by_context.values():
            entry.invalidate_vault()
    for attr, val in ((_SYNC_DOWN_TS_ATTR, None), (_VAULT_SYNCED_ATTR, False)):
        try:
            setattr(params, attr, val)
        except (AttributeError, TypeError):
            pass


def utc_timestamp() -> str:
    """Return current UTC time as an ISO-8601 string."""
    from datetime import datetime  # noqa: PLC0415

    return datetime.now(UTC).isoformat()


class GovernanceProposalsMixin:
    """Mixin providing ``propose_revoke`` and ``propose_offboard`` to governance mixin classes.

    Concrete classes must expose ``self._manifest_data`` (a ``dict`` or ``None``).
    """

    def propose_revoke(
        self,
        principal_uid: str,
        manifest_data: dict[str, Any] | None = None,
        reason: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Propose grant revocation for a principal. Read+propose only.

        Args:
            principal_uid: The uid_ref of the principal whose grant to revoke.
            manifest_data: The loaded manifest dict (optional).
            reason: Human-readable reason.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_revoke  # noqa: PLC0415

        md: dict[str, Any] = (
            manifest_data
            if manifest_data is not None
            else getattr(self, "_manifest_data", {}) or {}
        )
        return propose_revoke(principal_uid, md, reason=reason)

    def propose_offboard(
        self,
        principal_uid: str,
        manifest_data: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Propose full offboard (revoke all grants + disable principal). Read+propose only.

        Args:
            principal_uid: The uid_ref of the principal to offboard.
            manifest_data: The loaded manifest dict (optional).

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
        """
        from keeper_manifest.governance.proposals import propose_offboard  # noqa: PLC0415

        md: dict[str, Any] = (
            manifest_data
            if manifest_data is not None
            else getattr(self, "_manifest_data", {}) or {}
        )
        return propose_offboard(principal_uid, md)
