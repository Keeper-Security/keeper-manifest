from __future__ import annotations

from typing import Any

import _state
import scenarios as smoke_scenarios
from _smoke_types import SmokeRunContext, _default_context

from keeper_manifest.core.schema import PAM_FAMILY, SHARING_FAMILY
from keeper_manifest.core.vault_models import VAULT_FAMILY


def _active_resources(context: SmokeRunContext | None = None) -> list[dict[str, Any]]:
    if _state._ACTIVE_SCENARIO_FAMILY != PAM_FAMILY:
        raise RuntimeError("active smoke scenario is not a PAM scenario")
    run_context = context if context is not None else _default_context()
    return _state._ACTIVE_SCENARIO.build_resources(
        _state.PAM_CONFIG_UID_REF, run_context.title_prefix
    )


def _active_titles(context: SmokeRunContext | None = None) -> list[str]:
    return [str(res["title"]) for res in _active_resources(context)]


def _active_expected_records(context: SmokeRunContext | None = None) -> set[tuple[str, str]]:
    run_context = context if context is not None else _default_context()
    return set(
        _state._ACTIVE_SCENARIO.expected_records(
            _state.PAM_CONFIG_UID_REF, run_context.title_prefix
        )
    )


def _active_vault_scenario() -> Any:
    if _state._ACTIVE_VAULT_SCENARIO is None:
        raise RuntimeError("active smoke scenario is not a declarative vault scenario")
    return _state._ACTIVE_VAULT_SCENARIO


def _active_scenario_name() -> str:
    if _is_declarative_family():
        return str(_active_vault_scenario().name)
    return _state._ACTIVE_SCENARIO.name


def _active_scenario_description() -> str:
    if _is_declarative_family():
        return str(getattr(_active_vault_scenario(), "description", ""))
    return _state._ACTIVE_SCENARIO.description


def _is_declarative_family(family: str | None = None) -> bool:
    return (family if family is not None else _state._ACTIVE_SCENARIO_FAMILY) in {
        VAULT_FAMILY,
        SHARING_FAMILY,
    }


def _scenario_choices() -> list[str]:
    return sorted(
        set(smoke_scenarios.names())
        | _declarative_scenario_names()
        | {_state.SHARING_LIFECYCLE_SCENARIO_NAME}
    )


def _declarative_scenario_names() -> set[str]:
    names = set(smoke_scenarios.vault_names())
    sharing_names = getattr(smoke_scenarios, "sharing_names", None)
    if callable(sharing_names):
        names.update(str(name) for name in sharing_names())
    return names


def _get_declarative_scenario(name: str, family: str) -> Any:
    if family == SHARING_FAMILY:
        sharing_get = getattr(smoke_scenarios, "sharing_get", None)
        if callable(sharing_get):
            try:
                return sharing_get(name)
            except KeyError:
                if name != _state.SHARING_LIFECYCLE_SCENARIO_NAME:
                    raise
        return smoke_scenarios.vault_get(name)
    return smoke_scenarios.vault_get(name)


def _scenario_family(name: str) -> str:
    if name in smoke_scenarios.names():
        return PAM_FAMILY
    if name in smoke_scenarios.vault_names():
        scenario = smoke_scenarios.vault_get(name)
        family = str(getattr(scenario, "family", VAULT_FAMILY))
        if family in {VAULT_FAMILY, SHARING_FAMILY}:
            return family
        raise KeyError(f"unsupported smoke scenario family {family!r} for {name!r}")
    sharing_names = getattr(smoke_scenarios, "sharing_names", None)
    if callable(sharing_names) and name in set(sharing_names()):
        return SHARING_FAMILY
    if name == _state.SHARING_LIFECYCLE_SCENARIO_NAME:
        return SHARING_FAMILY
    available = ", ".join(_scenario_choices())
    raise KeyError(f"unknown smoke scenario {name!r}; available: {available}")


def _set_active_scenario(name: str) -> str:
    family = _scenario_family(name)
    _state._ACTIVE_SCENARIO_FAMILY = family
    if _is_declarative_family(family):
        _state._ACTIVE_VAULT_SCENARIO = _get_declarative_scenario(name, family)
        _state._ACTIVE_SCENARIO = smoke_scenarios.get(_state.DEFAULT_SCENARIO_NAME)
    else:
        _state._ACTIVE_SCENARIO = smoke_scenarios.get(name)
        _state._ACTIVE_VAULT_SCENARIO = None
    return family
