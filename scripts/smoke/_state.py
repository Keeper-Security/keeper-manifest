from __future__ import annotations

from typing import Any

from keeper_manifest.core.schema import PAM_FAMILY

DEFAULT_SCENARIO_NAME = "pamMachine"
SHARING_LIFECYCLE_SCENARIO_NAME = "vaultSharingLifecycle"
SDK_OUTPUT_TAIL_LINES = 40
GATEWAY_UID_REF = "lab-gw"
GATEWAY_NAME = "<gateway-name>"
PAM_CONFIG_UID_REF = "lab-cfg"
PAM_CONFIG_TITLE = "<pam-config-name>"

# Lazy load to avoid circular import issues
_backing_ACTIVE_SCENARIO: Any = None
_backing_ACTIVE_VAULT_SCENARIO: Any | None = None
_backing_ACTIVE_SCENARIO_FAMILY: str = PAM_FAMILY


def _initialize_backing_scenario() -> None:
    global _backing_ACTIVE_SCENARIO
    if _backing_ACTIVE_SCENARIO is None:
        import scenarios as smoke_scenarios

        _backing_ACTIVE_SCENARIO = smoke_scenarios.get(DEFAULT_SCENARIO_NAME)


def __getattr__(name: str) -> Any:
    global _backing_ACTIVE_SCENARIO, _backing_ACTIVE_VAULT_SCENARIO, _backing_ACTIVE_SCENARIO_FAMILY
    _initialize_backing_scenario()
    if name == "_ACTIVE_SCENARIO":
        return _backing_ACTIVE_SCENARIO
    if name == "_ACTIVE_VAULT_SCENARIO":
        return _backing_ACTIVE_VAULT_SCENARIO
    if name == "_ACTIVE_SCENARIO_FAMILY":
        if _backing_ACTIVE_VAULT_SCENARIO is None:
            return PAM_FAMILY
        return _backing_ACTIVE_SCENARIO_FAMILY
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __setattr__(name: str, value: Any) -> None:
    global _backing_ACTIVE_SCENARIO, _backing_ACTIVE_VAULT_SCENARIO, _backing_ACTIVE_SCENARIO_FAMILY
    _initialize_backing_scenario()
    if name == "_ACTIVE_SCENARIO":
        _backing_ACTIVE_SCENARIO = value
        if value is not None:
            cls_name = type(value).__name__
            if cls_name == "ScenarioSpec" or value.__class__.__name__ == "ScenarioSpec":
                _backing_ACTIVE_VAULT_SCENARIO = None
                _backing_ACTIVE_SCENARIO_FAMILY = PAM_FAMILY
    elif name == "_ACTIVE_VAULT_SCENARIO":
        _backing_ACTIVE_VAULT_SCENARIO = value
    elif name == "_ACTIVE_SCENARIO_FAMILY":
        _backing_ACTIVE_SCENARIO_FAMILY = value
    else:
        super().__setattr__(name, value)
