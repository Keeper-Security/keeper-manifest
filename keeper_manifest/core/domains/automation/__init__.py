"""Automation domain: Keeper Automator configuration and diff."""

from keeper_manifest.core.domains.automation.automator_diff import (
    compute_automator_diff,
)
from keeper_manifest.core.domains.automation.models_automator import (
    AUTOMATOR_FAMILY,
    AutomatorEntry,
    AutomatorManifestV1,
)

__all__ = [
    # models_automator
    "AUTOMATOR_FAMILY",
    "AutomatorEntry",
    "AutomatorManifestV1",
    # automator_diff
    "compute_automator_diff",
]
