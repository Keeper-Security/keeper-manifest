"""Shared CLI provider warnings."""

from __future__ import annotations

import logging
import os
from typing import Any

from keeper_manifest.core.boundaries import output as km_output

MOCK_PROVIDER_DISCOVERY_WARNING = (
    "\u26a0  Running with mock provider \u2014 discovery is skipped; "
    "plan reflects manifest state only.\n"
    "   Pass --provider commander to run against a live Keeper tenant."
)


def _json_logs_enabled() -> bool:
    return os.environ.get("KEEPER_MANIFEST_JSON_LOGS") in {"1", "true", "TRUE", "yes", "on"}


def warn_if_mock_provider_skips_discovery(provider_name: Any) -> None:
    """Emit the operator warning for mock-provider plan/diff/discover flows."""
    if str(provider_name or "mock").strip() != "mock":
        return
    if _json_logs_enabled():
        logging.getLogger("keeper_manifest.cli.provider").warning(
            "mock provider discovery skipped",
            extra={
                "event": "cli.mock_provider.discovery_skipped",
                "provider": "mock",
                "next_action": "Pass --provider commander to run against a live Keeper tenant.",
            },
        )
        return
    km_output.emit_err(MOCK_PROVIDER_DISCOVERY_WARNING)
