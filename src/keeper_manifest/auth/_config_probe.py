"""Shared Commander config path discovery for auth and transport."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_DEFAULT_CONFIG_NAMES = (
    "config.json",
    "commander-config.json",
    "lab-commander-config.json",
    "msp-commander-config.json",
)


def resolve_commander_config_env(explicit_config: str | None = None) -> str | None:
    """Resolve Commander config path from explicit arg, KEEPER_COMMANDER_CONFIG, or KEEPER_CONFIG."""
    return (
        explicit_config
        or os.environ.get("KEEPER_COMMANDER_CONFIG")
        or os.environ.get("KEEPER_CONFIG")
    )


def discover_commander_config(
    explicit_config: str | None = None,
) -> tuple[str | None, dict[str, Any]]:
    """Probe explicit path / KEEPER_COMMANDER_CONFIG / KEEPER_CONFIG, then ~/.keeper defaults."""
    config_path: str | None = resolve_commander_config_env(explicit_config)
    config_dict: dict[str, Any] = {}
    if config_path:
        config_file = Path(config_path)
        if config_file.exists():
            try:
                loaded = json.loads(config_file.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    config_dict = loaded
            except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                logger.warning("skipping unreadable Commander config %s: %s", config_file, exc)
    elif os.environ.get("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "1").lower() not in (
        "0",
        "false",
    ):
        for default_name in _DEFAULT_CONFIG_NAMES:
            default_file = Path.home() / ".keeper" / default_name
            if default_file.exists():
                try:
                    tmp_dict = json.loads(default_file.read_text(encoding="utf-8"))
                    if isinstance(tmp_dict, dict):
                        config_path = str(default_file)
                        config_dict = tmp_dict
                        logger.info("using autodiscovered Commander config %s", default_file)
                        break
                except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                    logger.warning("skipping unreadable Commander config %s: %s", default_file, exc)
    return config_path, config_dict
