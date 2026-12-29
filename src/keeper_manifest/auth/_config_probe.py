"""Shared Commander config path discovery for auth and transport."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from keeper_manifest.core.resource_limits import ResourceLimitError, read_json_file_limited

logger = logging.getLogger(__name__)

_DEFAULT_MAX_COMMANDER_CONFIG_BYTES = 1 * 1024 * 1024
_DEFAULT_MAX_COMMANDER_CONFIG_DEPTH = 64

_DEFAULT_CONFIG_NAMES = (
    "config.json",
    "commander-config.json",
    "lab-commander-config.json",
    "msp-commander-config.json",
)


def has_saved_login(config: dict[str, Any]) -> bool:
    """Whether *config* can resume a session without a password (persistent login)."""
    return bool(
        config.get("user")
        and (
            config.get("session_token")
            or (config.get("device_token") and config.get("private_key"))
        )
    )


def _with_protected_storage(config: dict[str, Any]) -> dict[str, Any]:
    """Add the login fields that Commander keeps outside the JSON file.

    Commander moves them to the operating system keychain, or to another protected
    store, and leaves only a ``config_storage`` URL behind. The result stays in memory.
    """
    if config.get("config_storage", "file") == "file" or has_saved_login(config):
        return config
    try:
        from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
            import_commander_module,
        )

        loader_mod = import_commander_module("keepercommander.config_storage.loader")
        params_mod = import_commander_module("keepercommander.params")

        params = params_mod.KeeperParams(config=dict(config))
        loader_mod.load_config_properties(params)
    except Exception as exc:  # noqa: BLE001 - other sign-in methods may still work
        logger.warning("cannot read Commander's protected login storage: %s", type(exc).__name__)
        return config
    return params.config if isinstance(params.config, dict) else config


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
                loaded = read_json_file_limited(
                    config_file,
                    max_bytes=_DEFAULT_MAX_COMMANDER_CONFIG_BYTES,
                    max_depth=_DEFAULT_MAX_COMMANDER_CONFIG_DEPTH,
                    label="Commander config",
                    byte_limit_name="KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_BYTES",
                    depth_limit_name="KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_DEPTH",
                )
                if isinstance(loaded, dict):
                    config_dict = loaded
            except (
                OSError,
                ResourceLimitError,
                json.JSONDecodeError,
                UnicodeDecodeError,
                ValueError,
            ) as exc:
                logger.warning("skipping unreadable Commander config %s: %s", config_file, exc)
    elif os.environ.get("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "1").lower() not in (
        "0",
        "false",
    ):
        for default_name in _DEFAULT_CONFIG_NAMES:
            default_file = Path.home() / ".keeper" / default_name
            if default_file.exists():
                try:
                    tmp_dict = read_json_file_limited(
                        default_file,
                        max_bytes=_DEFAULT_MAX_COMMANDER_CONFIG_BYTES,
                        max_depth=_DEFAULT_MAX_COMMANDER_CONFIG_DEPTH,
                        label="Commander config",
                        byte_limit_name="KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_BYTES",
                        depth_limit_name="KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_DEPTH",
                    )
                    if isinstance(tmp_dict, dict):
                        config_path = str(default_file)
                        config_dict = tmp_dict
                        logger.info("using autodiscovered Commander config %s", default_file)
                        break
                except (
                    OSError,
                    ResourceLimitError,
                    json.JSONDecodeError,
                    UnicodeDecodeError,
                    ValueError,
                ) as exc:
                    logger.warning("skipping unreadable Commander config %s: %s", default_file, exc)
    return config_path, _with_protected_storage(config_dict)
