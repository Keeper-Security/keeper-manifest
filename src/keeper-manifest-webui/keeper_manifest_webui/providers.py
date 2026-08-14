"""Provider configuration helpers shared by WebUI request paths.

This module owns the WebUI-only provider indirection. Built-in providers are
public and generic; local tenant profiles must come from an operator-owned
``webui-providers.json`` file or ``KEEPER_MANIFEST_WEBUI_PROVIDERS_CONFIG``.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

DEFAULT_PROVIDERS: dict[str, dict[str, Any]] = {
    "mock": {},
    "commander": {},
    "service": {},
}


def load_providers_config(package_dir: Path) -> dict[str, dict[str, Any]]:
    """Load WebUI providers from env/cwd/package config, falling back to public defaults."""
    merged = {name: dict(config) for name, config in DEFAULT_PROVIDERS.items()}
    for path in _provider_config_paths(package_dir):
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        providers = data.get("providers") if isinstance(data, dict) else None
        if isinstance(providers, dict):
            for name, config in providers.items():
                if isinstance(config, dict):
                    merged[str(name)] = dict(config)
            return merged
    return merged


def provider_from_args(args: list[str]) -> str | None:
    """Return the provider named in a CLI argv list, if present."""
    try:
        idx = args.index("--provider")
        return args[idx + 1]
    except (ValueError, IndexError):
        return None


def provider_environment(
    provider: str | None,
    providers_config: Mapping[str, Mapping[str, Any]],
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return subprocess env with the provider's optional Commander config overlaid."""
    env = dict(os.environ if base_env is None else base_env)
    if provider is None:
        return env
    provider_config = providers_config.get(provider)
    if not provider_config:
        return env
    config_path = provider_config.get("keeper_config")
    if config_path:
        env["KEEPER_CONFIG"] = str(config_path)
    return env


def translate_provider_args(args: list[str]) -> list[str]:
    """Translate custom ``commander-*`` aliases back to the CLI's provider enum."""
    translated_args = list(args)
    try:
        idx = translated_args.index("--provider")
        provider = translated_args[idx + 1]
    except (ValueError, IndexError):
        return translated_args
    if provider.startswith("commander-"):
        translated_args[idx + 1] = "commander"
    return translated_args


def _provider_config_paths(package_dir: Path) -> list[Path]:
    paths: list[Path] = []
    env_path = os.environ.get("KEEPER_MANIFEST_WEBUI_PROVIDERS_CONFIG")
    if env_path:
        paths.append(Path(env_path))
    paths.append(Path("webui-providers.json"))
    paths.append(package_dir / "webui-providers.json")
    return paths
