"""YAML alias limits for manifest loading."""

from __future__ import annotations

import os
import re

_MAX_YAML_ALIASES = 100
_YAML_ALIAS_RE = re.compile(r"(?<![A-Za-z0-9_])\*[A-Za-z0-9_.-]+")
_YAML_ANCHOR_RE = re.compile(r"(?<![A-Za-z0-9_])&[A-Za-z0-9_.-]+")


def _max_yaml_aliases() -> int:
    raw = os.environ.get("KEEPER_MANIFEST_MAX_YAML_ALIASES", "")
    return int(raw) if raw.isdigit() else _MAX_YAML_ALIASES


def _check_alias_bomb(text: str, max_aliases: int | None = None) -> None:
    limit = _max_yaml_aliases() if max_aliases is None else max_aliases
    alias_count = len(_YAML_ALIAS_RE.findall(text))
    # ``structural_depth`` performs cycle-safe traversal after PyYAML loads the
    # document.  Keep this lexical guard focused on alias volume so ordinary
    # reuse of an anchor is not mistaken for a recursive alias.
    if alias_count > limit:
        raise ValueError(
            f"YAML manifest contains {alias_count} aliases (max {limit}). "
            "Reduce YAML anchors/aliases or set KEEPER_MANIFEST_MAX_YAML_ALIASES."
        )
