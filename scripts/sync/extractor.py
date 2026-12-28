from __future__ import annotations

import argparse
import importlib
import json
import logging
import re
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from keeper_manifest.core.resource_limits import ResourceLimitError
from keeper_manifest.core.safe_subprocess import resolve_trusted_executable, scrubbed_env
from scripts.sync.utils import (
    _ensure_sync_text_within_limit,
    _json_loads_sync,
    _read_sync_text,
    _sync_git_timeout_seconds,
)

LOG = logging.getLogger("sync_upstream")

_EXPLICIT_ENFORCEMENTS = frozenset(
    {
        "ALLOW_SECRETS_MANAGER",
        "ALLOW_PAM_ROTATION",
        "ALLOW_PAM_GATEWAY",
        "ALLOW_CONFIGURE_ROTATION_SETTINGS",
        "ALLOW_ROTATE_CREDENTIALS",
    }
)

_RESOURCE_TYPE_HINTS = (
    "pamMachine",
    "pamDatabase",
    "pamDirectory",
    "pamRemoteBrowser",
    "pamUser",
    "login",
)

_GROUPS: tuple[tuple[str, str, str], ...] = (
    (
        "keepercommander.commands.pam_import.commands",
        "PAMProjectCommand",
        "pam project",
    ),
    (
        "keepercommander.commands.tunnel_and_connections",
        "PAMRbiCommand",
        "pam rbi",
    ),
    (
        "keepercommander.commands.scim",
        "ScimCommand",
        "scim",
    ),
    (
        "keepercommander.commands.automator",
        "AutomatorCommand",
        "automator",
    ),
    (
        "keepercommander.commands.record",
        "TrashCommand",
        "trash",
    ),
)

_COMMAND_CLASSES: tuple[tuple[str, str, str], ...] = (
    (
        "keepercommander.commands.pam_import.edit",
        "PAMProjectImportCommand",
        "pam project import",
    ),
    (
        "keepercommander.commands.pam_import.extend",
        "PAMProjectExtendCommand",
        "pam project extend",
    ),
    (
        "keepercommander.commands.tunnel_and_connections",
        "PAMRbiEditCommand",
        "pam rbi edit",
    ),
    (
        "keepercommander.commands.tunnel_and_connections",
        "PAMConnectionEditCommand",
        "pam connection edit",
    ),
    (
        "keepercommander.commands.enterprise",
        "GetEnterpriseDataCommand",
        "enterprise-down",
    ),
    (
        "keepercommander.commands.enterprise",
        "EnterpriseInfoCommand",
        "enterprise-info",
    ),
    (
        "keepercommander.commands.enterprise",
        "EnterpriseNodeCommand",
        "enterprise-node",
    ),
    (
        "keepercommander.commands.enterprise",
        "EnterpriseUserCommand",
        "enterprise-user",
    ),
    (
        "keepercommander.commands.enterprise",
        "EnterpriseRoleCommand",
        "enterprise-role",
    ),
    (
        "keepercommander.commands.enterprise",
        "EnterpriseTeamCommand",
        "enterprise-team",
    ),
    (
        "keepercommander.commands.record",
        "RecordGetUidCommand",
        "get",
    ),
    (
        "keepercommander.commands.record",
        "SearchCommand",
        "search",
    ),
    (
        "keepercommander.commands.record_edit",
        "RecordAddCommand",
        "record-add",
    ),
    (
        "keepercommander.commands.record_edit",
        "RecordUpdateCommand",
        "record-update",
    ),
    (
        "keepercommander.commands.record",
        "RecordListSfCommand",
        "list-sf",
    ),
    (
        "keepercommander.commands.folder",
        "FolderListCommand",
        "ls",
    ),
)


def extract_commander_pin(commander_path: Path) -> dict[str, str]:
    """Return ``{"sha": <short>, "branch": <name>}`` for a checkout.

    Falls back to ``"unknown"`` on failure so the matrix still renders.
    """

    def _run(args: Sequence[str]) -> str:
        try:
            git_bin = resolve_trusted_executable("git")
            out = subprocess.run(
                [git_bin, *args],
                cwd=str(commander_path),
                env=scrubbed_env(
                    extra={
                        "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_ATTR_NOSYSTEM": "1",
                        "GIT_TERMINAL_PROMPT": "0",
                    }
                ),
                shell=False,
                check=True,
                capture_output=True,
                text=True,
                timeout=_sync_git_timeout_seconds(),
            )
            return out.stdout.strip() or "unknown"
        except (
            OSError,
            ResourceLimitError,
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
        ) as exc:
            LOG.warning("git %s failed in %s: %s", " ".join(args), commander_path, exc)
            return "unknown"

    branch = _run(["rev-parse", "--abbrev-ref", "HEAD"])
    if branch == "HEAD":
        # Detached-HEAD (CI clones by SHA). Pick the first branch or
        # remote ref that points at this commit so the snapshot stays
        # stable across local vs CI runs. Fall back to ``detached``.
        pointed_at = _run(
            [
                "for-each-ref",
                "--points-at=HEAD",
                "--format=%(refname:short)",
                "refs/heads/",
                "refs/remotes/",
            ]
        )
        for candidate in pointed_at.splitlines():
            candidate = candidate.strip()
            if not candidate or candidate == "unknown":
                continue
            if candidate.startswith("origin/"):
                candidate = candidate[len("origin/") :]
            branch = candidate
            break
        else:
            branch = "detached"
    # Pin the short-SHA length explicitly.
    full_sha = _run(["rev-parse", "HEAD"])
    short_sha = full_sha[:8] if len(full_sha) >= 8 and full_sha != "unknown" else full_sha
    return {
        "sha": short_sha,
        "branch": branch,
    }


def _action_type_label(action: argparse.Action) -> str:
    """Human-friendly label for an argparse action's value type."""
    if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
        return "flag"
    if isinstance(action, argparse._CountAction):
        return "count"
    if isinstance(action, argparse._AppendAction):
        inner = getattr(action.type, "__name__", None) or "str"
        return f"append[{inner}]"
    t = action.type
    if t is None:
        return "str"
    return getattr(t, "__name__", str(t))


def extract_argparse_flags(cls: type) -> list[dict[str, Any]]:
    """Return a sorted list of flag dicts for a Commander ``Command`` class.

    Instantiates the class (per the task spec) and falls back to the
    class-level ``parser`` attribute if instantiation raises. Positional
    arguments are included too - they show up with an empty ``name``
    rendered as the action's ``dest``.
    """
    parser: argparse.ArgumentParser | None = None
    try:
        instance = cls()
        parser = (
            getattr(instance, "parser", None) or getattr(instance, "get_parser", lambda: None)()
        )
    except Exception as exc:  # pragma: no cover - defensive
        LOG.warning("could not instantiate %s: %s", cls.__name__, exc)
    if parser is None:
        parser = getattr(cls, "parser", None)
    if parser is None:
        return []

    flags: list[dict[str, Any]] = []
    for action in parser._actions:
        if isinstance(action, argparse._HelpAction):
            continue
        name = action.option_strings[0] if action.option_strings else f"<{action.dest}>"
        required = bool(action.required) and (
            bool(action.option_strings) or action.nargs not in ("?", "*")
        )
        flags.append(
            {
                "name": name,
                "aliases": sorted(action.option_strings[1:]) if action.option_strings else [],
                "dest": action.dest,
                "required": required,
                "type": _action_type_label(action),
                "help": (action.help or "").strip(),
            }
        )
    flags.sort(key=lambda f: f["name"])
    return flags


def extract_group_subcommands(group_cls: type) -> list[dict[str, str]]:
    """Enumerate subcommands registered on a ``GroupCommand`` subclass."""
    try:
        instance = group_cls()
    except Exception as exc:
        LOG.warning("could not instantiate group %s: %s", group_cls.__name__, exc)
        return []

    subcommands = (
        getattr(instance, "_commands", None) or getattr(instance, "subcommands", None) or {}
    )
    descriptions = (
        getattr(instance, "_command_info", None)
        or getattr(instance, "subcommand_descriptions", None)
        or {}
    )

    rows: list[dict[str, str]] = []
    for name, sub in sorted(subcommands.items()):
        rows.append(
            {
                "name": name,
                "class": type(sub).__name__,
                "module": type(sub).__module__,
                "help": str(descriptions.get(name, "")).strip(),
            }
        )
    return rows


def extract_enforcements(constants_module: Any) -> list[dict[str, Any]]:
    """Filter the Commander enforcements list for PAM-relevant rows.

    Commander historically exposed ``_ENFORCEMENTS`` (list of tuples) and
    a derived ``ENFORCEMENTS`` dict. We try both so older Commander pins
    continue to work.
    """
    raw: Iterable[Any] | None = getattr(constants_module, "_ENFORCEMENTS", None)
    if raw is None:
        raw = getattr(constants_module, "ENFORCEMENTS", None)
    if raw is None:
        LOG.warning("constants module has no _ENFORCEMENTS/ENFORCEMENTS attribute")
        return []

    rows: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, tuple) or not entry:
            continue
        name = str(entry[0])
        if not (name.startswith("ALLOW_PAM") or name in _EXPLICIT_ENFORCEMENTS):
            continue
        rows.append(
            {
                "name": name,
                "id": entry[1] if len(entry) > 1 else None,
                "type": entry[2] if len(entry) > 2 else None,
                "category": entry[3] if len(entry) > 3 else None,
            }
        )
    rows.sort(key=lambda r: r["name"])
    return rows


_DETAILS_RE = re.compile(
    r"<details[^>]*>\s*<summary[^>]*>(?P<summary>.*?)</summary>(?P<body>.*?)</details>",
    re.DOTALL | re.IGNORECASE,
)
_JSON_FENCE_RE = re.compile(r"```json\s*(?P<json>.*?)```", re.DOTALL)


def _collect_pam_settings_keys(record: dict[str, Any], bucket: dict[str, set[str]]) -> None:
    settings = record.get("pam_settings")
    if not isinstance(settings, dict):
        return
    for sub in ("options", "port_forward", "connection"):
        node = settings.get(sub)
        if isinstance(node, dict):
            bucket.setdefault(sub, set()).update(k for k in node if not k.startswith("_"))


def parse_readme_shapes(readme_text: str) -> dict[str, dict[str, Any]]:
    """Collect top-level and ``pam_settings.*`` keys per resource type.

    Returns ``{resource_type: {"top_level_keys": [...], "pam_settings":
    {"options": [...], "port_forward": [...], "connection": [...]}}}``.
    Malformed sections are skipped with a warning, never raised.
    """
    try:
        _ensure_sync_text_within_limit(readme_text, label="Commander pam_import README")
    except ResourceLimitError as exc:
        LOG.warning("skipping README shape extraction: %s", exc)
        return {}

    shapes: dict[str, dict[str, Any]] = {}
    working: dict[str, dict[str, set[str]]] = {}

    for match in _DETAILS_RE.finditer(readme_text):
        summary = match.group("summary").strip()
        body = match.group("body")

        resource_hint: str | None = None
        for hint in _RESOURCE_TYPE_HINTS:
            if hint.lower() in summary.lower():
                resource_hint = hint
                break
        if resource_hint is None:
            continue

        json_match = _JSON_FENCE_RE.search(body)
        if not json_match:
            LOG.warning("no json fence for summary %r", summary)
            continue

        raw_json = json_match.group("json")
        cleaned = raw_json.replace("\t", "    ")
        cleaned = re.sub(r",\s*([}\]])", r"\1", cleaned)
        try:
            parsed = _json_loads_sync(cleaned, label=f"README JSON block {summary!r}")
        except (json.JSONDecodeError, ResourceLimitError) as exc:
            LOG.warning("could not parse json for summary %r: %s", summary, exc)
            continue

        if not isinstance(parsed, dict):
            LOG.warning("json for %r is not an object", summary)
            continue

        resource_type = str(parsed.get("type") or resource_hint)
        slot = working.setdefault(
            resource_type,
            {"top_level_keys": set(), "options": set(), "port_forward": set(), "connection": set()},
        )
        slot["top_level_keys"].update(k for k in parsed if not k.startswith("_"))
        sub_bucket: dict[str, set[str]] = {}
        _collect_pam_settings_keys(parsed, sub_bucket)
        for sub_name, sub_keys in sub_bucket.items():
            slot[sub_name].update(sub_keys)

    for resource_type, buckets in sorted(working.items()):
        shapes[resource_type] = {
            "top_level_keys": sorted(buckets["top_level_keys"]),
            "pam_settings": {
                "options": sorted(buckets["options"]),
                "port_forward": sorted(buckets["port_forward"]),
                "connection": sorted(buckets["connection"]),
            },
        }
    return shapes


def _import_commander(commander_path: Path) -> None:
    """Prepend the Commander checkout to ``sys.path`` so imports resolve."""
    commander_str = str(commander_path)
    if commander_str not in sys.path:
        sys.path.insert(0, commander_str)


def build_snapshot(commander_path: Path) -> tuple[dict[str, Any], list[str]]:
    """Return ``(snapshot, warnings)`` for the given Commander checkout."""
    warnings: list[str] = []

    def _warn(msg: str) -> None:
        LOG.warning(msg)
        warnings.append(msg)

    pin = extract_commander_pin(commander_path)

    groups: list[dict[str, Any]] = []
    commands: list[dict[str, Any]] = []
    enforcements: list[dict[str, Any]] = []
    record_types: dict[str, Any] = {}

    _import_commander(commander_path)

    for module_path, attr, label in _GROUPS:
        try:
            mod = importlib.import_module(module_path)
            cls = getattr(mod, attr)
        except Exception as exc:
            _warn(f"could not import group {module_path}.{attr}: {exc}")
            continue
        groups.append(
            {"group": label, "class": attr, "subcommands": extract_group_subcommands(cls)}
        )

    for module_path, attr, label in _COMMAND_CLASSES:
        try:
            mod = importlib.import_module(module_path)
            cls = getattr(mod, attr, None)
            if cls is None:
                _warn(f"command class not present in upstream: {module_path}.{attr}")
                continue
        except Exception as exc:
            _warn(f"could not import command {module_path}.{attr}: {exc}")
            continue
        commands.append(
            {
                "group_command": label,
                "class": attr,
                "module": module_path,
                "flags": extract_argparse_flags(cls),
            }
        )

    try:
        constants_mod = importlib.import_module("keepercommander.constants")
        enforcements = extract_enforcements(constants_mod)
    except Exception as exc:
        _warn(f"could not extract enforcements: {exc}")

    try:
        readme = _read_sync_text(
            commander_path / "keepercommander/commands/pam_import/README.md",
            label="Commander pam_import README",
        )
        record_types = parse_readme_shapes(readme)
    except Exception as exc:
        _warn(f"could not parse pam_import README: {exc}")

    import datetime as _dt

    snapshot: dict[str, Any] = {
        "commander_sha": pin["sha"],
        "commander_branch": pin["branch"],
        "generated_at": _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat(),
        "groups": sorted(groups, key=lambda g: g["group"]),
        "commands": sorted(commands, key=lambda c: c["group_command"]),
        "enforcements": enforcements,
        "record_types": record_types,
    }
    return snapshot, warnings
