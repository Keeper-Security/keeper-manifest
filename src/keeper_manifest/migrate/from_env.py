"""Direct .env file import bridge for keeper-manifest migrate.

Converts .env file KEY=VALUE lines into a vault-import.yaml manifest
without scanning (every explicit value is imported).
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import click
import yaml

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries.output import emit_err, emit_terminal
from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.path_guard import is_symlink_or_junction
from keeper_manifest.core.resource_limits import ResourceLimitError
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.migrate.output import (
    publish_migration_bundle,
    reject_symlink_path,
    scrub_migration_text,
)

_PASTE_UID = "PASTE_UID_HERE"
_COMMENT_RE = re.compile(r"^\s*#")
_BLANK_RE = re.compile(r"^\s*$")
_PLACEHOLDER_RE = re.compile(
    r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$|^<.*>$|^CHANGE_ME$|^TODO$|^FIXME$",
    re.I,
)


_MAX_ENV_FILES = 1000
_MAX_ENV_FILE_BYTES = 10 * 1024 * 1024


@dataclass(frozen=True)
class EnvEntry:
    source: str
    key: str
    value: str


@dataclass(frozen=True)
class EnvDiscoverySummary:
    selected: int
    processed: int
    skipped: int
    failed: int


def _parse_env_values(text: str) -> list[tuple[str, str]]:
    """Parse dotenv assignments without executing or interpolating anything.

    Single/double quoted values may span lines. Quoting is removed only as
    one matching pair; recognized escapes match dotenv quoting conventions.
    Malformed or unsupported syntax fails the whole inventory before output.
    """
    assignments: list[tuple[str, str]] = []
    index = 0
    key_pattern = re.compile(r"(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*")
    while index < len(text):
        while index < len(text) and text[index].isspace():
            index += 1
        if index == len(text):
            break
        if text[index] == "#":
            end = text.find("\n", index)
            index = len(text) if end < 0 else end + 1
            continue
        match = key_pattern.match(text, index)
        if match is None:
            raise ValueError("unsupported .env assignment syntax (no values retained)")
        key = match.group(1)
        index = match.end()
        value_parts: list[str] = []
        if index < len(text) and text[index] in {"'", '"'}:
            quote = text[index]
            index += 1
            escapes = (
                {
                    "n": "\n",
                    "r": "\r",
                    "t": "\t",
                    "b": "\b",
                    "f": "\f",
                    "v": "\v",
                    "a": "\a",
                    '"': '"',
                    "\\": "\\",
                }
                if quote == '"'
                else {"'": "'", "\\": "\\"}
            )
            while index < len(text) and text[index] != quote:
                if text[index] == "\\" and index + 1 < len(text) and text[index + 1] in escapes:
                    value_parts.append(escapes[text[index + 1]])
                    index += 2
                else:
                    value_parts.append(text[index])
                    index += 1
            if index >= len(text):
                raise ValueError("unterminated .env quoted value (no values retained)")
            index += 1
            while index < len(text) and text[index] in " \t\r":
                index += 1
            if index < len(text) and text[index] not in "#\n":
                raise ValueError("unsupported .env syntax after closing quote (no values retained)")
            if index < len(text) and text[index] == "#":
                end = text.find("\n", index)
                index = len(text) if end < 0 else end
            value = "".join(value_parts)
        else:
            end = text.find("\n", index)
            end = len(text) if end < 0 else end
            raw = text[index:end].rstrip("\r")
            # Unquoted comments start after whitespace; '#' inside a token is literal.
            value = re.split(r"[ \t]+#", raw, maxsplit=1)[0].rstrip(" \t")
            index = end
        if not _PLACEHOLDER_RE.match(value):
            assignments.append((key, value))
    return assignments


def discover_env_entries_with_summary(
    path: Path, *, allow_partial: bool = False
) -> tuple[list[EnvEntry], EnvDiscoverySummary]:
    """Read .env files from path with explicit fail-closed or partial-summary accounting."""
    files: list[Path] = []
    if is_symlink_or_junction(path):
        return [], EnvDiscoverySummary(selected=0, processed=0, skipped=0, failed=0)
    root_dir = path if path.is_dir() else path.parent
    try:
        pinned_root = km_fs.WorkspaceRoot(root_dir, label="migrate from-env root")
    except (OSError, ValueError):
        if not allow_partial:
            raise ValueError("cannot read .env input safely: root directory rejected") from None
        return [], EnvDiscoverySummary(selected=0, processed=0, skipped=0, failed=0)
    with pinned_root:
        if path.is_file():
            files = [path]
        else:
            for root, dirs, names in os.walk(path, followlinks=False):
                dirs[:] = [name for name in dirs if not is_symlink_or_junction(Path(root) / name)]
                for name in names:
                    if (
                        name == ".env"
                        or fnmatch.fnmatch(name, ".env.*")
                        or fnmatch.fnmatch(name, "*.env")
                    ):
                        candidate = Path(root) / name
                        if not is_symlink_or_junction(candidate):
                            files.append(candidate)
            files.sort()

        total_selected = len(files)
        processed = 0
        skipped = 0
        failed = 0
        if total_selected > _MAX_ENV_FILES:
            if not allow_partial:
                raise ValueError(
                    f"cannot read .env input safely: {total_selected} files exceed {_MAX_ENV_FILES}-file cap"
                )
            skipped += total_selected - _MAX_ENV_FILES
            files = files[:_MAX_ENV_FILES]

        entries: list[EnvEntry] = []
        for file_path in files:
            if is_symlink_or_junction(file_path):
                skipped += 1
                continue
            try:
                rel_path = file_path.relative_to(root_dir)
            except ValueError:
                if not allow_partial:
                    raise ValueError(
                        "cannot read .env input safely: path escapes scan root"
                    ) from None
                skipped += 1
                continue
            try:
                text = km_fs.read_text(
                    pinned_root,
                    rel_path,
                    max_bytes=_MAX_ENV_FILE_BYTES,
                    label=str(file_path),
                    limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
                )
            except ResourceLimitError as exc:
                # ResourceLimitError wraps both size-cap violations and unreadable descriptors.
                if not allow_partial:
                    raise ValueError(
                        "cannot read .env input safely: encoding or input limit rejected"
                    ) from None
                if "exceed" in str(exc).lower():
                    skipped += 1
                else:
                    failed += 1
                continue
            except (OSError, ValueError, UnicodeError):
                if not allow_partial:
                    raise ValueError(
                        "cannot read .env input safely: encoding or input limit rejected"
                    ) from None
                failed += 1
                continue

            try:
                parsed_pairs = _parse_env_values(text)
            except ValueError:
                if not allow_partial:
                    raise
                failed += 1
                continue

            entries.extend(
                EnvEntry(source=str(file_path), key=key, value=value) for key, value in parsed_pairs
            )
            processed += 1

    return entries, EnvDiscoverySummary(
        selected=total_selected,
        processed=processed,
        skipped=skipped,
        failed=failed,
    )


def discover_env_entries(path: Path) -> list[EnvEntry]:
    """Read .env files from path. Skip comments, blanks, and placeholders."""
    entries, _summary = discover_env_entries_with_summary(path, allow_partial=False)
    return entries


def write_env_migration(
    entries: list[EnvEntry], output_dir: Path, *, allow_plaintext: bool = False
) -> None:
    """Write vault manifest, UID map template, guide, and receipt."""
    if not allow_plaintext:
        raise ValueError(
            "refusing to write plaintext migration artifacts; rerun with "
            "--allow-plaintext-output after reviewing the destination"
        )
    reject_symlink_path(output_dir, check_children=True)
    manifest = _build_manifest(entries)
    validate_manifest(manifest)
    records = manifest["records"]
    uid_map = {record["uid_ref"]: _PASTE_UID for record in records}
    artifacts = {
        "vault-import.yaml": (
            "# Generated by keeper-manifest migrate from-env\n"
            + yaml.safe_dump(manifest, sort_keys=False)
        ),
        "uid-map.yaml": (
            "# Fill in the UIDs after applying vault-import.yaml\n"
            + yaml.safe_dump(uid_map, sort_keys=False)
        ),
        "MIGRATION-GUIDE.md": _guide(len(entries)),
    }
    publish_migration_bundle(
        output_dir,
        artifacts,
        converter="from-env",
        record_count=len(records),
        requires_plaintext_consent=True,
        allow_plaintext=allow_plaintext,
    )


def _resolve_env_uid_refs(entries: list[EnvEntry]) -> list[str]:
    raw_bases = [
        f"ksm.env.{re.sub(r'[^a-z0-9_.-]+', '-', e.key.lower().replace('_', '-')).strip('-') or 'var'}"
        for e in entries
    ]
    base_counts = Counter(raw_bases)
    resolved: list[str] = []
    for entry, base in zip(entries, raw_bases, strict=True):
        if base_counts[base] == 1 and len(base) <= 128:
            resolved.append(base)
            continue
        suffix = hashlib.sha256((entry.source + "\0" + entry.key).encode("utf-8")).hexdigest()[:12]
        max_prefix_len = 128 - 1 - len(suffix)
        prefix = base[:max_prefix_len].rstrip("._:-") or "ksm.env"
        resolved.append(f"{prefix}.{suffix}")
    return resolved


def _build_manifest(entries: list[EnvEntry]) -> dict[str, Any]:
    records = []
    deduped = list({(entry.source, entry.key): entry for entry in entries}.values())
    uid_refs = _resolve_env_uid_refs(deduped)
    for entry, uid_ref in zip(deduped, uid_refs, strict=True):
        records.append(
            {
                "uid_ref": uid_ref,
                "title": entry.key,
                "type": "login",
                "fields": [
                    {"type": "login", "value": [entry.key]},
                    {"type": "password", "value": [entry.value]},
                ],
                "custom": [
                    {"type": "text", "label": "source", "value": [entry.source]},
                    {"type": "text", "label": "original_key", "value": [entry.key]},
                ],
            }
        )
    return {
        "schema": "keeper-vault.v1",
        "records": records,
    }


def _guide(count: int) -> str:
    return f"""# .env Migration Guide

{count} environment variable(s) imported from .env files.

## Steps

1. Review `vault-import.yaml` -- each KEY becomes one KSM record.
2. `keeper-manifest --provider commander apply vault-import.yaml` -- creates the records.
3. Fill in `uid-map.yaml` with the UIDs printed by apply.
4. `keeper-manifest migrate apply . --uid-map uid-map.yaml` -- rewrites your .env files.
5. Add `*.env` to `.gitignore` or remove values from your .env files.
"""


@click.command("from-env")
@click.argument("path", type=click.Path(exists=True))
@click.option("--output", "-o", "output_dir", default="./ksm-migration", show_default=True)
@click.option(
    "--allow-plaintext-output", is_flag=True, help="Allow writing value-bearing artifacts."
)
@click.option("--dry-run", is_flag=True, default=False)
@click.option(
    "--allow-partial",
    is_flag=True,
    default=False,
    help="Skip oversized or unreadable/malformed .env files and report counts.",
)
def from_env_cmd(
    path: str,
    output_dir: str,
    allow_plaintext_output: bool,
    dry_run: bool,
    allow_partial: bool = False,
) -> None:
    """Import .env file(s) directly into a KSM vault manifest."""
    try:
        entries, summary = discover_env_entries_with_summary(
            Path(path), allow_partial=allow_partial
        )
    except ValueError as exc:
        raise click.ClickException(scrub_migration_text(str(exc))) from None
    if allow_partial:
        emit_err(
            f"Discovery summary: selected={summary.selected} processed={summary.processed} "
            f"skipped={summary.skipped} failed={summary.failed}"
        )
    if not entries:
        emit_err("No .env entries found.")
        return
    emit_err(f"Found {len(entries)} .env entries from {path!r}")
    if dry_run:
        for entry in entries:
            emit_terminal(f"  {entry.key} ({entry.source})")
        return
    out = Path(output_dir)
    try:
        write_env_migration(entries, out, allow_plaintext=allow_plaintext_output)
    except (ValueError, ManifestError, OSError) as exc:
        raise click.ClickException(scrub_migration_text(str(exc))) from exc
    emit_err(f"Migration artifacts written to {out}")
