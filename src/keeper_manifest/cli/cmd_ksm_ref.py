"""``keeper-manifest ksm-ref`` - credential reference automation.

Four subcommands close the full loop from "I have secrets in KSM" to "my
manifest uses refs, not values":

list
    List every KSM record visible to the current application, with the
    notation string to use in a manifest.  No credential values printed.

show UID
    Show all usable ref notations for a single record - copy-paste ready.

scan MANIFEST
    Scan a manifest and report every credential field with its current
    pattern (empty, generate, ksm_ref, env_ref, plain).  Proposes the
    exact YAML key to add.

inject MANIFEST --uid-ref MANIFEST_UID --ksm-uid KSM_RECORD_UID
    Rewrite a manifest file in-place, inserting ``password_ksm_ref:``
    (or ``value_ksm_ref:``) on the targeted entry and removing the
    superseded ``password`` / ``generate: true`` field.
    Supports multiple ``--uid-ref``/``--ksm-uid`` pairs and interactive
    matching mode (``--interactive``).

All subcommands are read-only except ``inject``.  Credential values are
NEVER printed to stdout or stderr.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import click
import yaml
from rich.console import Console

from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.credential_refs import (
    CredentialResolver,
    ManifestCredentialField,
    inject_ref_into_manifest,
    scan_manifest_credential_fields,
    score_title_match,
)
from keeper_manifest.core.path_guard import (
    FORBIDDEN_REPO_WRITE_FILENAMES,
    FORBIDDEN_REPO_WRITE_SEGMENTS,
    atomic_write_text,
    is_symlink_or_junction,
    normalize_path_name,
    reject_symlink_ancestors,
    validate_repo_write_target,
)
from keeper_manifest.core.resource_limits import (
    positive_int_env,
    read_yaml_file_limited,
)
from keeper_manifest.core.safe_text import safe_rich_text, safe_shell_command_hint


def _status_glyph(glyph: str, fallback: str) -> str:
    """Return *glyph* when stdout can encode it, otherwise ASCII *fallback*."""
    encoding = getattr(sys.stdout, "encoding", None) or "ascii"
    try:
        glyph.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return fallback
    return glyph


_DEFAULT_MAX_MANIFEST_BYTES = 20 * 1024 * 1024
_DEFAULT_MAX_MANIFEST_DEPTH = 64

_console = Console()
_err_console = Console(stderr=True)

EXIT_OK = 0
EXIT_GENERIC = 1


# ── Group ─────────────────────────────────────────────────────────────────────


@click.group("ksm-ref")
def ksm_ref_group() -> None:
    """Credential reference automation (Tier 2).

    Link manifest credential fields to KSM records so that plain-text
    passwords, SSH keys, and TOTP seeds never live in YAML or git history.

    Workflow::

        # 1. See what's in KSM
        keeper-manifest ksm-ref list

        # 2. Get copy-paste notations for a specific record
        keeper-manifest ksm-ref show AbCdEf1234567890123456

        # 3. Scan your manifest to see what needs linking
        keeper-manifest ksm-ref scan demo/01-pam-environment.yaml

        # 4. Inject refs (can repeat --uid-ref/--ksm-uid multiple times)
        keeper-manifest ksm-ref inject demo/01-pam-environment.yaml \\
          --uid-ref pamuser.linux-root --ksm-uid AbCdEf1234567890123456

        # 4b. Interactive mode - guide through each unlinked field
        keeper-manifest ksm-ref inject demo/01-pam-environment.yaml --interactive
    """


# ── list ──────────────────────────────────────────────────────────────────────


@ksm_ref_group.command("list")
@click.option(
    "--ksm-config",
    "ksm_config_path",
    default=None,
    envvar="KEEPER_MANIFEST_KSM_CONFIG",
    help="Path to KSM config file (overrides env-var discovery).",
)
@click.option(
    "--json", "emit_json", is_flag=True, default=False, help="Emit JSON instead of table."
)
def ksm_ref_list(ksm_config_path: str | None, emit_json: bool) -> None:
    """List all KSM records visible to the current application.

    No credential values are shown - only UIDs, titles, and field shapes.
    Use the notation column as the value for ``password_ksm_ref`` in a manifest.
    """
    resolver = CredentialResolver(ksm_config_path=ksm_config_path)
    try:
        records = resolver.list_records()
    except Exception as exc:  # noqa: BLE001
        km_output.emit_rich_segments(
            [("KSM list failed: ", "red"), (str(exc), None)],
            console=_err_console,
        )
        sys.exit(EXIT_GENERIC)

    if emit_json:
        import json  # noqa: PLC0415

        print(json.dumps(records, indent=2))  # noqa: T201
        sys.exit(EXIT_OK)

    if not records:
        _console.print("[yellow]No records visible to this KSM application.[/yellow]")
        sys.exit(EXIT_OK)

    table_rows = []
    for rec in records:
        field_names = ", ".join(
            f["type"] + (f"/{f['label']}" if f["label"] else "") for f in rec["fields"]
        )
        default_notation = rec["uid"]  # shorthand: just UID → resolves to password field
        table_rows.append((rec["uid_prefix"], rec["title"], field_names, default_notation))

    km_output.emit_rich_table(
        "KSM Records",
        ("UID (prefix)", "Title", "Fields", "Notation (password)"),
        table_rows,
        console=_console,
        show_header=True,
        header_style="bold cyan",
    )
    _console.print(
        "\nTip: copy the [green]Notation[/green] column value into "
        "[cyan]password_ksm_ref:[/cyan] in your manifest."
    )
    sys.exit(EXIT_OK)


# ── show ──────────────────────────────────────────────────────────────────────


@ksm_ref_group.command("show")
@click.argument("uid")
@click.option(
    "--ksm-config",
    "ksm_config_path",
    default=None,
    envvar="KEEPER_MANIFEST_KSM_CONFIG",
    help="Path to KSM config file.",
)
@click.option("--json", "emit_json", is_flag=True, default=False)
def ksm_ref_show(uid: str, ksm_config_path: str | None, emit_json: bool) -> None:
    """Show all copy-paste ref notations for a single KSM record.

    Example output::

        Record: DB Root Password (AbCdEf12...)
        ---------------------------------------
        password_ksm_ref: "AbCdEf1234567890123456"
        password_ksm_ref: "AbCdEf1234567890123456:password"
        password_ksm_ref: "AbCdEf1234567890123456:login"      <- for the username
        otp_ksm_ref:      "AbCdEf1234567890123456:oneTimeCode"
    """
    resolver = CredentialResolver(ksm_config_path=ksm_config_path)
    try:
        store = resolver._ksm_store()
        meta = store.describe(uid)
    except Exception as exc:  # noqa: BLE001
        km_output.emit_rich_segments(
            [("KSM lookup failed: ", "red"), (str(exc), None)],
            console=_err_console,
        )
        sys.exit(EXIT_GENERIC)

    fields_all = meta.get("fields", []) + meta.get("custom", [])

    rows = []
    for entry in fields_all:
        ftype = entry.get("type") or "text"
        label = entry.get("label") or ""
        notation = uid + ":" + ftype + ((":" + label) if label else "")
        # Determine which manifest key to suggest
        if ftype in ("password", "pincode", "secret"):
            suggest_key = "password_ksm_ref"
        elif ftype in ("oneTimeCode", "otp"):
            suggest_key = "otp_ksm_ref"
        else:
            suggest_key = "value_ksm_ref"
        rows.append(
            {
                "manifest_key": suggest_key,
                "notation": notation,
                "field_type": ftype,
                "label": label,
                "has_value": entry.get("has_value", False),
            }
        )

    if emit_json:
        import json  # noqa: PLC0415

        print(json.dumps({"uid": uid, "fields": rows}, indent=2))  # noqa: T201
        sys.exit(EXIT_OK)

    uid_prefix = uid[:8] + "..." if len(uid) > 8 else uid
    title = (meta.get("title_prefix") or uid_prefix).rstrip(".")

    _console.rule(f"[bold]Record: {safe_rich_text(title)} ({safe_rich_text(uid_prefix)})[/bold]")
    _console.print("\nCopy-paste into your manifest YAML:\n")

    # First row: shorthand (password only)
    km_output.emit_rich_segments(
        [
            ("  ", None),
            ("password_ksm_ref:", "cyan"),
            (" ", None),
            (f'"{uid}"', "green"),
            (f"    # shorthand {_status_glyph('→', '->')} resolves password field", "dim"),
        ],
        console=_console,
        redact_secrets=False,
    )

    for row in rows:
        segs: list[tuple[str, str | None]] = [
            ("  ", None),
            (f"{row['manifest_key']}:", "cyan"),
            (" ", None),
            (f'"{row["notation"]}"', "green"),
        ]
        if not row["has_value"]:
            segs.append(("  (field is empty)", "dim"))
        km_output.emit_rich_segments(segs, console=_console)

    _console.print()
    sys.exit(EXIT_OK)


# ── scan ──────────────────────────────────────────────────────────────────────


@ksm_ref_group.command("scan")
@click.argument("manifest", type=click.Path(exists=True))
@click.option("--json", "emit_json", is_flag=True, default=False)
@click.option(
    "--show-linked",
    is_flag=True,
    default=False,
    help="Also show fields already backed by a KSM / env ref.",
)
def ksm_ref_scan(manifest: str, emit_json: bool, show_linked: bool) -> None:
    """Scan a manifest and list all credential fields with their current pattern.

    Fields are categorised as:

    \b
      ksm_ref - already backed by a KSM record ref
      env_ref - backed by an env-var ref
      generate - uses generate: true (commit-safe, no ref needed)
      empty - no value set yet (candidate for a ref)
      plain - explicit plain-text value (security risk)

    Exits 2 when any plain-text credentials are found.
    """
    doc = _load_yaml(manifest)

    fields = scan_manifest_credential_fields(doc)

    if not show_linked:
        fields = [f for f in fields if f.current_pattern not in ("ksm_ref", "env_ref")]

    if emit_json:
        import json  # noqa: PLC0415

        data = [
            {
                "path": f.path,
                "uid_ref": f.uid_ref,
                "title": f.title,
                "pattern": f.current_pattern,
                "ref_key": f.ref_key,
                "current_ref": f.current_ref,
            }
            for f in fields
        ]
        print(json.dumps(data, indent=2))  # noqa: T201
        sys.exit(2 if any(f.current_pattern == "plain" for f in fields) else EXIT_OK)

    if not fields:
        km_output.emit_rich_segments(
            [
                (
                    f"{_status_glyph('✓', '[OK]')} All credential fields are already linked or commit-safe.",
                    "green",
                )
            ],
            console=_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_OK)

    _console.print()
    km_output.emit_rich_segments(
        [("Credential field scan: ", "bold"), (Path(manifest).name, None)],
        console=_console,
    )
    _console.print()

    plain_count = 0
    empty_count = 0
    for f in fields:
        icon, style = _pattern_style(f.current_pattern)
        if f.current_pattern == "plain":
            plain_count += 1
        elif f.current_pattern == "empty":
            empty_count += 1

        km_output.emit_rich_segments(
            [(f"  {icon} ", None), (f.current_pattern, style), ("  ", None), (f.path, None)],
            console=_console,
        )
        km_output.emit_rich_segments(
            [
                ("       uid_ref: ", None),
                (f.uid_ref, "cyan"),
                (f"  title: {f.title!r}", None),
            ],
            console=_console,
        )
        km_output.emit_rich_segments(
            [
                (f"       {_status_glyph('→', '->')} add ", None),
                (f.ref_key, "green"),
                (': "<KSM_RECORD_UID>"', None),
            ],
            console=_console,
        )
        if f.current_ref:
            km_output.emit_rich_segments(
                [("         current: ", None), (f.current_ref, None)],
                console=_console,
            )
        _console.print()

    if plain_count:
        km_output.emit_rich_segments(
            [
                (
                    f"{_status_glyph('⚠', '[!]')}  {plain_count} plain-text credential(s) found.",
                    "bold red",
                ),
                (" Use --ack-sealed when applying, then switch to KSM refs.", None),
            ],
            console=_console,
        )

    if empty_count:
        km_output.emit_rich_segments(
            [
                (f"{empty_count} empty credential field(s).", "yellow"),
                (" Run ", None),
                ("keeper-manifest ksm-ref inject", "cyan"),
                (" to link them.", None),
            ],
            console=_console,
        )

    next_cmd = safe_shell_command_hint(
        ["keeper-manifest", "ksm-ref", "inject", Path(manifest).name, "--interactive"],
        surface="plain",
        path_indices=frozenset({3}),
    )
    if next_cmd is not None:
        _console.print()
        km_output.emit_rich_segments(
            [("Next step: ", None), (next_cmd, "cyan")],
            console=_console,
            redact_secrets=False,
        )
    else:
        _console.print(
            "\nNext step: run [cyan]keeper-manifest ksm-ref inject[/cyan] manually "
            "with --interactive (filename omitted because it contains characters that "
            "cannot be quoted safely for a single-line shell command)."
        )

    sys.exit(2 if plain_count else EXIT_OK)


# ── inject ────────────────────────────────────────────────────────────────────


@ksm_ref_group.command("inject")
@click.argument("manifest", type=click.Path(exists=True))
@click.option(
    "--uid-ref",
    "uid_refs",
    multiple=True,
    help="Manifest uid_ref to target (repeatable, paired with --ksm-uid).",
)
@click.option(
    "--ksm-uid",
    "ksm_uids",
    multiple=True,
    help="KSM record UID to link (repeatable, paired with --uid-ref).",
)
@click.option(
    "--ksm-field",
    "ksm_fields",
    multiple=True,
    default=(),
    help=(
        "KSM field type for each --ksm-uid (default: password). "
        "Omit to accept the default for all pairs."
    ),
)
@click.option(
    "--interactive",
    "-i",
    is_flag=True,
    default=False,
    help=(
        "Interactively match each unlinked credential field to a KSM record. "
        "Lists KSM records and prompts for selection."
    ),
)
@click.option(
    "--ksm-config",
    "ksm_config_path",
    default=None,
    envvar="KEEPER_MANIFEST_KSM_CONFIG",
    help="Path to KSM config file.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Show what would be written without modifying the manifest.",
)
@click.option(
    "--output",
    "output_path",
    default=None,
    help="Write to a different file instead of overwriting the input manifest.",
)
@click.option(
    "--auto-match",
    is_flag=True,
    default=False,
    help=(
        "Suggest unique exact-title KSM records in a dry-run only. "
        "Write reviewed mappings with explicit --uid-ref/--ksm-uid pairs."
    ),
)
def ksm_ref_inject(
    manifest: str,
    uid_refs: tuple[str, ...],
    ksm_uids: tuple[str, ...],
    ksm_fields: tuple[str, ...],
    interactive: bool,
    ksm_config_path: str | None,
    dry_run: bool,
    output_path: str | None,
    auto_match: bool,
) -> None:
    """Inject KSM credential refs into a manifest.

    Replaces ``password`` / ``generate: true`` with the correct
    ``password_ksm_ref:`` (or ``value_ksm_ref:``) notation.

    \b
    Explicit mapping (non-interactive):
        keeper-manifest ksm-ref inject pam-env.yaml \\
          --uid-ref pamuser.linux-root  --ksm-uid AbCdEf1234567890123456 \\
          --uid-ref pamuser.pg-admin    --ksm-uid XyZaBc9876543210123456

    \b
    Interactive (guided):
        keeper-manifest ksm-ref inject pam-env.yaml --interactive

    \b
    Auto-match unique exact titles (review only; explicitly pin UIDs to write):
        keeper-manifest ksm-ref inject pam-env.yaml --auto-match --dry-run
    """
    if uid_refs and len(uid_refs) != len(ksm_uids):
        _err_console.print("[red]--uid-ref and --ksm-uid must be supplied in equal numbers.[/red]")
        sys.exit(EXIT_GENERIC)
    if ksm_fields and len(ksm_fields) != len(ksm_uids):
        _err_console.print(
            "[red]--ksm-field count must match --ksm-uid count (or omit entirely).[/red]"
        )
        sys.exit(EXIT_GENERIC)
    if auto_match and not dry_run:
        _err_console.print(
            "[red]--auto-match is dry-run only.[/red] Review the suggested UIDs, then "
            "write with explicit --uid-ref and --ksm-uid pairs."
        )
        sys.exit(EXIT_GENERIC)

    doc = _load_yaml(manifest)
    manifest_path = Path(manifest)

    # Build explicit mappings from CLI flags
    explicit_mappings: list[tuple[str, str, str]] = []  # (uid_ref, ksm_uid, field_type)
    for i, (uref, kuid) in enumerate(zip(uid_refs, ksm_uids)):
        ft = ksm_fields[i] if ksm_fields and i < len(ksm_fields) else "password"
        explicit_mappings.append((uref, kuid, ft))

    # Auto-match or interactive modes
    if auto_match or interactive:
        resolver = CredentialResolver(ksm_config_path=ksm_config_path)
        try:
            ksm_records = resolver.list_records()
        except Exception as exc:  # noqa: BLE001
            km_output.emit_rich_segments(
                [("KSM list failed: ", "red"), (str(exc), None)],
                console=_err_console,
            )
            sys.exit(EXIT_GENERIC)

        unlinked = [
            f
            for f in scan_manifest_credential_fields(doc)
            if f.current_pattern not in ("ksm_ref", "env_ref")
            and f.uid_ref not in {m[0] for m in explicit_mappings}
        ]

        if interactive:
            explicit_mappings.extend(_interactive_match(unlinked, ksm_records))
        elif auto_match:
            explicit_mappings.extend(_auto_match(unlinked, ksm_records))

    if not explicit_mappings:
        _console.print(
            "[yellow]No mappings to apply. "
            "Use --uid-ref/--ksm-uid, --interactive, or --auto-match.[/yellow]"
        )
        sys.exit(EXIT_OK)

    # Apply each mapping
    updated = doc
    applied: list[tuple[str, str]] = []
    for uid_ref_val, ksm_uid_val, field_type_val in explicit_mappings:
        notation = f"{ksm_uid_val}:{field_type_val}"
        # Determine ref key from field_type
        if field_type_val in ("otp", "oneTimeCode"):
            ref_key = "otp_ksm_ref"
        elif field_type_val.startswith("value"):
            ref_key = "value_ksm_ref"
        else:
            ref_key = "password_ksm_ref"

        updated = inject_ref_into_manifest(
            updated,
            uid_ref=uid_ref_val,
            ref_key=ref_key,
            notation=notation,
            field_type=field_type_val,
        )
        applied.append((uid_ref_val, notation))

    dest = Path(output_path) if output_path else manifest_path

    if dry_run:
        _console.print()
        km_output.emit_rich_segments(
            [("Dry-run - would update", "bold"), (" ", None), (str(dest), "cyan"), (":", None)],
            console=_console,
        )
        _console.print()
        for u_ref, note in applied:
            km_output.emit_rich_segments(
                [(f"  {u_ref} {_status_glyph('→', '->')} ", None), (note, "green")],
                console=_console,
            )
        _console.print("[dim]Manifest body omitted to avoid exposing unrelated secrets.[/dim]")
        sys.exit(EXIT_OK)

    out_yaml = yaml.dump(updated, default_flow_style=False, sort_keys=False, allow_unicode=True)
    try:
        raw_dest = os.fspath(dest)
        if not raw_dest or raw_dest.startswith("-"):
            raise ValueError(f"unsafe output path refused: {dest!r}")
        cwd = Path.cwd()
        cwd_abs = cwd.absolute()
        cwd_res = cwd.resolve()
        root_for_write: Path | None = None
        if not dest.is_absolute():
            validate_repo_write_target(dest, label="ksm-ref output")
            reject_symlink_ancestors(dest, cwd, label="ksm-ref output")
            root_for_write = cwd
        else:
            dest_abs = dest.absolute()
            resolved_dest = dest.resolve(strict=False)
            if dest_abs.is_relative_to(cwd_abs) or resolved_dest.is_relative_to(cwd_res):
                rel = (
                    dest_abs.relative_to(cwd_abs)
                    if dest_abs.is_relative_to(cwd_abs)
                    else resolved_dest.relative_to(cwd_res)
                )
                validate_repo_write_target(rel, label="ksm-ref output")
                reject_symlink_ancestors(dest, cwd, label="ksm-ref output")
                root_for_write = cwd
            else:
                for part in (*dest.parts, *resolved_dest.parts):
                    if normalize_path_name(part) in {
                        normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_SEGMENTS
                    }:
                        raise ValueError(
                            f"ksm-ref output targets forbidden directory {part!r}: {dest}"
                        )
                if normalize_path_name(dest.name) in {
                    normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_FILENAMES
                }:
                    raise ValueError(
                        f"ksm-ref output targets forbidden filename {dest.name!r}: {dest}"
                    )
        if is_symlink_or_junction(dest) or is_symlink_or_junction(dest.parent):
            raise ValueError(f"refusing to write symlink path: {dest}")
        atomic_write_text(dest, out_yaml, mode=0o600, root=root_for_write)
    except (OSError, ValueError) as exc:
        km_output.emit_rich_segments(
            [(f"Failed to write {dest}: ", "red"), (str(exc), None)],
            console=_err_console,
        )
        sys.exit(EXIT_GENERIC)
    _console.print()
    km_output.emit_rich_segments(
        [
            (f"{_status_glyph('✓', '[OK]')} Updated", "bold green"),
            (" ", None),
            (str(dest), "cyan"),
            (":", None),
        ],
        console=_console,
    )
    for u_ref, note in applied:
        km_output.emit_rich_segments(
            [(f"  {u_ref} → ", None), (note, "green")],
            console=_console,
        )
    verify_cmd = safe_shell_command_hint(
        ["keeper-manifest", "ksm-ref", "scan", dest],
        surface="plain",
        path_indices=frozenset({3}),
    )
    if verify_cmd is not None:
        _console.print()
        km_output.emit_rich_segments(
            [("Verify with: ", None), (verify_cmd, "cyan")],
            console=_console,
            redact_secrets=False,
        )
    else:
        _console.print(
            "\nVerify with: run [cyan]keeper-manifest ksm-ref scan[/cyan] manually "
            "on the updated manifest path."
        )
    sys.exit(EXIT_OK)


# ── Helpers ───────────────────────────────────────────────────────────────────


def _load_yaml(path: str) -> dict[str, Any]:
    try:
        max_bytes = positive_int_env(
            "KEEPER_MANIFEST_MAX_MANIFEST_BYTES", _DEFAULT_MAX_MANIFEST_BYTES
        )
        max_depth = positive_int_env("KEEPER_MANIFEST_MAX_PARSE_DEPTH", _DEFAULT_MAX_MANIFEST_DEPTH)
        doc = (
            read_yaml_file_limited(
                Path(path),
                max_bytes=max_bytes,
                max_depth=max_depth,
                label=path,
                byte_limit_name="KEEPER_MANIFEST_MAX_MANIFEST_BYTES",
                depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
            )
            or {}
        )
        if not isinstance(doc, dict):
            _err_console.print(
                f"[red]{safe_rich_text(path)}[/red]: manifest must be a YAML mapping"
            )
            sys.exit(EXIT_GENERIC)
        return doc
    except Exception as exc:  # noqa: BLE001
        km_output.emit_rich_segments(
            [(f"Failed to load {path}: ", "red"), (str(exc), None)],
            console=_err_console,
        )
        sys.exit(EXIT_GENERIC)


def _pattern_style(pattern: str) -> tuple[str, str]:
    return {
        "ksm_ref": (_status_glyph("🔐", "[KSM]"), "green"),
        "env_ref": (_status_glyph("🌿", "[ENV]"), "green"),
        "generate": (f"{_status_glyph('⚙️', '[GEN]')} ", "blue"),
        "empty": (f"{_status_glyph('○', '[--]')} ", "yellow"),
        "plain": (f"{_status_glyph('⚠', '[!]')} ", "red"),
    }.get(pattern, ("? ", "white"))


def _auto_match(
    unlinked: list[ManifestCredentialField],
    ksm_records: list[dict],
) -> list[tuple[str, str, str]]:
    mappings = []
    for field in unlinked:
        exact_by_uid = {
            rec["uid"]: rec
            for rec in ksm_records
            if rec.get("uid")
            and isinstance(rec.get("title"), str)
            and rec["title"].casefold() == field.title.casefold()
        }
        if len(exact_by_uid) == 1:
            best_rec = next(iter(exact_by_uid.values()))
            km_output.emit_rich_segments(
                [
                    ("Auto-match", "dim"),
                    (" ", None),
                    (field.uid_ref, "cyan"),
                    (f" {_status_glyph('→', '->')} ", None),
                    (f"{best_rec['uid'][:8]}... {best_rec['title']!r}", "green"),
                    (" (unique exact title; review only)", None),
                ],
                console=_console,
            )
            mappings.append((field.uid_ref, best_rec["uid"], "password"))
        else:
            km_output.emit_rich_segments(
                [
                    ("No unique exact-title match", "yellow"),
                    (" for ", None),
                    (field.uid_ref, "cyan"),
                    (f" (title: {field.title!r}, matches: {len(exact_by_uid)}) - skipped", None),
                ],
                console=_console,
            )
    return mappings


def _interactive_match(
    unlinked: list[ManifestCredentialField],
    ksm_records: list[dict],
) -> list[tuple[str, str, str]]:
    if not unlinked:
        km_output.emit_rich_segments(
            [(f"{_status_glyph('✓', '[OK]')} No unlinked fields to map.", "green")],
            console=_console,
            redact_secrets=False,
        )
        return []

    # Print available KSM records once
    _console.print("\n[bold]Available KSM records:[/bold]\n")
    for i, rec in enumerate(ksm_records, start=1):
        fnames = ", ".join(f["type"] for f in rec["fields"])
        km_output.emit_rich_segments(
            [(f"  [{i:>3}]  {rec['uid_prefix']}  {rec['title']!r}  [{fnames}]", None)],
            console=_console,
        )

    _console.print()
    mappings: list[tuple[str, str, str]] = []

    for f in unlinked:
        _console.print(
            f"[bold]Field:[/bold] [cyan]{safe_rich_text(f.uid_ref)}[/cyan]  "
            f"({safe_rich_text(repr(f.title))})  "
            f"[dim]pattern: {safe_rich_text(f.current_pattern)}[/dim]"
        )
        _console.print(
            f"  Manifest key: [green]{safe_rich_text(f.ref_key)}[/green]  Press [bold]Enter[/bold] to skip."
        )

        # Suggest best auto-match
        suggestions = sorted(
            ksm_records,
            key=lambda r: score_title_match(f.title, r["title"]),
            reverse=True,
        )[:3]
        if suggestions and score_title_match(f.title, suggestions[0]["title"]) > 0.3:
            for j, s in enumerate(suggestions, start=1):
                score = score_title_match(f.title, s["title"])
                km_output.emit_rich_segments(
                    [
                        (f"  Suggestion {j}:", "dim"),
                        (f" [{score:.0%}]  {s['uid_prefix']}  {s['title']!r}", None),
                    ],
                    console=_console,
                )

        raw = click.prompt(
            "  Enter KSM record number or UID (Enter to skip)", default="", show_default=False
        )
        raw = raw.strip()
        if not raw:
            _console.print("  [dim]Skipped.[/dim]\n")
            continue

        # Resolve number or UID
        selected_uid = None
        if raw.isdigit():
            idx = int(raw) - 1
            if 0 <= idx < len(ksm_records):
                selected_uid = ksm_records[idx]["uid"]
            else:
                _console.print("  [red]Index out of range, skipping.[/red]\n")
                continue
        else:
            selected_uid = raw

        field_type = click.prompt("  Field type", default="password", show_default=True)
        field_type_clean = field_type.strip() or "password"
        mappings.append((f.uid_ref, selected_uid, field_type_clean))
        km_output.emit_rich_segments(
            [
                (f"  {_status_glyph('✓', '[OK]')} Mapped", "green"),
                (
                    f' {_status_glyph("→", "->")} {f.ref_key}: "{selected_uid}:{field_type_clean}"',
                    None,
                ),
            ],
            console=_console,
            redact_secrets=False,
        )
        _console.print()

    return mappings
