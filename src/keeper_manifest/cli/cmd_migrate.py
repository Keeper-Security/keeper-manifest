"""``keeper-manifest migrate`` - automated credential migration to KSM.

Scans any codebase for hardcoded credentials and migrates them to
Keeper Secrets Manager without manual work.

Subcommands:

  scan        Detect credential patterns in any file or directory.
  plan        Generate vault manifest + per-file rewrite plans.
  apply       Rewrite source files using the generated plan.
  inject-sdk  Write KSM SDK bootstrap files into a project.
  from-aws    Import AWS SSM / Secrets Manager entries.
  from-vault  Import HashiCorp Vault KV entries.
  from-1password
              Import a 1Password .1pux export.
  from-azure  Import Azure Key Vault secrets.
  from-gcp    Import GCP Secret Manager secrets.
  from-kubernetes
              Import Kubernetes Secret manifests.
  from-env    Import .env files directly.

Complete workflow::

    # 1. Scan your project
    keeper-manifest migrate scan ./myproject/

    # 2. Generate migration plan
    keeper-manifest migrate plan ./myproject/ --output ./ksm-migration/ --app-name my-app

    # 3. Create KSM records (review vault-import.yaml first!)
    keeper-manifest --provider commander apply ./ksm-migration/vault-import.yaml

    # 4. Fill in UIDs (or auto-lookup):
    keeper-manifest migrate apply ./ksm-migration/ --uid-map ./ksm-migration/uid-map.yaml

    # 5. Inject KSM SDK bootstrap into your codebase
    keeper-manifest migrate inject-sdk ./myproject/ --language python
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console

from keeper_manifest.core.boundaries import output as km_output

_console = Console()
_err_console = Console(stderr=True)


def _status_glyph(glyph: str, fallback: str) -> str:
    """Return *glyph* when stdout can encode it, otherwise ASCII *fallback*."""
    encoding = getattr(sys.stdout, "encoding", None) or "ascii"
    try:
        glyph.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return fallback
    return glyph


EXIT_OK = 0
EXIT_GENERIC = 1


# ── Group ─────────────────────────────────────────────────────────────────────


@click.group("migrate")
def migrate_group() -> None:
    """Migrate hardcoded secrets to KSM (zero manual work).

    Supports scanning code/config plus importing from AWS, Vault, 1Password,
    Azure, GCP, Kubernetes Secret manifests, and .env files.
    """


# ── scan ──────────────────────────────────────────────────────────────────────


@migrate_group.command("scan")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--min-confidence",
    default=0.6,
    show_default=True,
    type=float,
    help="Minimum confidence score (0-1) to include a finding.",
)
@click.option(
    "--type",
    "file_type_filter",
    default=None,
    help="Only scan files of this type (dotenv, shell, python, yaml, docker, github, k8s, terraform).",
)
@click.option("--json", "emit_json", is_flag=True, default=False, help="Emit JSON.")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["text", "json", "sarif"]),
    default="text",
    show_default=True,
    help="Output format.",
)
@click.option(
    "--ignore",
    "ignore_extra",
    multiple=True,
    help="Extra glob patterns to ignore (repeatable).",
)
@click.option(
    "--allow-wide-scan",
    is_flag=True,
    default=False,
    help="Allow scanning the filesystem root or home directory.",
)
def migrate_scan(
    path: str,
    min_confidence: float,
    file_type_filter: str | None,
    emit_json: bool,
    output_format: str,
    ignore_extra: tuple[str, ...],
    allow_wide_scan: bool,
) -> None:
    """Scan a file or directory for hardcoded credentials.

    Detects passwords, API keys, tokens, private keys, and other secrets
    across all common file types.  No values are stored or transmitted.

    \b
    Examples:
        keeper-manifest migrate scan ./myproject/
        keeper-manifest migrate scan .env --min-confidence 0.8
        keeper-manifest migrate scan . --type python --json
        keeper-manifest migrate scan . --format sarif
    """
    from keeper_manifest.migrate.scanner import (  # noqa: PLC0415
        DEFAULT_IGNORE_PATTERNS,
        SCANNER_VERSION,
        group_by_file,
        scan_path,
    )

    ignore = DEFAULT_IGNORE_PATTERNS + tuple(ignore_extra)
    candidates = scan_path(
        Path(path),
        ignore_patterns=ignore,
        min_confidence=min_confidence,
        allow_wide_scan=allow_wide_scan,
    )

    if file_type_filter:
        candidates = [c for c in candidates if c.file_type == file_type_filter]

    if output_format == "sarif":
        from keeper_manifest.migrate.sarif import format_sarif  # noqa: PLC0415

        km_output.emit_terminal_raw(format_sarif(candidates))
        sys.exit(2 if any(c.severity == "CRITICAL" for c in candidates) else EXIT_OK)

    if emit_json or output_format == "json":
        findings = [
            {
                "file": str(c.file),
                "line": c.line_number,
                "col": c.col,
                "key": c.key_name,
                "preview": c.value_preview,
                "confidence": round(c.confidence, 2),
                "pattern": c.pattern_type,
                "file_type": c.file_type,
                "severity": c.severity,
                "remediation": c.remediation,
                "suggested_uid_ref": c.suggested_uid_ref,
                "suggested_env_var": c.suggested_env_var,
            }
            for c in candidates
        ]
        summary = {
            "total": len(candidates),
            "critical": sum(1 for c in candidates if c.severity == "CRITICAL"),
            "high": sum(1 for c in candidates if c.severity == "HIGH"),
            "medium": sum(1 for c in candidates if c.severity == "MEDIUM"),
            "low": sum(1 for c in candidates if c.severity == "LOW"),
            "files_affected": len({c.file for c in candidates}),
            "scanner_version": SCANNER_VERSION,
        }
        data = {"findings": findings, "summary": summary}
        from keeper_manifest.migrate.output import (  # noqa: PLC0415
            scrub_migration_payload,
            scrub_migration_text,
        )

        km_output.emit_terminal_raw(
            scrub_migration_text(json.dumps(scrub_migration_payload(data), indent=2))
        )  # codeql[py/clear-text-logging-sensitive-data]
        sys.exit(2 if any(c.severity == "CRITICAL" for c in candidates) else EXIT_OK)

    if not candidates:
        km_output.emit_rich_segments(
            [(f"{_status_glyph('✓', '[OK]')} No credentials found.", "green")],
            console=_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_OK)

    by_file = group_by_file(candidates)
    critical = sum(1 for c in candidates if c.severity == "CRITICAL")
    high = sum(1 for c in candidates if c.severity == "HIGH")

    from keeper_manifest.core.safe_text import (  # noqa: PLC0415
        safe_rich_text,
        safe_shell_command_hint,
    )

    _console.print()
    km_output.emit_rich_segments(
        [("Credential scan: ", "bold"), (str(path), None)],
        console=_console,
        redact_secrets=False,
    )
    _console.print()

    for file_path, file_candidates in sorted(by_file.items()):
        _console.rule(
            f"[cyan]{safe_rich_text(file_path.name)}[/cyan] ({len(file_candidates)} credential(s))"
        )
        for c in file_candidates:
            sev_color = "red" if c.severity == "CRITICAL" else "yellow"
            km_output.emit_rich_segments(
                [
                    (f"  Line {c.line_number:>4}: ", None),
                    (str(c.severity), sev_color),
                    ("  ", None),
                    (str(c.key_name), "cyan"),
                    (" = ", None),
                    (str(c.value_preview), "dim"),
                    (f"  ({c.pattern_type})", "dim"),
                ],
                console=_console,
                redact_secrets=False,
            )
            km_output.emit_rich_segments(
                [("           → uid_ref: ", None), (str(c.suggested_uid_ref), "green")],
                console=_console,
                redact_secrets=False,
            )
        _console.print()

    km_output.emit_rich_segments(
        [
            ("Summary: ", "bold"),
            (f"{len(candidates)} credential(s) in {len(by_file)} file(s) - ", None),
            (f"{critical} CRITICAL", "red"),
            ("  ", None),
            (f"{high} HIGH", "yellow"),
        ],
        console=_console,
        redact_secrets=False,
    )
    next_cmd = safe_shell_command_hint(
        ["keeper-manifest", "migrate", "plan", path, "--output", "./ksm-migration/"],
        surface="plain",
        path_indices=frozenset({3}),
    )
    if next_cmd is not None:
        _console.print()
        km_output.emit_rich_segments(
            [("Next step: ", None), (next_cmd, "cyan")],
            console=_console,
            soft_wrap=True,
            redact_secrets=False,
        )
    else:
        _console.print(
            "\nNext step: run [cyan]keeper-manifest migrate plan[/cyan] manually "
            "with the scanned path (omitted because it contains characters that "
            "cannot be quoted safely for a single-line shell command)."
        )

    sys.exit(2 if critical else EXIT_OK)


# ── plan ──────────────────────────────────────────────────────────────────────


@migrate_group.command("plan")
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option(
    "--output",
    "-o",
    "output_dir",
    default="./ksm-migration",
    show_default=True,
    help="Directory to write the migration artifacts.",
)
@click.option(
    "--app-name",
    default="my-app",
    show_default=True,
    help="Short app name used in vault record titles.",
)
@click.option(
    "--vault-folder",
    default="ksm-migrated",
    show_default=True,
    help="Vault folder uid_ref for all generated records.",
)
@click.option(
    "--min-confidence",
    default=0.6,
    show_default=True,
    type=float,
)
@click.option(
    "--ignore",
    "ignore_extra",
    multiple=True,
    help="Extra glob patterns to ignore.",
)
@click.option(
    "--allow-wide-scan",
    is_flag=True,
    default=False,
    help="Allow scanning the filesystem root or home directory.",
)
@click.option(
    "--from-keeper-ss",
    "from_keeper_ss_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help=(
        "Ingest findings from Keeper Secrets Scanner (`ss scan --output sarif|json`) "
        "instead of running the built-in scanner."
    ),
)
@click.option(
    "--require-liveness-verified",
    is_flag=True,
    default=False,
    help="When using --from-keeper-ss, only include findings verified live by `ss`.",
)
@click.option("--json", "emit_json", is_flag=True, default=False)
def migrate_plan(
    path: str,
    output_dir: str,
    app_name: str,
    vault_folder: str,
    min_confidence: float,
    ignore_extra: tuple[str, ...],
    allow_wide_scan: bool,
    from_keeper_ss_path: Path | None,
    require_liveness_verified: bool,
    emit_json: bool,
) -> None:
    """Generate a complete migration plan from a codebase scan or Keeper Secrets Scanner (`ss`).

    Writes to OUTPUT_DIR:
      vault-import.yaml - apply this to create KSM records
      rewrite-plan.json - machine-readable plan
      uid-map.yaml - starts with PASTE_UID_HERE; fill in after apply
      MIGRATION-GUIDE.md - step-by-step walkthrough
      ksm-env.sh - shell env injector
      ksm_init.py - Python SDK bootstrap

    \b
    Example:
        keeper-manifest migrate plan ./myproject/ --output ./ksm-migration/ --app-name acme
        keeper-manifest migrate plan ./myproject/ --from-keeper-ss findings.sarif --output ./ksm-migration/
    """
    from keeper_manifest.core.errors import ManifestError  # noqa: PLC0415
    from keeper_manifest.migrate.output import (  # noqa: PLC0415
        reject_symlink_path,
        scrub_migration_payload,
        scrub_migration_text,
    )
    from keeper_manifest.migrate.plan import build_plan, save_plan  # noqa: PLC0415
    from keeper_manifest.migrate.scanner import DEFAULT_IGNORE_PATTERNS, scan_path  # noqa: PLC0415

    source_root = Path(path).resolve()
    bridge_manifest: dict[str, object] | None = None
    try:
        if from_keeper_ss_path is not None:
            from keeper_manifest.migrate.from_keeper_ss import (  # noqa: PLC0415
                build_scanner_bridge_manifest,
                load_keeper_ss_findings,
            )

            candidates, bridge_meta = load_keeper_ss_findings(
                from_keeper_ss_path,
                source_root=source_root,
                require_liveness_verified=require_liveness_verified,
                min_confidence=min_confidence if min_confidence != 0.6 else 0.0,
            )
            bridge_manifest = build_scanner_bridge_manifest(
                bridge_meta,
                name=f"{app_name}-keeper-ss-bridge",
                findings_file=str(from_keeper_ss_path),
                require_liveness_verified=require_liveness_verified,
            )
        else:
            ignore = DEFAULT_IGNORE_PATTERNS + tuple(ignore_extra)
            candidates = scan_path(
                source_root,
                ignore_patterns=ignore,
                min_confidence=min_confidence,
                allow_wide_scan=allow_wide_scan,
            )
    except (ValueError, ManifestError, OSError) as exc:
        km_output.emit_rich_segments(
            [("Migration plan failed: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    if not candidates:
        km_output.emit_rich_segments(
            [(f"{_status_glyph('✓', '[OK]')} No credentials found - nothing to migrate.", "green")],
            console=_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_OK)

    try:
        plan = build_plan(candidates, source_root, app_name=app_name, vault_folder=vault_folder)
    except (ValueError, ManifestError) as exc:
        km_output.emit_rich_segments(
            [("Migration plan failed: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    raw_out = Path(output_dir)

    if emit_json:
        data: dict[str, object] = {
            "total_credentials": plan.total_credentials,
            "unique_keys": plan.unique_keys,
            "critical_count": plan.critical_count,
            "file_count": len(plan.file_plans),
            "vault_manifest": plan.vault_manifest,
            "uid_map": plan.uid_map,
        }
        if bridge_manifest is not None:
            data["bridge_manifest"] = bridge_manifest
        km_output.emit_terminal_raw(
            scrub_migration_text(json.dumps(scrub_migration_payload(data), indent=2))
        )  # codeql[py/clear-text-logging-sensitive-data]
        sys.exit(EXIT_OK)

    try:
        from keeper_manifest.core.path_guard import (  # noqa: PLC0415
            FORBIDDEN_REPO_WRITE_SEGMENTS,
            normalize_path_name,
        )

        reject_symlink_path(raw_out, check_children=True)
        norm_forbidden_segs = frozenset(
            normalize_path_name(s) for s in FORBIDDEN_REPO_WRITE_SEGMENTS
        )
        for part in raw_out.parts:
            if normalize_path_name(part) in norm_forbidden_segs:
                raise ValueError(
                    f"migration plan output directory targets forbidden segment {part!r}: {raw_out}"
                )
        save_plan(
            plan,
            raw_out,
            extra_manifests=(
                {"secret-scanner-bridge.yaml": bridge_manifest}
                if bridge_manifest is not None
                else None
            ),
            converter="from-keeper-ss" if bridge_manifest is not None else "migrate-plan",
        )
    except (ValueError, ManifestError, OSError) as exc:
        km_output.emit_rich_segments(
            [
                ("Migration plan publication failed: ", "red"),
                (scrub_migration_text(str(exc)), None),
            ],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    out = raw_out.resolve()
    from keeper_manifest.migrate.rewriter import load_rewrite_plan_sha256  # noqa: PLC0415

    plan_sha256 = load_rewrite_plan_sha256(out)

    from keeper_manifest.core.safe_text import (  # noqa: PLC0415
        safe_shell_command_hint,
    )

    _console.print()
    km_output.emit_rich_segments(
        [
            (f"{_status_glyph('✓', '[OK]')} Migration plan written to: ", "bold green"),
            (str(out), "cyan"),
        ],
        console=_console,
        redact_secrets=False,
    )
    _console.print()
    km_output.emit_rich_segments(
        [("  plan_sha256: ", None), (plan_sha256, "bold")],
        console=_console,
        redact_secrets=False,
    )
    km_output.emit_rich_segments(
        [
            ("  ", None),
            (str(plan.total_credentials), "bold"),
            (" credential(s) across ", None),
            (str(len(plan.file_plans)), "bold"),
            (" file(s)", None),
        ],
        console=_console,
        redact_secrets=False,
    )
    km_output.emit_rich_segments(
        [
            ("  ", None),
            (str(plan.unique_keys), "bold"),
            (" unique KSM records to create", None),
        ],
        console=_console,
        redact_secrets=False,
    )
    _console.print()

    km_output.emit_rich_table(
        None,
        ("File", "Type", "Credentials", "Manual steps"),
        [
            (
                fp.source_file.name,
                fp.file_type,
                str(len(fp.line_rewrites)),
                str(len(fp.manual_steps)),
            )
            for fp in plan.file_plans
        ],
        console=_console,
        show_header=True,
        header_style="bold cyan",
    )

    _console.print("\n[bold]Next steps:[/bold]")
    km_output.emit_rich_segments(
        [("  1. Review ", None), (str(out / "vault-import.yaml"), "cyan")],
        console=_console,
        redact_secrets=False,
    )
    step2 = safe_shell_command_hint(
        ["keeper-manifest", "apply", out / "vault-import.yaml"],
        surface="plain",
        path_indices=frozenset({2}),
    )
    if step2 is not None:
        km_output.emit_rich_segments(
            [("  2. ", None), (step2, "cyan")],
            console=_console,
            soft_wrap=True,
            redact_secrets=False,
        )
    else:
        _console.print(
            "  2. Run [cyan]keeper-manifest --provider commander apply[/cyan] on the generated vault-import.yaml"
        )
    if (out / "vault-folders.yaml").exists():
        step2b = safe_shell_command_hint(
            ["keeper-manifest", "apply", out / "vault-folders.yaml"],
            surface="plain",
            path_indices=frozenset({2}),
        )
        if step2b is not None:
            km_output.emit_rich_segments(
                [
                    ("  2b. ", None),
                    (step2b, "cyan"),
                    ("  (optional: create folder, see MIGRATION-GUIDE.md)", "dim"),
                ],
                console=_console,
                soft_wrap=True,
                redact_secrets=False,
            )
        else:
            _console.print(
                "  2b. Run [cyan]keeper-manifest --provider commander apply[/cyan] on the generated vault-folders.yaml"
                "  [dim](optional: create folder, see MIGRATION-GUIDE.md)[/dim]"
            )
    step3 = safe_shell_command_hint(
        [
            "keeper-manifest",
            "migrate",
            "apply",
            f"{str(out).rstrip('/')}/",
            "--uid-map",
            out / "uid-map.yaml",
            "--expected-plan-sha256",
            plan_sha256,
        ],
        surface="plain",
        path_indices=frozenset({3, 5}),
    )
    if step3 is not None:
        km_output.emit_rich_segments(
            [("  3. ", None), (step3, "cyan")],
            console=_console,
            soft_wrap=True,
            redact_secrets=False,
        )
    else:
        _console.print(
            "  3. Run [cyan]keeper-manifest migrate apply[/cyan] on the output directory "
            "with its generated uid-map.yaml"
        )
    km_output.emit_rich_segments(
        [
            ("  4. See ", None),
            (str(out / "MIGRATION-GUIDE.md"), "cyan"),
            (" for the full walkthrough", None),
        ],
        console=_console,
        redact_secrets=False,
    )

    sys.exit(EXIT_OK)


# ── apply ─────────────────────────────────────────────────────────────────────


@migrate_group.command("apply")
@click.argument("plan_dir", default="./ksm-migration", type=click.Path())
@click.option(
    "--uid-map",
    "uid_map_path",
    default=None,
    type=click.Path(),
    help="YAML file mapping uid_ref -> actual KSM UID (the uid-map.yaml emitted by `migrate plan`).",
)
@click.option(
    "--mode",
    type=click.Choice(["env", "notation", "keeper-uri"]),
    default="env",
    show_default=True,
    help=(
        "env: replace values with env-var references (safe, no KSM access needed). "
        "notation: replace with KSM uid notation strings (requires uid-map). "
        "keeper-uri: rewrite config values directly to keeper://<uid>/field/password URIs."
    ),
)
@click.option(
    "--from-keeper-ss",
    "from_keeper_ss_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help=(
        "One-step pipeline from Keeper Secrets Scanner (`ss scan --output sarif|json`): "
        "generates declarative KSM/Vault YAML in PLAN_DIR and rewrites app configs to `keeper://`."
    ),
)
@click.option(
    "--app-name",
    default="my-app",
    show_default=True,
    help="Short app name used when generating manifests with --from-keeper-ss.",
)
@click.option(
    "--require-liveness-verified",
    is_flag=True,
    default=False,
    help="When using --from-keeper-ss, only include findings verified live by `ss`.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=True,
    help="Preview changes without modifying files (default: True - use --no-dry-run to apply).",
)
@click.option(
    "--no-dry-run",
    "dry_run",
    flag_value=False,
    help="Actually rewrite the source files (creates .ksm-backup copies first).",
)
@click.option(
    "--no-backup",
    "backup",
    is_flag=True,
    default=False,
    help="Skip creating .ksm-backup files (not recommended).",
)
@click.option(
    "--project-root",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("."),
    show_default=True,
    help="Trusted project root; rewrite-plan source paths must remain beneath it.",
)
@click.option(
    "--allow-unverified-plan",
    is_flag=True,
    default=False,
    help="Allow applying legacy rewrite-plan.json files that lack SHA-256 source/line digests.",
)
@click.option(
    "--expected-plan-sha256",
    default=None,
    help=(
        "Canonical 64-hex SHA-256 digest of rewrite-plan.json (printed by `migrate plan` "
        "and `migrate apply` dry-run). Required for non-interactive --no-dry-run."
    ),
)
def migrate_apply(
    plan_dir: str,
    uid_map_path: str | None,
    mode: str,
    from_keeper_ss_path: Path | None,
    app_name: str,
    require_liveness_verified: bool,
    dry_run: bool,
    backup: bool,
    project_root: Path,
    allow_unverified_plan: bool = False,
    expected_plan_sha256: str | None = None,
) -> None:
    """Apply a migration plan - rewrite source files to use KSM.

    \b
    Default mode (--mode env): replaces credential values with env-var
    references. No KSM access required. Your app reads from environment;
    inject from KSM with: keeper-manifest run -- your-command

    \b
    Notation mode (--mode notation / --mode keeper-uri): replaces with
    `keeper://` notation strings.

    \b
    SAFETY: --dry-run is ON by default. Add --no-dry-run to actually write.

    \b
    Examples:
        # Preview what would change:
        keeper-manifest migrate apply ./ksm-migration/

        # Apply (creates .ksm-backup files):
        keeper-manifest migrate apply ./ksm-migration/ --no-dry-run

        # One-step pipeline from Keeper Secrets Scanner (`ss scan --output sarif`):
        keeper-manifest migrate apply ./ksm-migration/ \\
          --from-keeper-ss findings.sarif --project-root ./ --no-dry-run
    """
    from keeper_manifest.core.errors import ManifestError  # noqa: PLC0415
    from keeper_manifest.migrate.output import (  # noqa: PLC0415
        reject_symlink_path,
        scrub_migration_text,
    )
    from keeper_manifest.migrate.rewriter import (  # noqa: PLC0415
        apply_plan,
        load_rewrite_plan_sha256,
        load_uid_map,
    )

    raw_plan_dir = Path(plan_dir)
    try:
        reject_symlink_path(raw_plan_dir)
    except ValueError as exc:
        km_output.emit_rich_segments(
            [("Rewrite plan rejected: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    if from_keeper_ss_path is not None:
        from keeper_manifest.migrate.from_keeper_ss import (  # noqa: PLC0415
            build_scanner_bridge_manifest,
            load_keeper_ss_findings,
        )
        from keeper_manifest.migrate.plan import build_plan, save_plan  # noqa: PLC0415

        try:
            reject_symlink_path(from_keeper_ss_path)
            source_root = project_root.expanduser().resolve()
            candidates, bridge_meta = load_keeper_ss_findings(
                from_keeper_ss_path,
                source_root=source_root,
                require_liveness_verified=require_liveness_verified,
            )
            if not candidates:
                km_output.emit_rich_segments(
                    [
                        (
                            f"{_status_glyph('✓', '[OK]')} No credentials found in Keeper SS report.",
                            "green",
                        )
                    ],
                    console=_console,
                    redact_secrets=False,
                )
                sys.exit(EXIT_OK)
            plan = build_plan(candidates, source_root, app_name=app_name)
            bridge_manifest = build_scanner_bridge_manifest(
                bridge_meta,
                name=f"{app_name}-keeper-ss-bridge",
                findings_file=str(from_keeper_ss_path),
                require_liveness_verified=require_liveness_verified,
            )
            save_plan(
                plan,
                raw_plan_dir,
                extra_manifests={"secret-scanner-bridge.yaml": bridge_manifest},
                converter="from-keeper-ss",
            )
        except (ValueError, ManifestError, OSError) as exc:
            km_output.emit_rich_segments(
                [
                    ("Migration plan publication failed: ", "red"),
                    (scrub_migration_text(str(exc)), None),
                ],
                console=_err_console,
                redact_secrets=False,
            )
            sys.exit(EXIT_GENERIC)
        if mode == "env":
            mode = "keeper-uri"
    elif not raw_plan_dir.exists():
        km_output.emit_rich_segments(
            [("Plan directory not found: ", "red"), (scrub_migration_text(plan_dir), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    resolved_plan_dir = raw_plan_dir.resolve()

    try:
        plan_sha256 = load_rewrite_plan_sha256(resolved_plan_dir)
    except FileNotFoundError as exc:
        km_output.emit_rich_segments(
            [("Plan not found: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)
    except ValueError as exc:
        km_output.emit_rich_segments(
            [("Rewrite plan rejected: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    uid_map: dict[str, str] | None = None
    if uid_map_path:
        try:
            uid_map_file = Path(uid_map_path)
            reject_symlink_path(uid_map_file)
            if mode in {"notation", "keeper-uri"} and not uid_map_file.is_file():
                raise ValueError(f"uid-map file not found for {mode} mode: {uid_map_path}")
            uid_map = load_uid_map(uid_map_file)
        except ValueError as exc:
            km_output.emit_rich_segments(
                [("Invalid uid-map: ", "red"), (scrub_migration_text(str(exc)), None)],
                console=_err_console,
                redact_secrets=False,
            )
            sys.exit(EXIT_GENERIC)
        if not uid_map:
            if mode in {"notation", "keeper-uri"}:
                km_output.emit_rich_segments(
                    [
                        (f"Incomplete uid-map for {mode} mode: ", "red"),
                        (
                            f"{scrub_migration_text(uid_map_path)} is empty or contains only template values. "
                            "Fill in actual KSM UIDs obtained from: keeper-manifest ksm-ref list",
                            None,
                        ),
                    ],
                    console=_err_console,
                    redact_secrets=False,
                )
                sys.exit(EXIT_GENERIC)
            km_output.emit_rich_segments(
                [
                    (
                        f"{_status_glyph('!', '[!]')} uid-map at {scrub_migration_text(uid_map_path)} is empty or has only template values.",
                        "yellow",
                    ),
                ],
                console=_console,
                redact_secrets=False,
            )
            _console.print("Fill in actual KSM UIDs obtained from: keeper-manifest ksm-ref list")
    elif mode == "notation":
        _err_console.print(
            "[red]Incomplete uid-map for notation mode:[/red] "
            "--uid-map is required and must map every referenced uid_ref to a concrete KSM UID."
        )
        sys.exit(EXIT_GENERIC)

    effective_expected_sha = expected_plan_sha256
    if dry_run:
        km_output.emit_rich_segments(
            [
                ("DRY-RUN mode", "bold yellow"),
                (" - no files will be modified.", None),
            ],
            console=_console,
            redact_secrets=False,
        )
        km_output.emit_rich_segments(
            [("plan_sha256: ", None), (plan_sha256, "bold")],
            console=_console,
            redact_secrets=False,
        )
        km_output.emit_rich_segments(
            [
                ("Add ", None),
                (f"--no-dry-run --expected-plan-sha256 {plan_sha256}", "cyan"),
                (" to apply changes.", None),
            ],
            console=_console,
            redact_secrets=False,
        )
        _console.print()
    elif effective_expected_sha is None:
        if from_keeper_ss_path is not None:
            effective_expected_sha = plan_sha256
        elif sys.stdin.isatty():
            km_output.emit_rich_segments(
                [("plan_sha256: ", None), (plan_sha256, "bold")],
                console=_console,
                redact_secrets=False,
            )
            if not click.confirm(
                f"Apply rewrite plan {plan_sha256} under {project_root}?",
                default=False,
            ):
                _err_console.print("[red]Aborted:[/red] rewrite plan was not approved.")
                sys.exit(EXIT_GENERIC)
            effective_expected_sha = plan_sha256
        else:
            _err_console.print(
                "[red]Approval digest required:[/red] non-interactive --no-dry-run requires "
                "--expected-plan-sha256 <64-hex> (printed by `migrate plan` or `migrate apply` "
                "dry-run)."
            )
            sys.exit(EXIT_GENERIC)

    try:
        changes = apply_plan(
            resolved_plan_dir,
            project_root=project_root,
            uid_map=uid_map,
            mode=mode,
            dry_run=dry_run,
            backup=not backup,
            allow_unverified_plan=allow_unverified_plan,
            expected_plan_sha256=effective_expected_sha,
        )
    except FileNotFoundError as exc:
        km_output.emit_rich_segments(
            [("Plan not found: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)
    except ValueError as exc:
        km_output.emit_rich_segments(
            [("Rewrite plan rejected: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)
    except OSError as exc:
        km_output.emit_rich_segments(
            [
                ("Rewrite apply failed (recovery status): ", "red"),
                (scrub_migration_text(str(exc)), None),
            ],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    for line in changes:
        safe_line = scrub_migration_text(line)
        color = "green" if "[DONE]" in safe_line else "yellow" if "[DRY" in safe_line else "dim"
        km_output.emit_rich_line(safe_line, style=color, console=_console, redact_secrets=False)

    if not dry_run:
        _console.print()
        km_output.emit_rich_segments(
            [
                (f"{_status_glyph('✓', '[OK]')} Rewrites applied.", "bold green"),
                (" Original files backed up as ", None),
                ("<file>.ksm-backup", "dim"),
            ],
            console=_console,
            redact_secrets=False,
        )
        _console.print(
            "Run your app via: [cyan]keeper-manifest run -- <your-command>[/cyan] "
            "to inject KSM credentials."
        )
    sys.exit(EXIT_OK)


# ── inject-sdk ────────────────────────────────────────────────────────────────


@migrate_group.command("inject-sdk")
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--language",
    "-l",
    default="python",
    show_default=True,
    type=click.Choice(
        [
            "python",
            "node",
            "javascript",
            "typescript",
            "java",
            "go",
            "shell",
            "ruby",
            "dotnet",
            "csharp",
        ],
        case_sensitive=False,
    ),
    help="Target language / runtime.",
)
@click.option(
    "--output",
    "-o",
    "output_dir",
    default=None,
    help="Write SDK files here instead of alongside the source.",
)
@click.option(
    "--ksm-config",
    default="ksm-config.json",
    show_default=True,
    help="Path to the KSM client config JSON (embedded in generated boilerplate).",
)
@click.option(
    "--plan",
    "plan_dir",
    default=None,
    type=click.Path(exists=True),
    help="Path to a migration plan directory (reads env var names from rewrite-plan.json).",
)
@click.option(
    "--allow-wide-scan",
    is_flag=True,
    default=False,
    help="Allow scanning the filesystem root or home directory.",
)
def migrate_inject_sdk(
    path: str,
    language: str,
    output_dir: str | None,
    ksm_config: str,
    plan_dir: str | None,
    allow_wide_scan: bool,
) -> None:
    """Inject KSM SDK bootstrap files into a project.

    Writes language-specific boilerplate that checks for KSM-managed
    environment variables at startup and guides the developer on how
    to inject them.

    \b
    Examples:
        # Inject Python SDK bootstrap into a project:
        keeper-manifest migrate inject-sdk ./myproject/ --language python

        # Node.js:
        keeper-manifest migrate inject-sdk ./myproject/ --language node

        # Use a migration plan to auto-detect which env vars to include:
        keeper-manifest migrate inject-sdk ./myproject/ \\
          --language python --plan ./ksm-migration/
    """
    from keeper_manifest.core.resource_limits import (  # noqa: PLC0415
        json_loads_limited,
        read_text_limited,
    )
    from keeper_manifest.migrate.output import (  # noqa: PLC0415
        reject_symlink_path,
        scrub_migration_text,
    )
    from keeper_manifest.migrate.scanner import scan_path  # noqa: PLC0415
    from keeper_manifest.migrate.sdk_snippets import inject_sdk  # noqa: PLC0415

    source_path = Path(path)
    target = Path(output_dir) if output_dir else source_path
    try:
        reject_symlink_path(source_path)
        reject_symlink_path(target)
        if plan_dir:
            reject_symlink_path(Path(plan_dir))
    except ValueError as exc:
        km_output.emit_rich_segments(
            [("inject-sdk rejected: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    # Collect env vars from migration plan or rescan
    env_vars: list[str] = []
    if plan_dir:
        from keeper_manifest.core.path_guard import is_symlink_or_junction  # noqa: PLC0415

        plan_file = Path(plan_dir) / "rewrite-plan.json"
        if plan_file.exists() or is_symlink_or_junction(plan_file):
            try:
                reject_symlink_path(plan_file)
                raw_plan = read_text_limited(
                    plan_file,
                    max_bytes=5 * 1024 * 1024,
                    label="rewrite plan",
                    limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
                )
                plan_data = json_loads_limited(
                    raw_plan,
                    max_bytes=5 * 1024 * 1024,
                    max_depth=64,
                    label="rewrite plan",
                    byte_limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
                    depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
                )
                if not isinstance(plan_data, dict):
                    raise ValueError("rewrite plan root must be a JSON object")
                env_var_map = plan_data.get("env_var_map", {})
                if not isinstance(env_var_map, dict):
                    raise ValueError("rewrite plan env_var_map must be a JSON object")
                env_vars = list(env_var_map.values())
            except (ValueError, OSError) as exc:
                km_output.emit_rich_segments(
                    [("inject-sdk failed: ", "red"), (scrub_migration_text(str(exc)), None)],
                    console=_err_console,
                    redact_secrets=False,
                )
                sys.exit(EXIT_GENERIC)
    if not env_vars:
        candidates = scan_path(source_path, allow_wide_scan=allow_wide_scan)
        env_vars = list({c.suggested_env_var for c in candidates})

    if not env_vars:
        _console.print(
            "[yellow]No KSM-managed env vars detected - "
            "run migrate scan first, or pass --plan.[/yellow]"
        )
        sys.exit(EXIT_OK)

    try:
        written = inject_sdk(target, language, env_vars, ksm_config_path=ksm_config)
    except (ValueError, OSError) as exc:
        km_output.emit_rich_segments(
            [("inject-sdk failed: ", "red"), (scrub_migration_text(str(exc)), None)],
            console=_err_console,
            redact_secrets=False,
        )
        sys.exit(EXIT_GENERIC)

    _console.print()
    km_output.emit_rich_segments(
        [(f"{_status_glyph('✓', '[OK]')} SDK bootstrap written:", "bold green")],
        console=_console,
        redact_secrets=False,
    )
    for p in written:
        km_output.emit_rich_segments(
            [("  ", None), (str(p), "cyan")],
            console=_console,
            redact_secrets=False,
        )

    _console.print(
        "\nAdd the generated file to your project and import it at the top of your entry point."
    )
    _console.print("Then run your app via: [cyan]keeper-manifest run -- <your-command>[/cyan]")
    sys.exit(EXIT_OK)


from keeper_manifest.migrate.from_1password import from_1password_cmd  # noqa: E402
from keeper_manifest.migrate.from_aws import from_aws_cmd  # noqa: E402
from keeper_manifest.migrate.from_azure import from_azure_cmd  # noqa: E402
from keeper_manifest.migrate.from_cyberark import from_cyberark_cmd  # noqa: E402
from keeper_manifest.migrate.from_env import from_env_cmd  # noqa: E402
from keeper_manifest.migrate.from_gcp import from_gcp_cmd  # noqa: E402
from keeper_manifest.migrate.from_keeper_ss import from_keeper_ss_cmd  # noqa: E402
from keeper_manifest.migrate.from_kubernetes import from_kubernetes_cmd  # noqa: E402
from keeper_manifest.migrate.from_vault import from_vault_cmd  # noqa: E402

migrate_group.add_command(from_aws_cmd, name="from-aws")
migrate_group.add_command(from_vault_cmd, name="from-vault")
migrate_group.add_command(from_1password_cmd, name="from-1password")
migrate_group.add_command(from_azure_cmd, name="from-azure")
migrate_group.add_command(from_gcp_cmd, name="from-gcp")
migrate_group.add_command(from_kubernetes_cmd, name="from-kubernetes")
migrate_group.add_command(from_env_cmd, name="from-env")
migrate_group.add_command(from_keeper_ss_cmd, name="from-keeper-ss")
migrate_group.add_command(from_cyberark_cmd, name="from-cyberark")
migrate_group.add_command(from_cyberark_cmd, name="cyberark")
