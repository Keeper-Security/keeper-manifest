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
    keeper-manifest apply ./ksm-migration/vault-import.yaml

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
from rich.table import Table

_console = Console()
_err_console = Console(stderr=True)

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

        click.echo(format_sarif(candidates))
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

        click.echo(scrub_migration_text(json.dumps(scrub_migration_payload(data), indent=2)))
        sys.exit(2 if any(c.severity == "CRITICAL" for c in candidates) else EXIT_OK)

    if not candidates:
        _console.print("[green]✓ No credentials found.[/green]")
        sys.exit(EXIT_OK)

    by_file = group_by_file(candidates)
    critical = sum(1 for c in candidates if c.severity == "CRITICAL")
    high = sum(1 for c in candidates if c.severity == "HIGH")

    _console.print(f"\n[bold]Credential scan:[/bold] {path}\n")

    for file_path, file_candidates in sorted(by_file.items()):
        _console.rule(f"[cyan]{file_path.name}[/cyan] ({len(file_candidates)} credential(s))")
        for c in file_candidates:
            sev_color = "red" if c.severity == "CRITICAL" else "yellow"
            _console.print(
                f"  Line {c.line_number:>4}: [{sev_color}]{c.severity}[/{sev_color}]  "
                f"[cyan]{c.key_name}[/cyan] = [dim]{c.value_preview}[/dim]  "
                f"[dim]({c.pattern_type})[/dim]"
            )
            _console.print(f"           → uid_ref: [green]{c.suggested_uid_ref}[/green]")
        _console.print()

    _console.print(
        f"[bold]Summary:[/bold] {len(candidates)} credential(s) in {len(by_file)} file(s) - "
        f"[red]{critical} CRITICAL[/red]  [yellow]{high} HIGH[/yellow]"
    )
    _console.print(
        "\nNext step: [cyan]keeper-manifest migrate plan[/cyan] "
        f"[dim]{path}[/dim] --output ./ksm-migration/"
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
        _err_console.print(f"[red]Migration plan failed:[/red] {scrub_migration_text(str(exc))}")
        sys.exit(EXIT_GENERIC)

    if not candidates:
        _console.print("[green]✓ No credentials found - nothing to migrate.[/green]")
        sys.exit(EXIT_OK)

    try:
        plan = build_plan(candidates, source_root, app_name=app_name, vault_folder=vault_folder)
    except (ValueError, ManifestError) as exc:
        _err_console.print(f"[red]Migration plan failed:[/red] {scrub_migration_text(str(exc))}")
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
        click.echo(
            scrub_migration_text(json.dumps(scrub_migration_payload(data), indent=2))
        )  # codeql[py/clear-text-logging-sensitive-data]
        sys.exit(EXIT_OK)

    try:
        reject_symlink_path(raw_out, check_children=True)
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
        _err_console.print(
            f"[red]Migration plan publication failed:[/red] {scrub_migration_text(str(exc))}"
        )
        sys.exit(EXIT_GENERIC)

    out = raw_out.resolve()

    _console.print(f"\n[bold green]✓ Migration plan written to:[/bold green] [cyan]{out}[/cyan]\n")
    _console.print(
        f"  [bold]{plan.total_credentials}[/bold] credential(s) across "
        f"[bold]{len(plan.file_plans)}[/bold] file(s)"
    )
    _console.print(f"  [bold]{plan.unique_keys}[/bold] unique KSM records to create")
    _console.print()

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("File")
    table.add_column("Type")
    table.add_column("Credentials")
    table.add_column("Manual steps")
    for fp in plan.file_plans:
        table.add_row(
            fp.source_file.name,
            fp.file_type,
            str(len(fp.line_rewrites)),
            str(len(fp.manual_steps)),
        )
    _console.print(table)

    _console.print("\n[bold]Next steps:[/bold]")
    _console.print(f"  1. Review [cyan]{out / 'vault-import.yaml'}[/cyan]")
    _console.print(f"  2. [cyan]keeper-manifest apply {out / 'vault-import.yaml'}[/cyan]")
    if (out / "vault-folders.yaml").exists():
        _console.print(
            f"  2b. [cyan]keeper-manifest apply {out / 'vault-folders.yaml'}[/cyan]"
            f"  [dim](optional: create folder, see MIGRATION-GUIDE.md)[/dim]"
        )
    _console.print(
        f"  3. [cyan]keeper-manifest migrate apply {out}/ --uid-map {out / 'uid-map.yaml'}[/cyan]"
    )
    _console.print(f"  4. See [cyan]{out / 'MIGRATION-GUIDE.md'}[/cyan] for the full walkthrough")

    sys.exit(EXIT_OK)


# ── apply ─────────────────────────────────────────────────────────────────────


@migrate_group.command("apply")
@click.argument("plan_dir", default="./ksm-migration", type=click.Path())
@click.option(
    "--uid-map",
    "uid_map_path",
    default=None,
    type=click.Path(),
    help="YAML file mapping uid_ref → actual KSM UID (the uid-map.yaml emitted by `migrate plan`).",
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
    from keeper_manifest.migrate.rewriter import apply_plan, load_uid_map  # noqa: PLC0415

    raw_plan_dir = Path(plan_dir)
    try:
        reject_symlink_path(raw_plan_dir)
    except ValueError as exc:
        _err_console.print(f"[red]Rewrite plan rejected:[/red] {scrub_migration_text(str(exc))}")
        sys.exit(EXIT_GENERIC)

    if from_keeper_ss_path is not None:
        from keeper_manifest.migrate.from_keeper_ss import (  # noqa: PLC0415
            build_scanner_bridge_manifest,
            load_keeper_ss_findings,
        )
        from keeper_manifest.migrate.plan import build_plan, save_plan  # noqa: PLC0415

        try:
            source_root = project_root.expanduser().resolve()
            candidates, bridge_meta = load_keeper_ss_findings(
                from_keeper_ss_path,
                source_root=source_root,
                require_liveness_verified=require_liveness_verified,
            )
            if not candidates:
                _console.print("[green]✓ No credentials found in Keeper SS report.[/green]")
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
            _err_console.print(
                f"[red]Migration plan publication failed:[/red] {scrub_migration_text(str(exc))}"
            )
            sys.exit(EXIT_GENERIC)
        if mode == "env":
            mode = "keeper-uri"
    elif not raw_plan_dir.exists():
        _err_console.print(f"[red]Plan directory not found:[/red] {scrub_migration_text(plan_dir)}")
        sys.exit(EXIT_GENERIC)

    resolved_plan_dir = raw_plan_dir.resolve()

    uid_map: dict[str, str] = {}
    if uid_map_path:
        try:
            uid_map = load_uid_map(Path(uid_map_path))
        except ValueError as exc:
            _err_console.print(f"[red]Invalid uid-map:[/red] {scrub_migration_text(str(exc))}")
            sys.exit(EXIT_GENERIC)
        if not uid_map:
            _console.print(
                f"[yellow]⚠  uid-map at {scrub_migration_text(uid_map_path)} is empty or has only template values.[/yellow]\n"
                "Fill in actual KSM UIDs obtained from: keeper-manifest ksm-ref list"
            )

    if dry_run:
        _console.print(
            "[bold yellow]DRY-RUN mode[/bold yellow] - no files will be modified.\n"
            "Add [cyan]--no-dry-run[/cyan] to apply changes.\n"
        )

    try:
        changes = apply_plan(
            resolved_plan_dir,
            project_root=project_root,
            uid_map=uid_map,
            mode=mode,
            dry_run=dry_run,
            backup=not backup,
            allow_unverified_plan=allow_unverified_plan,
        )
    except FileNotFoundError as exc:
        _err_console.print(f"[red]Plan not found:[/red] {scrub_migration_text(str(exc))}")
        sys.exit(EXIT_GENERIC)
    except ValueError as exc:
        _err_console.print(f"[red]Rewrite plan rejected:[/red] {scrub_migration_text(str(exc))}")
        sys.exit(EXIT_GENERIC)
    except OSError as exc:
        _err_console.print(
            f"[red]Rewrite apply failed (recovery status):[/red] {scrub_migration_text(str(exc))}"
        )
        sys.exit(EXIT_GENERIC)

    for line in changes:
        safe_line = scrub_migration_text(line)
        color = "green" if "[DONE]" in safe_line else "yellow" if "[DRY" in safe_line else "dim"
        _console.print(f"[{color}]{safe_line}[/{color}]")

    if not dry_run:
        _console.print(
            "\n[bold green]✓ Rewrites applied.[/bold green] "
            "Original files backed up as [dim]<file>.ksm-backup[/dim]"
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
    from keeper_manifest.migrate.scanner import scan_path  # noqa: PLC0415
    from keeper_manifest.migrate.sdk_snippets import inject_sdk  # noqa: PLC0415

    # Collect env vars from migration plan or rescan
    env_vars: list[str] = []
    if plan_dir:
        plan_file = Path(plan_dir) / "rewrite-plan.json"
        if plan_file.is_file():
            plan_data = json.loads(plan_file.read_text(encoding="utf-8"))
            env_vars = list(plan_data.get("env_var_map", {}).values())
    if not env_vars:
        candidates = scan_path(Path(path), allow_wide_scan=allow_wide_scan)
        env_vars = list({c.suggested_env_var for c in candidates})

    if not env_vars:
        _console.print(
            "[yellow]No KSM-managed env vars detected - "
            "run migrate scan first, or pass --plan.[/yellow]"
        )
        sys.exit(EXIT_OK)

    target = Path(output_dir) if output_dir else Path(path)
    written = inject_sdk(target, language, env_vars, ksm_config_path=ksm_config)

    _console.print("\n[bold green]✓ SDK bootstrap written:[/bold green]")
    for p in written:
        _console.print(f"  [cyan]{p}[/cyan]")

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
