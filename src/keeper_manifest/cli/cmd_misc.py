"""Miscellaneous CLI commands for keeper-manifest."""

# ruff: noqa: F403,F405
from __future__ import annotations

import importlib
import json
import os
import re
import sys
from importlib import metadata
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from keeper_manifest.cli.main import *  # noqa: F403

cli_main = importlib.import_module("keeper_manifest.cli.main")


@click.command("doctor")
def doctor() -> None:
    """Check Python, keepercommander, package versions, and common env vars."""
    console = Console()
    table = Table(show_header=True, header_style="bold")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Notes")

    critical_ok = True

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info < (3, 11):  # noqa: UP036
        critical_ok = False
        table.add_row("Python version", "✗ fail", f"need >=3.11; got {py_ver}")
    else:
        table.add_row("Python version", "✓ ok", py_ver)

    from keeper_manifest.core.capabilities import family_lane_counts  # noqa: PLC0415
    from keeper_manifest.providers import commander_version  # noqa: PLC0415

    cap_profile = commander_version.build_commander_capability_profile(provider="commander")
    pkg_missing = cap_profile.version_tuple == (0, 0, 0)
    if not pkg_missing:
        try:
            metadata.version("keepercommander")
        except metadata.PackageNotFoundError:
            pkg_missing = True

    if pkg_missing:
        critical_ok = False
        table.add_row(
            "keepercommander",
            "✗ missing",
            "uv pip install 'keepercommander>=18.0.0,<19'",
        )
    elif not ((18, 0, 0) <= cap_profile.version_tuple < (19, 0, 0)):
        critical_ok = False
        table.add_row(
            "keepercommander",
            "✗ unsupported",
            f"{cap_profile.package_version} outside supported >=18.0.0,<19 window",
        )
    elif not cap_profile.supports_capability("sdk_installed"):
        critical_ok = False
        table.add_row(
            "keepercommander",
            "✗ fail",
            (
                f"{cap_profile.package_version} metadata installed, "
                "but keepercommander import failed (in-process SDK unavailable)"
            ),
        )
    else:
        table.add_row(
            "keepercommander",
            "✓ ok",
            f"{cap_profile.package_version} (in-process SDK)",
        )

    if cap_profile.binary_version:
        table.add_row(
            "keeper CLI binary",
            "○ diagnostic",
            f"{cap_profile.binary_version} (diagnostic only; does not grant in-process SDK capability)",
        )
    else:
        table.add_row(
            "keeper CLI binary",
            "○ optional",
            "not on PATH (diagnostic only; in-process SDK uses keepercommander)",
        )

    try:
        keeper_manifest_ver = metadata.version("keeper-manifest")
        table.add_row("keeper-manifest version", "✓ ok", keeper_manifest_ver)
    except metadata.PackageNotFoundError:
        table.add_row(
            "keeper-manifest version", "○ unknown", "uv sync --extra dev or use a release wheel"
        )

    if os.environ.get("KEEPER_EMAIL"):
        table.add_row("KEEPER_EMAIL", "✓ set", "commander provider usable")
    else:
        table.add_row("KEEPER_EMAIL", "○ unset", "optional; use docs/LOGIN.md patterns")

    if os.environ.get("KEEPER_TOTP_SECRET"):
        table.add_row("KEEPER_TOTP_SECRET", "✓ set", "TOTP auth available")
    else:
        table.add_row("KEEPER_TOTP_SECRET", "○ unset", "optional when not using TOTP")

    preview_raw = (os.environ.get("KEEPER_MANIFEST_PREVIEW") or "").strip()
    if preview_raw == "1":
        table.add_row("KEEPER_MANIFEST_PREVIEW", "✓ on", "preview families enabled")
    else:
        table.add_row(
            "KEEPER_MANIFEST_PREVIEW",
            "○ off",
            "set KEEPER_MANIFEST_PREVIEW=1 for preview families",
        )

    lane_counts = family_lane_counts()
    table.add_row(
        "Manifest families",
        "✓ ok",
        (
            f"{lane_counts['total']} registered "
            f"({lane_counts['commander']} Commander / {lane_counts['partial']} partial / "
            f"{lane_counts['rest_env']} REST-env / {lane_counts['shim']} CLI-shim / "
            f"{lane_counts['upstream_gap']} upstream-gap)"
        ),
    )

    for label, cap_key, note in (
        (
            "pam cnapp (KC-1290)",
            "pam_cnapp",
            "cspm-remediation.v1 live CNAPP bridge",
        ),
        (
            "notification-center (KA-7597)",
            "notification_center",
            "device/workflow approval channel",
        ),
        (
            "cyberark-import (KC-1246)",
            "pam_project_cyberark_import",
            "import --from-cyberark / migrate from-cyberark",
        ),
        (
            "nhi-report (KPAM-1776)",
            "nhi_report",
            "report nhi-audit / nhi-agent.v1 discovery",
        ),
    ):
        if cap_profile.supports_capability(cap_key):
            table.add_row(label, "✓ ok", note)
        elif not cap_profile.supports_capability("sdk_installed"):
            table.add_row(label, "○ unavailable", f"keepercommander SDK unavailable ({note})")
        else:
            table.add_row(label, "○ missing", f"upgrade keepercommander>=18.1.9 ({note})")

    ss_bin = _find_keeper_ss_binary()
    if ss_bin:
        table.add_row("Keeper Secrets Scanner (ss)", "✓ ok", f"{ss_bin} (migrate --from-keeper-ss)")
    else:
        table.add_row(
            "Keeper Secrets Scanner (ss)",
            "○ optional",
            "install keeper-ss for `ss scan --output sarif` -> `migrate --from-keeper-ss`",
        )

    console.print(table)
    sys.exit(EXIT_OK if critical_ok else EXIT_GENERIC)


_IPROUTE2_SS_PATHS: frozenset[str] = frozenset(
    {"/bin/ss", "/sbin/ss", "/usr/bin/ss", "/usr/sbin/ss"}
)


def _find_keeper_ss_binary() -> str | None:
    """Locate Keeper Secrets Scanner without misidentifying Linux iproute2 ``ss``."""
    import subprocess as _subprocess  # noqa: PLC0415

    from keeper_manifest.core.child_cwd import (  # noqa: PLC0415
        child_env_for_private_cwd,
        private_child_cwd,
    )

    keeper_ss = shutil.which("keeper-ss")
    if keeper_ss:
        return keeper_ss
    cand = shutil.which("ss")
    if not cand:
        return None
    if cand in _IPROUTE2_SS_PATHS:
        return None
    try:
        resolved = os.path.realpath(cand)
        if resolved in _IPROUTE2_SS_PATHS:
            return None
        if Path(resolved).is_relative_to(Path.cwd().resolve()):
            return None
        with private_child_cwd() as child_cwd:
            proc = _subprocess.run(
                [cand, "--help"],
                capture_output=True,
                text=True,
                timeout=2,
                check=False,
                cwd=child_cwd,
                env=child_env_for_private_cwd(),
            )
    except (OSError, _subprocess.SubprocessError):
        return None
    combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".lower()
    if "iproute" in combined or "socket" in combined:
        return None
    if "keeper" in combined or "sarif" in combined:
        return cand
    return None


@click.command("orient")
def orient() -> None:
    """Print a short orientation for agents and new users."""
    console = Console()
    console.print(
        "[bold]keeper-manifest[/] - Keeper Manifest: manifests for PAM, vault, MSP, KSM, …"
    )
    console.print("[dim]Flow:[/] manifest → validate → plan → apply  (+ diff, import, export)")
    console.print()

    cmd_table = Table(show_header=True, header_style="bold", show_edge=False, pad_edge=False)
    cmd_table.add_column("Command")
    cmd_table.add_column("Purpose")
    cmd_table.add_column("Example")
    cmd_table.add_row(
        "validate", "Schema / graph / optional online", "keeper-manifest validate env.yaml"
    )
    cmd_table.add_row("plan", "Delta vs provider", "keeper-manifest --provider mock plan env.yaml")
    cmd_table.add_row("apply", "Run plan", "keeper-manifest apply env.yaml --auto-approve")
    cmd_table.add_row("diff", "Field-level view", "keeper-manifest diff env.yaml")
    cmd_table.add_row(
        "import", "Adopt unmanaged (markers)", "keeper-manifest import env.yaml --dry-run"
    )
    cmd_table.add_row("doctor", "Deps + env snapshot", "keeper-manifest doctor")
    console.print(cmd_table)
    console.print()
    console.print("[bold]Quick start[/]")
    console.print("  1. uv sync --extra dev")
    console.print("  2. keeper-manifest doctor")
    console.print("  3. keeper-manifest validate examples/…  (see repo)")
    console.print("  4. keeper-manifest --provider mock plan …")
    console.print()
    prov = Table(show_header=True, header_style="bold", show_edge=False, pad_edge=False)
    prov.add_column("Provider")
    prov.add_column("Use")
    prov.add_row("mock", "Offline / CI (in-memory)")
    prov.add_row("commander", "Live tenant (keepercommander session)")
    prov.add_row("service", "HTTP client to Commander Service Mode daemon (single api-key)")
    console.print(prov)
    console.print()
    console.print("Full agent runbook: docs/AGENT_RUNBOOK.md")


# ---------------------------------------------------------------------------
# spiffe-verify


@click.command("spiffe-verify")
@click.argument("manifest_path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option(
    "--manifest",
    "manifest_option",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="SPIFFE binding manifest path.",
)
@click.option("--jwt", "jwt_token", default=None, help="JWT-SVID token string.")
@click.option(
    "--jwt-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Path containing a JWT-SVID token.",
)
@click.option("--jwks-url", default="http://localhost:8081", show_default=True)
@click.option("--offline", is_flag=True, help="Decode JWT without signature verification.")
@click.option("--json", "emit_json", is_flag=True, help="Emit JSON result.")
def spiffe_verify(
    manifest_path: Path | None,
    manifest_option: Path | None,
    jwt_token: str | None,
    jwt_file: Path | None,
    jwks_url: str,
    offline: bool,
    emit_json: bool,
) -> None:
    """Verify a JWT-SVID against spiffe-binding.v1 manifest rules."""
    if manifest_path is not None and manifest_option is not None:
        raise click.UsageError(
            "pass manifest path either positionally or with --manifest, not both"
        )
    resolved_manifest = manifest_option or manifest_path
    if resolved_manifest is None:
        raise click.UsageError("missing manifest path")
    if bool(jwt_token) == bool(jwt_file):
        raise click.UsageError("pass exactly one of --jwt or --jwt-file")

    if jwt_token:
        token = jwt_token
    else:
        assert jwt_file is not None  # guaranteed by the bool-equality check above
        token = jwt_file.read_text(encoding="utf-8").strip()
    try:
        manifest_doc = read_manifest_document(resolved_manifest)
        trust_domain = str(manifest_doc.get("trust_domain") or "acme.com")
        runtime = SpiffeRuntime(jwks_url=jwks_url, trust_domain=trust_domain)
        if offline:
            result = runtime.verify_jwt_offline(token, manifest_doc)
        else:
            result = runtime.verify_jwt(token, manifest_doc)
    except SchemaError as exc:
        click.echo(f"validation failed: {exc}", err=True)
        sys.exit(EXIT_SCHEMA)
    except ManifestError as exc:
        click.echo(f"manifest error: {exc}", err=True)
        sys.exit(EXIT_GENERIC)
    except SpiffeRuntimeError as exc:
        click.echo(f"spiffe verify failed: {exc.message}", err=True)
        if exc.next_action:
            click.echo(f"next_action: {exc.next_action}", err=True)
        sys.exit(EXIT_CAPABILITY)

    if offline:
        click.echo(
            "warning: --offline mode skips cryptographic signature verification. "
            "Result is advisory only; do not use for access-control decisions.",
            err=True,
        )

    payload = asdict(result)
    if emit_json:
        click.echo(json.dumps(payload, indent=2))
    else:
        table = Table(title="SPIFFE Verify", show_header=True, header_style="bold")
        table.add_column("Field")
        table.add_column("Value")
        table.add_row("spiffe_id", result.spiffe_id)
        table.add_row("trust_domain", result.trust_domain)
        table.add_row("matched_rules", ", ".join(result.matched_rules) or "-")
        table.add_row("granted_resources", ", ".join(result.granted_resources) or "-")
        table.add_row("jit_required", ", ".join(result.jit_required) or "-")
        table.add_row("expires_at", result.expires_at or "-")
        table.add_row("offline_only", str(result.offline_only).lower())
        Console().print(table)
    # Offline results exit EXIT_CHANGES (4) even when rules matched - the
    # advisory-only nature must not be confused with an authoritative pass.
    if offline:
        sys.exit(EXIT_CHANGES)
    sys.exit(EXIT_OK if result.matched_rules else EXIT_CHANGES)


# ---------------------------------------------------------------------------
# export


@click.command(name="export")
@click.argument("commander_json", required=False, type=click.Path(exists=True, path_type=Path))
@click.option(
    "--tenant",
    is_flag=True,
    help="Read the live tenant instead of a file. Needs --provider commander and -o FOLDER.",
)
@click.option(
    "--family",
    "families",
    multiple=True,
    help="With --tenant: export only this schema. May be used more than once.",
)
@click.option(
    "--include-notes",
    is_flag=True,
    help="With --tenant: also write record notes. Notes can hold secrets, so check them.",
)
@click.option("--name", default=None, help="Manifest name (defaults to file stem)")
@click.option(
    "--output",
    "-o",
    type=click.Path(path_type=Path),
    default=None,
    help="Write YAML to this file (else stdout). With --tenant: the folder to create.",
)
@click.option(
    "--split-sealed",
    "split_sealed",
    is_flag=True,
    default=False,
    help=(
        "Produce two files: <name>.yaml (commit-safe, credentials replaced with "
        "generate: true) and <name>-seed.yaml (sealed, actual values for one-time "
        "import). Without this flag, credential fields are replaced with generate: true "
        "in the single output file."
    ),
)
@click.pass_context
def export_cmd(
    ctx: click.Context,
    commander_json: Path | None,
    tenant: bool,
    families: tuple[str, ...],
    include_notes: bool,
    name: str | None,
    output: Path | None,
    split_sealed: bool,
) -> None:
    """Write existing Keeper objects as manifests.

    With ``--tenant``, read everything the signed-in account can see and write one
    folder of manifests: records, PAM, folders and shares, KSM applications,
    enterprise and managed companies. Secret values are never written.

    With COMMANDER_JSON, convert one exported PAM project file.

    By default, credential values (passwords, keys, etc.) are replaced with
    ``generate: true`` so the exported YAML is commit-safe.  Use
    ``--split-sealed`` to produce a companion ``*-seed.yaml`` with the actual
    values for one-time seeding (that file must never be committed to git).
    """
    if tenant:
        if commander_json is not None or split_sealed or name:
            raise click.UsageError("--tenant reads the live tenant; drop the file and its options")
        _export_tenant(ctx, families, output, include_notes=include_notes)
        return
    if commander_json is None:
        raise click.UsageError("give a PAM project JSON file, or use --tenant")
    if families or include_notes:
        raise click.UsageError("--family and --include-notes need --tenant")

    import copy as _copy

    from keeper_manifest.core.sealed import SEALED_WARNING_HEADER, find_credential_values

    data = json.loads(commander_json.read_text(encoding="utf-8"))
    manifest_dict = from_pam_import_json(data, name=name or commander_json.stem)

    # Build a sanitised (commit-safe) copy that replaces credentials with generate: true
    safe_dict = _redact_export_credentials(manifest_dict)
    leftovers = find_credential_values(safe_dict)
    if leftovers:
        paths = ", ".join(finding.path for finding in leftovers[:5])
        raise click.ClickException(f"export refused: credentials remain at {paths}")

    from keeper_manifest.core.manifest import load_manifest_string

    safe_manifest = load_manifest_string(json.dumps(safe_dict), suffix=".json")
    safe_rendered = dump_manifest(safe_manifest, fmt="yaml")

    if '"notes"' in json.dumps(safe_dict):
        click.echo(
            "warning: notes are exported as written; review them before committing", err=True
        )

    if split_sealed:
        # The sealed companion keeps raw credential values and adds sealed: true
        sealed_dict = _copy.deepcopy(manifest_dict)
        sealed_dict["sealed"] = True
        sealed_comment = SEALED_WARNING_HEADER
        # Write sealed companion alongside the safe file
        base = output or Path(f"{name or commander_json.stem}.yaml")
        seed_path = base.with_name(base.stem + "-seed" + base.suffix)
        _write_export_file(seed_path, sealed_comment + "\n" + _raw_yaml_dump(sealed_dict))
        click.echo(
            f"\n\u26a0\ufe0f  Sealed seed written to: {seed_path}\n"
            "   This file contains plain-text credentials. NEVER commit it to git.\n"
            "   Apply once with:  keeper-manifest apply --ack-sealed " + str(seed_path) + "\n"
            "   Then delete it.\n",
            err=True,
        )

    if output:
        _write_export_file(output, safe_rendered)
        click.echo(f"wrote {output}")
    else:
        click.echo(safe_rendered)


def _export_tenant(
    ctx: click.Context, families: tuple[str, ...], output: Path | None, *, include_notes: bool
) -> None:
    import importlib

    from keeper_manifest.cli.family_import import INDEX_NAME
    from keeper_manifest.cli.tenant_export import FAMILIES, build_tenant_export
    from keeper_manifest.core.redact import redact

    unknown = sorted(set(families) - set(FAMILIES))
    if unknown:
        raise click.UsageError(
            f"--family {unknown[0]} cannot be exported; choose from: {', '.join(FAMILIES)}"
        )
    if output is None:
        raise click.UsageError("--tenant needs -o FOLDER")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise click.ClickException(f"{output} already exists and is not an empty folder")
    provider = importlib.import_module("keeper_manifest.cli.main")._make_provider(
        ctx, Path("tenant-export.yaml")
    )
    read = getattr(provider, "tenant_inventory", None)
    if not callable(read):
        click.echo("capability error: export --tenant needs --provider commander", err=True)
        sys.exit(EXIT_CAPABILITY)
    wanted = families or FAMILIES
    try:
        export = build_tenant_export(read(set(wanted)), wanted, notes=include_notes)
    except CapabilityError as exc:
        click.echo(f"discovery failed: {redact(str(exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)
    output.mkdir(parents=True, exist_ok=True)
    for made in export.files:
        _write_export_file(output / made.path, _raw_yaml_dump(made.document))
        click.echo(f"wrote {made.path}: {made.objects} objects")
    _write_export_file(output / INDEX_NAME, _raw_yaml_dump(export.index()))
    click.echo(f"wrote {INDEX_NAME}: {len(export.skipped)} entries need your attention")
    if include_notes:
        click.echo("warning: notes are written as they are; check them before you commit", err=True)
    click.echo(f"Next: keeper-manifest --provider commander import {output} --dry-run")


def _write_export_file(path: Path, content: str) -> None:
    """Write an export with owner-only permissions, never following a link."""
    from keeper_manifest.core.path_guard import atomic_write_text, is_symlink_or_junction

    if is_symlink_or_junction(path) or (path.exists() and not path.is_file()):
        raise click.ClickException(f"refusing to write export to non-regular path: {path}")
    atomic_write_text(path, content, mode=0o600)


def _raw_yaml_dump(data: dict) -> str:
    import yaml as _yaml

    return _yaml.dump(data, default_flow_style=False, sort_keys=False, allow_unicode=True)


def _redact_export_credentials(manifest_dict: dict) -> dict:
    """Return a deep copy of *manifest_dict* with credential fields sanitised.

    Scalar credentials on any other row (connections, configurations) are removed.
    PAM user records with rotation_settings have their password removed entirely.
    All other credential fields (password, private_pem_key, otp on pamUser/login
    type records) are replaced with ``generate: true``.
    Vault record field values of sensitive types are cleared.
    """
    import copy as _copy

    d = _copy.deepcopy(manifest_dict)
    _sanitise_node(d)
    return d


def _sanitise_node(node: object) -> None:
    if isinstance(node, dict):
        _sanitise_dict(node)
    elif isinstance(node, list):
        for item in node:
            _sanitise_node(item)


_INLINE_CREDENTIAL_ARG_RE = re.compile(
    r"(?i)(--?(?:password|passphrase|token|secret|api[-_]?key)[= ]+)(?:'[^']*'|\"[^\"]*\"|\S+)"
)


def _sanitise_dict(d: dict) -> None:
    from keeper_manifest.core.redact import redact
    from keeper_manifest.core.sealed import (
        _PAM_CREDENTIAL_KEYS,
        _SAFE_VAULT_FIELD_TYPES,
        is_scalar_credential,
        is_secret_label,
    )

    # Keeper vault record field {"type": ..., "value": [...]} or custom {"key", "value"}.
    if "value" in d and ("type" in d or "key" in d):
        label = str(d.get("label") or d.get("key") or "")
        ft = str(d.get("type") or "").lower().replace("_", "").replace("-", "")
        unsafe_type = "type" in d and ft not in _SAFE_VAULT_FIELD_TYPES
        if d["value"] and not isinstance(d["value"], bool):
            if unsafe_type or is_secret_label(label):
                # Empty the value; the operator fills it after apply.
                d["value"] = [] if isinstance(d["value"], list) else ""
        return

    # PAM user / login records regenerate their credentials unless rotation owns them.
    if str(d.get("type") or "").lower() in ("pamuser", "login"):
        for key in _PAM_CREDENTIAL_KEYS & d.keys():
            del d[key]
            if not d.get("rotation_settings"):
                d["generate"] = True

    for key in [k for k, v in d.items() if is_scalar_credential(str(k), v)]:
        del d[key]
    for key in ("notes", "script_command"):
        if isinstance(d.get(key), str):
            d[key] = _INLINE_CREDENTIAL_ARG_RE.sub(r"\1***", redact(d[key]))

    for v in d.values():
        _sanitise_node(v)


# ---------------------------------------------------------------------------
# bootstrap-ksm


@click.command("bootstrap-ksm")
@click.option("--app-name", required=True, help="KSM application name, 64 characters max")
@click.option("--admin-record-uid", default=None, help="Existing admin login record UID")
@click.option("--create-admin-record", is_flag=True, help="Create a placeholder admin login record")
@click.option(
    "--config-out",
    type=click.Path(path_type=Path),
    default=None,
    help="Output ksm-config.json path (defaults to ~/.keeper/<app-name>-ksm-config.json)",
)
@click.option(
    "--first-access-minutes",
    type=click.IntRange(0, 1440),
    default=10,
    show_default=True,
    help="Client token first-access expiry in minutes",
)
@click.option("--unlock-ip", is_flag=True, help="Create the KSM client without IP lock")
@click.option("--with-bus", is_flag=True, help="Create or reuse the Phase B bus directory record")
@click.option("--bus-title", default="keeper-manifest-agent-bus-directory", show_default=True)
@click.option("--overwrite", is_flag=True, help="Overwrite an existing --config-out file")
@click.option(
    "--login-helper",
    default="commander",
    show_default=True,
    help="Source admin session: commander, ksm, or /path/to/custom_helper.py",
)
def bootstrap_ksm_cmd(
    app_name: str,
    admin_record_uid: str | None,
    create_admin_record: bool,
    config_out: Path | None,
    first_access_minutes: int,
    unlock_ip: bool,
    with_bus: bool,
    bus_title: str,
    overwrite: bool,
    login_helper: str,
) -> None:
    """Provision a KSM application, admin-record share, client token, and config."""
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            params = _params_for_bootstrap(login_helper)
            config_path = config_out or (Path.home() / ".keeper" / f"{app_name}-ksm-config.json")
            result = bootstrap_ksm_application(
                params=params,
                app_name=app_name,
                admin_record_uid=admin_record_uid,
                create_admin_record=create_admin_record,
                config_out=config_path.expanduser().resolve(),
                first_access_minutes=first_access_minutes,
                unlock_ip=unlock_ip,
                create_bus_directory=with_bus,
                bus_directory_title=bus_title,
                overwrite=overwrite,
            )
    except CapabilityError as exc:
        click.echo(
            json.dumps(
                {
                    "status": "fail",
                    "reason": str(redact(exc.reason)),
                    "next_action": str(redact(exc.next_action or "")),
                },
                separators=(",", ":"),
            )
        )
        sys.exit(EXIT_CAPABILITY)

    payload = {
        "status": "ok",
        "app_uid": _uid_prefix(result.app_uid),
        "record_uid": _uid_prefix(result.admin_record_uid),
        "config_path": str(Path(result.config_path).expanduser().resolve()),
        "bus_uid": _uid_prefix(result.bus_directory_uid) if result.bus_directory_uid else None,
        "expires_at": result.expires_at_iso,
        "created_admin_record": result.created_admin_record,
        "created_bus_directory": result.created_bus_directory,
    }
    if result.created_admin_record:
        payload["warning"] = (
            "admin record created with placeholder fields; populate login/password/oneTimeCode "
            "in Keeper Vault"
        )
    click.echo(json.dumps(payload, separators=(",", ":")))
    sys.exit(EXIT_OK)


def _params_for_bootstrap(login_helper: str) -> Any:
    if login_helper == "commander":
        return _load_commander_config_params()
    helper: LoginHelper
    if login_helper == "ksm":
        helper = KsmLoginHelper()
    else:
        helper = load_helper_from_path(login_helper)
    creds = helper.load_keeper_creds()
    params = helper.keeper_login(**creds)
    if not getattr(params, "session_token", None):
        raise CapabilityError(
            reason="login helper returned no Commander session token",
            next_action="verify the helper authenticates successfully before running bootstrap-ksm",
        )
    return params


def _load_commander_config_params() -> Any:
    try:
        from keepercommander.config_storage.loader import load_config_properties
        from keepercommander.params import KeeperParams
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander is required for bootstrap-ksm commander login mode: {exc}",
            next_action="uv pip install keepercommander>=18.0.0,<19",
        ) from exc

    from keeper_manifest.auth._config_probe import resolve_commander_config_env  # noqa: PLC0415

    resolved_env = resolve_commander_config_env()
    config_path = (
        Path(resolved_env).expanduser() if resolved_env else Path.home() / ".keeper" / "config.json"
    )
    config: dict[str, object] = {}
    if config_path.is_file():
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise CapabilityError(
                reason=f"cannot parse Commander config at {config_path}: {exc}",
                next_action="run 'keeper login' again to refresh the source admin session",
            ) from exc

    params = KeeperParams(config_filename=str(config_path), config=config)
    load_config_properties(params)
    if not getattr(params, "session_token", None):
        raise CapabilityError(
            reason="Commander config has no authenticated session token",
            next_action="run 'keeper login' first to authenticate the source admin session",
        )
    return params


def _uid_prefix(uid: str | None) -> str:
    if not uid:
        return ""
    return uid[:6] + "..." if len(uid) > 6 else uid


_FORMAT_JSON_PREFIXES: tuple[tuple[str, ...], ...] = (
    ("epm",),
    ("pedm",),
    ("pam", "action", "pedm"),
)


def _prefers_format_json(argv: list[str]) -> bool:
    lowered = tuple(token.lower() for token in argv)
    return any(lowered[: len(prefix)] == prefix for prefix in _FORMAT_JSON_PREFIXES)


def _dispatch_run_commander(
    ctx: click.Context,
    sanitize_uids: bool,
    as_json: bool,
    command: tuple[str, ...],
) -> None:
    """Extracted body of the ``run`` command; monkeypatchable by tests."""
    if ctx.obj.get("provider") != "commander":
        click.echo(
            "capability error: keeper-manifest run requires --provider commander; "
            "mock provider has no Commander session; "
            "next_action: keeper-manifest --provider commander run <commander-command>",
            err=True,
        )
        sys.exit(EXIT_CAPABILITY)
    try:
        argv = _run_argv_from_command(command)
        appended_json_flag = False
        if as_json and "--json" not in argv and "--format" not in argv:
            if _prefers_format_json(argv):
                argv.extend(["--format", "json"])
            else:
                argv.append("--json")
                appended_json_flag = True
        from keeper_manifest.auth._config_probe import resolve_commander_config_env  # noqa: PLC0415
        from keeper_manifest.cli._report import runner as keeper_runner  # noqa: PLC0415

        cfg_file = resolve_commander_config_env()
        result = keeper_runner.run_keeper_passthrough(
            argv,
            keeper_bin=os.environ.get("KEEPER_BIN"),
            config_file=cfg_file,
            password=os.environ.get("KEEPER_PASSWORD"),
        )
        stderr_lower = (result.stderr or "").lower()
        if (
            appended_json_flag
            and "unrecognized arguments: --json" in stderr_lower
            and not (result.stdout or "").strip()
        ):
            retry_argv = [arg for arg in argv if arg != "--json"] + ["--format", "json"]
            result = keeper_runner.run_keeper_passthrough(
                retry_argv,
                keeper_bin=os.environ.get("KEEPER_BIN"),
                config_file=cfg_file,
                password=os.environ.get("KEEPER_PASSWORD"),
            )
    except CapabilityError as exc:
        click.echo(f"capability error: {redact(str(exc))}", err=True)
        sys.exit(EXIT_CAPABILITY)

    _echo_preserving_newline(_redact_run_output(result.stdout or "", sanitize_uids=sanitize_uids))
    _echo_preserving_newline(
        _redact_run_output(result.stderr or "", sanitize_uids=sanitize_uids),
        err=True,
    )
    rc = result.returncode
    if (
        rc == 0
        and not (result.stdout or "").strip()
        and "unrecognized arguments:" in (result.stderr or "").lower()
    ):
        rc = 2
    sys.exit(rc)


def _run_argv_from_command(command: tuple[str, ...]) -> list[str]:
    if not command:
        raise click.UsageError("missing Commander command")
    if len(command) == 1:
        return shlex.split(command[0])
    return list(command)


def _redact_run_output(text: str, *, sanitize_uids: bool) -> str:
    if not text:
        return ""
    from keeper_manifest.cli._live.transcript import _sanitize_value
    from keeper_manifest.core.redact import redact as redact_secrets

    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            redacted = str(redact_secrets(text))
        else:
            redacted = json.dumps(redact_secrets(parsed), indent=2)
            if text.endswith("\n"):
                redacted += "\n"
    else:
        redacted = str(redact_secrets(text))
    if sanitize_uids:
        redacted = str(_sanitize_value(redacted))
    return redacted


def _echo_preserving_newline(text: str, *, err: bool = False) -> None:
    if text:
        click.echo(text, nl=not text.endswith("\n"), err=err)


@click.command(
    "keeper-run", context_settings={"ignore_unknown_options": True, "allow_extra_args": True}
)
@click.option(
    "--sanitize-uids",
    is_flag=True,
    help="Fingerprint UID-like substrings in Commander output",
)
@click.option("--json", "as_json", is_flag=True, help="Append --json to the Commander command")
@click.argument("command", nargs=-1, type=click.UNPROCESSED)
@click.pass_context
def run_commander(
    ctx: click.Context,
    sanitize_uids: bool,
    as_json: bool,
    command: tuple[str, ...],
) -> None:
    """Run an arbitrary Commander command via the configured Commander session."""
    cli_main._dispatch_run_commander(ctx, sanitize_uids, as_json, command)
