"""CI drift-check command."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core import CapabilityError, ManifestError, RefError, SchemaError, redact
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.safe_text import safe_text

EXIT_OK = 0
EXIT_GENERIC = 1
EXIT_CHANGES = 2


def _cli_main() -> Any:
    return importlib.import_module("keeper_manifest.cli.main")


def _prepare_manifest_source(*args: Any, **kwargs: Any) -> tuple[Path, Path, Path | None]:
    return _cli_main()._prepare_manifest_source(*args, **kwargs)


def _warn_credential_leakage(*args: Any, **kwargs: Any) -> None:
    _cli_main()._warn_credential_leakage(*args, **kwargs)


def _build_plan(*args: Any, **kwargs: Any) -> Plan:
    return _cli_main()._build_plan(*args, **kwargs)


def _plan_to_dict(plan_obj: Plan) -> dict[str, Any]:
    return _cli_main()._plan_to_dict(plan_obj)


@click.command(name="ci-check")
@click.argument("manifest_path", required=False, type=click.Path(exists=True, path_type=Path))
@click.option(
    "--include",
    "include_paths",
    multiple=True,
    type=click.Path(exists=True, path_type=Path),
    help="Include and deep-merge an additional manifest file. May be used more than once.",
)
@click.option("--allow-delete", is_flag=True)
@click.option(
    "--provider",
    "provider_override",
    type=click.Choice(["commander", "mock", "service"]),
    default="commander",
    show_default=True,
    help="Provider to use for the plan backing the CI drift check.",
)
@click.option("--strict", is_flag=True, help="Treat warn/noop rows as CI drift.")
@click.option("--json", "as_json", is_flag=True, help="Emit machine-readable status JSON.")
@click.option("--message", is_flag=True, help="Emit a one-line human-readable summary.")
@click.option(
    "--allow-terraform-execution",
    is_flag=True,
    help=(
        "Allow Terraform to execute workspace providers/configuration during planning. "
        "Use only for trusted workspaces."
    ),
)
@click.pass_context
def ci_check(
    ctx: click.Context,
    manifest_path: Path | None,
    include_paths: tuple[Path, ...],
    allow_delete: bool,
    provider_override: str,
    strict: bool,
    as_json: bool,
    message: bool,
    allow_terraform_execution: bool,
) -> None:
    """Run a plan and exit 2 when drift is detected."""
    try:
        manifest_path, _manifest_workdir, _temp_path = _prepare_manifest_source(
            ctx,
            manifest_path,
            include_paths,
        )
        for warning_path in include_paths or (manifest_path,):
            _warn_credential_leakage(warning_path, quiet=True)
        ctx.obj["provider"] = provider_override
        ctx.obj["_allow_terraform_execution"] = allow_terraform_execution
        plan_obj = _build_plan(ctx, manifest_path, allow_delete=allow_delete)
    except click.ClickException as exc:
        _emit_error(exc.format_message(), as_json=as_json, message=message)
        sys.exit(EXIT_GENERIC)
    except (SchemaError, ManifestError, RefError, CapabilityError) as exc:
        _emit_error(str(exc), as_json=as_json, message=message)
        sys.exit(EXIT_GENERIC)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_GENERIC
        if code != EXIT_OK:
            _emit_error(f"plan failed with exit code {code}", as_json=as_json, message=message)
            sys.exit(EXIT_GENERIC)
        raise

    drift = _has_ci_drift(plan_obj, strict=strict)
    status = "drift" if drift else "clean"
    payload = _ci_payload(plan_obj, status=status, strict=strict)

    if as_json:
        km_output.emit_json(payload, indent=2)
    elif message:
        km_output.emit_terminal(_message_line(plan_obj, status=status))

    sys.exit(EXIT_CHANGES if drift else EXIT_OK)


def _has_ci_drift(plan_obj: Plan, *, strict: bool) -> bool:
    if plan_obj.creates or plan_obj.updates or plan_obj.deletes or plan_obj.conflicts:
        return True
    if not strict:
        return False
    return any(change.kind in {ChangeKind.NOOP, ChangeKind.SKIP} for change in plan_obj.changes)


def _ci_payload(plan_obj: Plan, *, status: str, strict: bool) -> dict[str, Any]:
    plan_dict = _plan_to_dict(plan_obj)
    ignored_kinds: set[str] = set() if strict else {ChangeKind.NOOP.value, ChangeKind.SKIP.value}
    return {
        "status": status,
        "summary": plan_dict["summary"],
        "changes": [
            change for change in plan_dict["changes"] if change.get("kind") not in ignored_kinds
        ],
    }


def _message_line(plan_obj: Plan, *, status: str) -> str:
    summary = _plan_to_dict(plan_obj)["summary"]
    return (
        f"Keeper Manifest CI check: {status}; "
        f"{summary['create']} create, {summary['update']} update, "
        f"{summary['delete']} delete, {summary['conflict']} conflict"
    )


def _emit_error(detail: str, *, as_json: bool, message: bool) -> None:
    redacted = redact(detail)
    if as_json:
        km_output.emit_json({"status": "error", "changes": [], "error": redacted}, indent=2)
    else:
        prefix = "Keeper Manifest CI check: error; " if message else "ci-check error: "
        km_output.emit_err(f"{prefix}{safe_text(redacted, mode='plain')}")
