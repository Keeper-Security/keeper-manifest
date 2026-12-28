"""keeper-manifest bundle - generate compliance evidence bundle from a compliance-bundle.v1 manifest."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unicodedata
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import click

import keeper_manifest._obs as _obs
from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.path_guard import (
    FORBIDDEN_REPO_WRITE_FILENAMES,
    FORBIDDEN_REPO_WRITE_SEGMENTS,
    atomic_write_text,
    confined_path,
    is_symlink_or_junction,
    normalize_guard_segment,
    reject_forbidden_segments,
    reject_symlink_ancestors,
    reject_virtualenv_ancestors,
    validate_repo_write_target,
)
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.core.report_args import validate_report_args
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    positive_int_env,
    read_yaml_file_limited,
)
from keeper_manifest.core.safe_text import safe_text

BundleManifest = dict[str, object]
ReportRunner = Callable[[str, list[str]], dict[str, object]]
ProgressCallback = Callable[[str, str, dict[str, object]], None]

REPORT_TIMEOUT_SECONDS = 60
REPORT_STDERR_PREVIEW_CHARS = 200
REPORT_ALIASES = {"security-audit": "security-audit-report"}
# Mirrors the `report` enum in
# core/schemas/compliance-bundle/compliance-bundle.v1.schema.json. The bundle
# reader does not run full schema validation, so the enum is enforced here too --
# otherwise `report` is a free-form string spliced into a child argv.
ALLOWED_REPORT_TYPES = frozenset(
    {
        "password-report",
        "compliance-report",
        "risk-report",
        "security-audit",
        "security-audit-report",
    }
)
# Bundle manifests are operator-authored but may point at generated evidence
# trees; keep the CLI reader bounded before YAML parsing.
DEFAULT_BUNDLE_MANIFEST_MAX_BYTES = 1 * 1024 * 1024
DEFAULT_BUNDLE_MANIFEST_MAX_DEPTH = 64


def _bundle_manifest_max_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_BUNDLE_MAX_MANIFEST_BYTES",
        DEFAULT_BUNDLE_MANIFEST_MAX_BYTES,
    )


def _bundle_manifest_max_depth() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_BUNDLE_MAX_MANIFEST_DEPTH",
        DEFAULT_BUNDLE_MANIFEST_MAX_DEPTH,
    )


def _find_bundle_anchor(path: Path) -> Path | None:
    """Return the enclosing cwd or git-repo root for *path*, if any."""
    candidate = path.expanduser().absolute()
    cwd = Path.cwd().absolute()
    try:
        candidate.relative_to(cwd)
        return cwd
    except ValueError:
        pass
    for parent in candidate.parents:
        if (parent / ".git").exists():
            return parent
    return None


def _is_virtualenv_dir(path: Path) -> bool:
    """Return True if *path* is directly a Python virtualenv or conda environment."""
    return (
        (path / "pyvenv.cfg").exists()
        or is_symlink_or_junction(path / "pyvenv.cfg")
        or (path / "conda-meta").is_dir()
    )


_NORMALIZED_FORBIDDEN_SEGMENTS: frozenset[str] = frozenset(
    unicodedata.normalize("NFKC", seg).casefold() for seg in FORBIDDEN_REPO_WRITE_SEGMENTS
)
_NORMALIZED_FORBIDDEN_FILENAMES: frozenset[str] = frozenset(
    unicodedata.normalize("NFKC", name).casefold() for name in FORBIDDEN_REPO_WRITE_FILENAMES
)


def _reject_samefile_protected_entry(
    candidate: Path,
    parent: Path,
    protected_names: frozenset[str],
    *,
    label: str,
) -> None:
    if not candidate.exists() or not parent.is_dir():
        return
    for protected in protected_names:
        ref = parent / protected
        if not ref.exists():
            continue
        try:
            if os.path.samefile(candidate, ref):
                raise ValueError(
                    f"{label} aliases protected path {protected!r} on this filesystem: {candidate}"
                )
        except OSError:
            continue


def _reject_forbidden_segments(
    parts: tuple[str, ...],
    raw: Path,
    *,
    label: str,
    base_dir: Path | None = None,
    check_leaf_filename: bool = False,
) -> None:
    reject_forbidden_segments(
        parts,
        label=label,
        forbidden_segments=_NORMALIZED_FORBIDDEN_SEGMENTS,
        raw=raw,
    )
    current = base_dir
    last_idx = len(parts) - 1
    for idx, part in enumerate(parts):
        if part in {"", "."}:
            continue
        if check_leaf_filename and idx == last_idx:
            norm_part = normalize_guard_segment(part, label=label)
            if norm_part in _NORMALIZED_FORBIDDEN_FILENAMES:
                raise ValueError(f"{label} targets forbidden filename {part!r}: {raw}")
        if current is not None:
            current = current / part
            _reject_samefile_protected_entry(
                current, current.parent, FORBIDDEN_REPO_WRITE_SEGMENTS, label=label
            )
            if check_leaf_filename and idx == last_idx:
                _reject_samefile_protected_entry(
                    current, current.parent, FORBIDDEN_REPO_WRITE_FILENAMES, label=label
                )


def _validate_bundle_output_dir(out_dir: Path, *, operator_supplied: bool = False) -> Path:
    raw_str = os.fspath(out_dir)
    if "\x00" in raw_str:
        raise ValueError("bundle output_dir contains a NUL byte")
    raw = out_dir.expanduser()
    if is_symlink_or_junction(raw):
        raise ValueError(f"bundle output_dir may not be a symlink or junction: {raw}")
    if _is_virtualenv_dir(raw):
        raise ValueError(f"bundle output_dir targets a virtualenv or conda environment: {raw}")
    raw_resolved = raw.resolve(strict=False)
    if (raw_resolved / ".git").exists() or is_symlink_or_junction(raw_resolved / ".git"):
        raise ValueError(f"bundle output_dir may not target a repository root: {raw}")
    anchor = _find_bundle_anchor(raw)
    if anchor is not None:
        reject_symlink_ancestors(raw, anchor, label="bundle output_dir")
        reject_virtualenv_ancestors(raw, anchor, label="bundle output_dir")
        raw_abs = raw.absolute()
        if raw_abs == anchor or raw_resolved == anchor.resolve():
            if not operator_supplied:
                raise ValueError(
                    f"bundle output_dir may not target the workspace or repository root: {raw}"
                )
        else:
            rel = raw_abs.relative_to(anchor) if raw.is_absolute() else raw
            _reject_forbidden_segments(rel.parts, raw, label="bundle output_dir", base_dir=anchor)
            try:
                rel_resolved = raw.resolve(strict=False).relative_to(anchor.resolve())
            except ValueError:
                rel_resolved = None
            if rel_resolved is not None:
                _reject_forbidden_segments(
                    rel_resolved.parts, raw, label="bundle output_dir", base_dir=anchor.resolve()
                )
            if not operator_supplied:
                validate_repo_write_target(rel, label="bundle output_dir")
        if operator_supplied:
            for parent in (anchor, *anchor.parents):
                if (parent / ".git").exists() or is_symlink_or_junction(parent / ".git"):
                    try:
                        rel_to_repo = raw.resolve(strict=False).relative_to(parent.resolve())
                    except ValueError:
                        break
                    _reject_forbidden_segments(
                        rel_to_repo.parts, raw, label="bundle output_dir", base_dir=parent.resolve()
                    )
                    break
    else:
        if is_symlink_or_junction(raw.absolute().parent):
            raise ValueError(f"bundle output_dir parent may not be a symlink or junction: {raw}")
        if operator_supplied:
            _reject_forbidden_segments(raw.parts, raw, label="bundle output_dir")
            _reject_forbidden_segments(
                raw.resolve(strict=False).parts, raw, label="bundle output_dir"
            )
    return raw


def _reject_manifest_root_output_dir(raw_value: object, manifest_dir: Path) -> Path:
    resolved = confined_path(str(raw_value), manifest_dir, label="bundle output_dir")
    if resolved == manifest_dir.resolve():
        raise ValueError(
            f"bundle output_dir may not target the manifest directory root: {raw_value!r}"
        )
    return resolved


def _safe_evidence_path(out_dir: Path, evidence_file: str) -> Path:
    if "\x00" in evidence_file:
        raise ValueError("unsafe evidence_file contains NUL byte")

    relative_path = Path(evidence_file)
    if relative_path.is_absolute():
        raise ValueError(f"unsafe evidence_file {evidence_file!r}: absolute paths are not allowed")
    if ".." in relative_path.parts:
        raise ValueError(f"unsafe evidence_file {evidence_file!r}: parent traversal is not allowed")

    raw_out = out_dir.expanduser()
    if is_symlink_or_junction(raw_out):
        raise ValueError(f"unsafe bundle output_dir is a symlink or junction: {raw_out}")
    anchor = _find_bundle_anchor(raw_out)
    if anchor is not None:
        reject_symlink_ancestors(raw_out, anchor, label="bundle output_dir")

    _reject_forbidden_segments(
        relative_path.parts,
        relative_path,
        label="evidence_file",
        base_dir=raw_out,
        check_leaf_filename=True,
    )
    relative_posix = validate_repo_write_target(evidence_file, label="evidence_file")
    if relative_posix.suffix.lower() != ".json":
        raise ValueError(f"unsafe evidence_file {evidence_file!r}: must end with '.json'")
    reject_symlink_ancestors(raw_out / relative_posix, raw_out, label="evidence_file")
    candidate = confined_path(relative_posix, raw_out, label="evidence_file")
    rel_resolved = candidate.relative_to(raw_out.resolve(strict=False))
    _reject_forbidden_segments(
        rel_resolved.parts,
        rel_resolved,
        label="evidence_file",
        base_dir=raw_out.resolve(strict=False),
        check_leaf_filename=True,
    )
    validate_repo_write_target(rel_resolved, label="evidence_file")
    if rel_resolved.suffix.lower() != ".json":
        raise ValueError(f"unsafe evidence_file {evidence_file!r}: must end with '.json'")
    return candidate


def _run_report(report_type: str, extra_args: list[str]) -> dict:
    """Run keeper-manifest report <type> and return parsed JSON output."""
    report_type = REPORT_ALIASES.get(report_type, report_type)
    root_args: list[str] = []
    ctx = click.get_current_context(silent=True)
    context = ctx.obj if ctx is not None and isinstance(ctx.obj, dict) else {}
    for key, flag in (
        ("provider", "--provider"),
        ("folder_uid", "--folder-uid"),
        ("ksm_creds_record_uid", "--ksm-creds-record-uid"),
    ):
        if context.get(key):
            root_args.extend((flag, str(context[key])))
    py_args = [
        "-m",
        "keeper_manifest.cli",
        *root_args,
        "report",
        report_type,
        *extra_args,
    ]
    cmd = [sys.executable, "-I", "-P", *py_args]
    try:
        result = km_exec.TrustedToolExec(timeout=REPORT_TIMEOUT_SECONDS).run_python(py_args)
        if result.returncode not in (0, 1):
            return {
                "error": f"report exit {result.returncode}",
                "stderr": redact_command_output(cmd, result.stderr)[:REPORT_STDERR_PREVIEW_CHARS],
            }
        return json.loads(result.stdout or "{}")
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError) as exc:
        return {"error": redact_command_output(cmd, str(exc))}


def _load_bundle_manifest(manifest_path: str) -> BundleManifest:
    data = read_yaml_file_limited(
        Path(manifest_path),
        max_bytes=_bundle_manifest_max_bytes(),
        max_depth=_bundle_manifest_max_depth(),
        label="compliance bundle manifest",
        byte_limit_name="KEEPER_MANIFEST_BUNDLE_MAX_MANIFEST_BYTES",
        depth_limit_name="KEEPER_MANIFEST_BUNDLE_MAX_MANIFEST_DEPTH",
    )
    if not isinstance(data, dict):
        raise ValueError("manifest must be a mapping")
    schema = data.get("schema", "")
    if schema != "compliance-bundle.v1":
        raise ValueError(f"expected compliance-bundle.v1, got {schema!r}")
    return data


def _bundle_header_lines(data: BundleManifest, out_dir: str) -> list[str]:
    name = str(data.get("name", "bundle"))
    frameworks = data.get("frameworks", [])
    controls = data.get("controls", [])
    framework_names = [str(item) for item in frameworks] if isinstance(frameworks, list) else []
    control_count = len(controls) if isinstance(controls, list) else 0
    return [
        f"Compliance bundle: {name}",
        f"Frameworks: {', '.join(framework_names)}",
        f"Controls: {control_count}",
        f"Output: {out_dir}",
    ]


def _dry_run_lines(controls: list[dict[str, object]]) -> list[str]:
    lines = ["", "[dry-run] Would generate:"]
    for ctrl in controls:
        lines.append(f"  {str(ctrl['control_id']):12s} -> {ctrl['evidence_file']}")
    return lines


def _bundle_cache_key(canonical_report: str, extra_args: list[str]) -> tuple[object, ...]:
    ctx = click.get_current_context(silent=True)
    ctx_obj = ctx.obj if ctx is not None and isinstance(ctx.obj, dict) else {}
    ctx_items = tuple(
        sorted((str(k), repr(v)) for k, v in ctx_obj.items() if not str(k).startswith("_"))
    )
    return (
        canonical_report,
        tuple(extra_args),
        str(ctx_obj.get("provider", "")),
        str(ctx_obj.get("folder_uid", "")),
        str(ctx_obj.get("ksm_creds_record_uid", "")),
        ctx_items,
    )


def _generate_bundle(
    data: BundleManifest,
    out_dir: str,
    *,
    report_runner: ReportRunner | None = None,
    progress: ProgressCallback | None = None,
) -> tuple[int, Path]:
    with _obs.phase_span("bundle"):
        controls = data.get("controls", [])
        if not isinstance(controls, list):
            raise ValueError("controls must be a list")

        output_root = Path(out_dir)
        bundle_meta: dict[str, object] = {
            "bundle_name": data.get("name", "bundle"),
            "frameworks": data.get("frameworks", []),
            "generated_at": datetime.now(UTC).isoformat(),
            "controls": [],
        }
        meta_controls: list[dict[str, str]] = []
        errors = 0
        runner = report_runner or _run_report
        resolved_root = output_root.resolve(strict=False)
        normalized_index_key = normalize_guard_segment("bundle-index.json", label="evidence_file")
        seen_evidence_keys: dict[str, str] = {normalized_index_key: "bundle-index.json"}
        prepared: list[tuple[dict, str, str, str, list[str], Path]] = []
        for ctrl in controls:
            if not isinstance(ctrl, dict):
                raise ValueError("control rows must be mappings")
            control_id = str(ctrl["control_id"])
            evidence_file = str(ctrl["evidence_file"])
            report_type = str(ctrl["report"])
            if report_type not in ALLOWED_REPORT_TYPES:
                raise ValueError(
                    f"unsupported report {report_type!r}; allowed: "
                    f"{', '.join(sorted(ALLOWED_REPORT_TYPES))}"
                )
            # Manifest content must not choose the executable (`--keeper-bin`) or an
            # output path (`--output`) for the child report process.
            extra_args = validate_report_args(
                ctrl.get("report_args"), context=f"control {control_id} report_args"
            )

            out_path = _safe_evidence_path(output_root, evidence_file)
            rel_posix = out_path.relative_to(resolved_root)
            normalized_rel = "/".join(
                unicodedata.normalize("NFKC", part).casefold()
                for part in rel_posix.parts
                if part not in {"", "."}
            )
            if normalized_rel == normalized_index_key:
                raise ValueError("evidence_file conflicts with bundle-index.json")
            prior = seen_evidence_keys.get(normalized_rel)
            if prior is not None:
                raise ValueError(
                    f"evidence_file {evidence_file!r} collides with {prior!r} "
                    "after Unicode NFKC and casefold normalization"
                )
            seen_evidence_keys[normalized_rel] = evidence_file
            prepared.append((ctrl, control_id, evidence_file, report_type, extra_args, out_path))

        with km_fs.OperatorOutputRoot(output_root, label="bundle output"):
            pass
        report_cache: dict[tuple[object, ...], dict[str, object]] = {}
        for ctrl, control_id, evidence_file, report_type, extra_args, out_path in prepared:
            canonical_report = REPORT_ALIASES.get(report_type, report_type)
            cache_key = _bundle_cache_key(canonical_report, extra_args)
            if cache_key in report_cache:
                _obs.record_metric("cache_hits", 1, stage="bundle", outcome="cache_hit")
                evidence = copy.deepcopy(report_cache[cache_key])
            else:
                _obs.record_metric("cache_misses", 1, stage="bundle", outcome="cache_miss")
                raw_evidence = runner(report_type, extra_args)
                if isinstance(raw_evidence, dict) and "error" not in raw_evidence:
                    report_cache[cache_key] = copy.deepcopy(raw_evidence)
                evidence = copy.deepcopy(raw_evidence)

            evidence["_control_id"] = control_id
            evidence["_description"] = str(ctrl.get("description", ""))
            evidence["_collected_at"] = datetime.now(UTC).isoformat()
            if progress is not None:
                progress(control_id, evidence_file, evidence)

            with km_fs.OperatorOutputRoot(output_root, label="bundle output") as out_root:
                km_fs.mkdir(out_root, out_path.parent.relative_to(output_root))
            atomic_write_text(
                out_path, json.dumps(evidence, indent=2), mode=0o600, root=output_root
            )
            status = "error" if "error" in evidence else "ok"
            if status == "error":
                errors += 1
                _obs.record_metric("errors_count", 1, stage="bundle", outcome="error")
            meta_controls.append(
                {"control_id": control_id, "evidence_file": evidence_file, "status": status}
            )

        bundle_meta["controls"] = meta_controls
        index_path = output_root / "bundle-index.json"
        atomic_write_text(
            index_path, json.dumps(bundle_meta, indent=2), mode=0o600, root=output_root
        )
        return errors, index_path


def _echo_bundle_progress(control_id: str, evidence_file: str, evidence: dict[str, object]) -> None:
    if "error" in evidence:
        click.echo(
            f"  {safe_text(control_id)} -> {safe_text(evidence_file)} "
            f"WARN ({safe_text(evidence['error'])})"
        )
    else:
        click.echo(f"  {safe_text(control_id)} -> {safe_text(evidence_file)} OK")


@click.command("bundle")
@click.argument("manifest_path")
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Show what would be generated without running reports",
)
@click.option("--output-dir", default=None, help="Override output directory from manifest")
def cmd_bundle(manifest_path: str, dry_run: bool, output_dir: str | None) -> None:
    """Generate a compliance evidence bundle from a compliance-bundle.v1 manifest.

    Runs keeper-manifest report commands for each declared control and writes JSON evidence
    files to the output directory. Suitable for FedRAMP High, SOC2 Type 2, ISO27001.

    \b
    Exit codes:
      0 = bundle generated successfully
      1 = error (manifest invalid, reports failed)
    """
    try:
        data = _load_bundle_manifest(manifest_path)
    except ResourceLimitError as exc:
        click.echo(f"Error reading manifest: resource limit exceeded: {safe_text(exc)}", err=True)
        sys.exit(1)
    except Exception as exc:  # noqa: BLE001 - intentional broad catch: CLI manifest read boundary
        click.echo(f"Error reading manifest: {safe_text(exc)}", err=True)
        sys.exit(1)

    try:
        out_dir = (
            _validate_bundle_output_dir(Path(output_dir), operator_supplied=True)
            if output_dir is not None
            else _validate_bundle_output_dir(
                _reject_manifest_root_output_dir(
                    data.get("output_dir", "compliance-evidence/"),
                    Path(manifest_path).resolve().parent,
                ),
                operator_supplied=False,
            )
        )
    except ValueError as exc:
        raise click.ClickException(safe_text(exc, mode="terminal")) from exc
    controls = data.get("controls", [])
    if not isinstance(controls, list):
        click.echo("Error reading manifest: controls must be a list", err=True)
        sys.exit(1)

    for line in _bundle_header_lines(data, str(out_dir)):
        click.echo(safe_text(line))

    if dry_run:
        for line in _dry_run_lines(controls):
            click.echo(safe_text(line))
        sys.exit(0)

    try:
        errors, index_path = _generate_bundle(data, str(out_dir), progress=_echo_bundle_progress)
    except ValueError as exc:
        raise click.ClickException(safe_text(str(exc), mode="terminal")) from exc
    km_output.emit_terminal_raw(f"\nBundle index: {index_path}")
    km_output.emit_terminal(f"Complete. {len(controls) - errors}/{len(controls)} controls OK.")

    sys.exit(0 if errors == 0 else 1)
