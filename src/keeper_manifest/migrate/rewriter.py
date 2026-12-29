"""Apply rewrite plans to source files.

Reads a rewrite-plan.json (output of ``migrate plan``), optionally
resolves KSM UIDs from a uid-map.yaml, and rewrites each source file.

Safety model:
  - Every modified file gets a .ksm-backup copy before writing.
  - ``--dry-run`` (default) prints a diff without touching the file.
  - ``--mode env`` (default) replaces values with env-var refs only -
    no KSM credentials are fetched during the rewrite.
  - ``--mode notation`` replaces with KSM notation strings (requires uid-map).

apply_plan(plan_dir, *, uid_map, mode, dry_run, backup)
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import hmac
import json
import logging
import os
import re
import stat
import sys
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.path_guard import (
    atomic_write_text,
    confined_path,
    is_symlink_or_junction,
    reject_samefile_forbidden_targets,
    reject_symlink_ancestors,
    reject_virtualenv_ancestors,
    validate_repo_write_target,
    write_text_exclusive,
)
from keeper_manifest.core.resource_limits import (
    json_loads_limited,
    read_text_limited,
    read_yaml_file_limited,
    yaml_safe_load_unique,
)
from keeper_manifest.core.safe_text import safe_text
from keeper_manifest.migrate.plan import PRESERVE_SOURCE_LINE_SENTINEL

_PLAN_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_logger = logging.getLogger(__name__)


def compute_rewrite_plan_sha256(plan_data: Mapping[str, Any]) -> str:
    """Return lowercase SHA-256 hex digest of the canonical rewrite-plan JSON payload.

    Excludes any embedded self-hash key (``plan_sha256``) so callers must supply
    an external approval digest covering the executable plan content.
    """
    if not isinstance(plan_data, Mapping):
        raise ValueError("rewrite plan root must be a JSON object")
    payload = {k: v for k, v in plan_data.items() if k != "plan_sha256"}
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def load_rewrite_plan_sha256(plan_dir: Path) -> str:
    """Read ``plan_dir/rewrite-plan.json`` safely and return its canonical SHA-256 hex digest."""
    plan_path = plan_dir / "rewrite-plan.json"
    if is_symlink_or_junction(plan_path):
        raise ValueError(f"rewrite plan path is a symlink or junction: {plan_path}")
    if not plan_path.is_file():
        raise FileNotFoundError(f"No rewrite-plan.json found in {plan_dir}")
    raw_plan_text = read_text_limited(
        plan_path,
        max_bytes=5 * 1024 * 1024,
        label="rewrite plan",
        limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
    )
    plan_data = json_loads_limited(
        raw_plan_text,
        max_bytes=5 * 1024 * 1024,
        max_depth=64,
        label="rewrite plan",
        byte_limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
        depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
    )
    if not isinstance(plan_data, dict):
        raise ValueError("rewrite plan root must be a JSON object")
    return compute_rewrite_plan_sha256(plan_data)


def _validate_expected_plan_sha256(expected_plan_sha256: str) -> str:
    if not isinstance(expected_plan_sha256, str) or not _PLAN_SHA256_RE.fullmatch(
        expected_plan_sha256.strip()
    ):
        raise ValueError("expected_plan_sha256 must be a 64-character hexadecimal SHA-256 digest")
    return expected_plan_sha256.strip().lower()


def _is_placeholder_uid(value: str) -> bool:
    stripped = value.strip()
    return (
        not stripped
        or stripped == "PASTE_UID_HERE"
        or (stripped.startswith("<") and stripped.endswith(">"))
    )


def _require_complete_uid_map(
    line_rewrites: list[dict[str, Any]],
    uid_map: Mapping[str, str],
    *,
    mode: str,
) -> None:
    if any(_is_placeholder_uid(v) for v in uid_map.values()):
        raise ValueError(
            f"incomplete uid-map for {mode} mode: contains empty or placeholder UID value"
        )
    for rw in line_rewrites:
        uid_ref = str(rw.get("uid_ref") or "").strip()
        if mode == "notation" and not uid_ref:
            raise ValueError("incomplete uid-map for notation mode: rewrite entry missing uid_ref")
        if uid_ref:
            actual = uid_map.get(uid_ref, "")
            if _is_placeholder_uid(actual):
                raise ValueError(
                    f"incomplete uid-map for {mode} mode: missing concrete UID for {uid_ref!r}"
                )
        for reference in rw.get("substitutions", {}).values():
            ref_str = str(reference or "").strip()
            if ref_str:
                actual = uid_map.get(ref_str, "")
                if _is_placeholder_uid(actual):
                    raise ValueError(
                        f"incomplete uid-map for {mode} mode: missing concrete UID for {ref_str!r}"
                    )


def apply_plan(
    plan_dir: Path,
    *,
    project_root: Path | None = None,
    uid_map: dict[str, str] | None = None,
    mode: str = "env",  # "env" | "notation" | "keeper-uri"
    dry_run: bool = True,
    backup: bool = True,
    allow_unverified_plan: bool = False,
    expected_plan_sha256: str | None = None,
) -> list[str]:
    """Apply the rewrite plan in *plan_dir*.

    ``project_root`` is the confinement boundary for every path in the plan and
    must be supplied by the caller. It previously defaulted to the plan's own
    ``source_root`` field, which let an untrusted plan nominate its own trust root
    (``source_root: "/"`` reduced ``confined_path`` to a no-op and permitted
    rewrites anywhere on the filesystem).

    Returns a list of human-readable change descriptions.
    """
    if project_root is None:
        raise ValueError(
            "apply_plan() requires an explicit project_root: the confinement "
            "boundary must not be read from plan content"
        )
    if mode not in {"env", "notation", "keeper-uri"}:
        raise ValueError(f"Unsupported rewrite mode: {mode!r}")
    expected_sha_norm = (
        _validate_expected_plan_sha256(expected_plan_sha256)
        if expected_plan_sha256 is not None
        else None
    )
    require_complete_uid_map = mode == "notation" or (mode == "keeper-uri" and uid_map is not None)
    if uid_map is not None:
        uid_map = _validate_uid_map(uid_map, label="uid_map")

    plan_path = plan_dir / "rewrite-plan.json"
    if is_symlink_or_junction(plan_path):
        raise ValueError(f"rewrite plan path is a symlink or junction: {plan_path}")
    if not plan_path.is_file():
        raise FileNotFoundError(f"No rewrite-plan.json found in {plan_dir}")

    raw_plan_text = read_text_limited(
        plan_path,
        max_bytes=5 * 1024 * 1024,
        label="rewrite plan",
        limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
    )
    plan_data = json_loads_limited(
        raw_plan_text,
        max_bytes=5 * 1024 * 1024,
        max_depth=64,
        label="rewrite plan",
        byte_limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
        depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
    )
    if not isinstance(plan_data, dict):
        raise ValueError("rewrite plan root must be a JSON object")
    actual_plan_sha256 = compute_rewrite_plan_sha256(plan_data)
    if expected_sha_norm is not None and not hmac.compare_digest(
        actual_plan_sha256, expected_sha_norm
    ):
        raise ValueError(
            "rewrite plan digest mismatch: rewrite-plan.json does not match expected_plan_sha256"
        )
    file_plans = _validate_file_plans_shape(plan_data.get("file_plans", []))

    plan_uid_map: dict[str, str] = uid_map or {}
    # Operator-supplied --project-root may be a symlink (e.g. macOS /var -> /private/var
    # or a linked project workspace); resolve it once and enforce symlink refusal strictly
    # beneath this trusted root.
    raw_project_root = project_root.expanduser().absolute()
    project_root = raw_project_root.resolve()
    if not project_root.is_dir():
        raise ValueError(f"project_root does not exist or is not a directory: {project_root}")
    custom_hooks_dir = _read_git_hooks_path(project_root)
    ignore_case = _git_ignore_case(project_root)
    extras = _prepare_extra_files(
        file_plans,
        project_root,
        allow_existing=True,
        verify_content=True,
        custom_hooks_dir=custom_hooks_dir,
        ignore_case=ignore_case,
    )
    for extra_dest, extra_content in extras.items():
        if is_symlink_or_junction(extra_dest):
            raise ValueError(f"rewrite extra_files path is a symlink or junction: {extra_dest}")
        if extra_dest.exists() and not _can_overwrite_generated_extra(extra_dest, extra_content):
            raise ValueError(
                f"refusing to overwrite existing non-generated extra_files target: {extra_dest}"
            )

    # Whole-plan read-only preflight: validate confinement, symlinks, forbidden repo-write
    # targets, duplicate targets/lines, and source/line SHA-256 digests for EVERY file in the
    # plan before creating any backup or modifying any file.
    prepared_rewrites: list[tuple[Path, str | None, list[dict[str, Any]]]] = []
    seen_sources: set[Path] = set()
    for file_plan in file_plans:
        raw_source_str = str(file_plan["source_file"])
        source_value = Path(raw_source_str)
        if source_value.is_absolute():
            try:
                source_value = source_value.relative_to(project_root)
            except ValueError:
                source_value = source_value.relative_to(raw_project_root)
            source_rel_str = source_value.as_posix()
        else:
            source_rel_str = raw_source_str
        # Reject forbidden repo targets on the raw relative path BEFORE any resolution.
        validate_repo_write_target(
            source_rel_str,
            label="rewrite source_file",
            allow_dot_filenames=_source_allowed_dot_filenames(source_rel_str),
            allow_github_workflows=True,
            allow_project_config_files=True,
        )
        reject_symlink_ancestors(
            project_root / source_value, project_root, label="rewrite source_file"
        )
        reject_virtualenv_ancestors(
            project_root / source_value, project_root, label="rewrite source_file"
        )
        source = confined_path(source_rel_str, project_root, label="rewrite source_file")
        if source == project_root:
            raise ValueError(f"rewrite source_file must be a file inside project_root: {source}")
        if is_symlink_or_junction(source):
            raise ValueError(f"rewrite source path is a symlink or junction: {source}")
        # Re-validate the post-resolution path relative to project_root.
        resolved_source_rel = source.relative_to(project_root).as_posix()
        validate_repo_write_target(
            resolved_source_rel,
            label="rewrite source_file",
            allow_dot_filenames=_source_allowed_dot_filenames(resolved_source_rel),
            allow_github_workflows=True,
            allow_project_config_files=True,
        )
        _reject_git_hooks_path_target(
            source,
            custom_hooks_dir=custom_hooks_dir,
            ignore_case=ignore_case,
            label="rewrite source_file",
        )
        reject_samefile_forbidden_targets(
            source,
            project_root,
            label="rewrite source_file",
            allow_project_config_files=True,
        )
        _reject_gitignored_source(resolved_source_rel, project_root, label="rewrite source_file")
        if backup and is_symlink_or_junction(source.with_name(source.name + ".ksm-backup")):
            raise ValueError("rewrite backup path is a symlink")
        if source in seen_sources:
            raise ValueError(f"duplicate file_plan entry for {source}")
        seen_sources.add(source)
        if source in extras:
            raise ValueError(f"extra_files destination collides with rewrite source_file: {source}")
        for rel_path in file_plan.get("extra_files", {}):
            _validate_extra_file_path(
                rel_path, source_file=source_rel_str, source_root=project_root
            )
            reject_symlink_ancestors(
                project_root / rel_path, project_root, label="rewrite extra_files path"
            )
            reject_virtualenv_ancestors(
                project_root / rel_path, project_root, label="rewrite extra_files path"
            )
            extra_dest = confined_path(rel_path, project_root, label="rewrite extra_files path")
            _validate_extra_file_path(
                extra_dest.relative_to(project_root).as_posix(),
                source_file=source_rel_str,
                source_root=project_root,
            )

        line_rewrites = list(file_plan.get("line_rewrites", []))
        seen_lines: set[int] = set()
        for rw in line_rewrites:
            lineno = rw["line_number"]
            if lineno in seen_lines:
                raise ValueError(f"conflicting duplicate line_rewrites on {source}:{lineno}")
            seen_lines.add(lineno)

        expected_source_sha = str(file_plan.get("source_sha256") or "").strip()

        if not source.is_file():
            if line_rewrites and (expected_source_sha or not allow_unverified_plan):
                raise ValueError(
                    f"rewrite source file missing or modified since plan generation: {source}"
                )
            prepared_rewrites.append((source, None, []))
            continue

        if not line_rewrites:
            continue

        with km_fs.WorkspaceRoot(project_root, label="rewrite project root") as pinned_project:
            try:
                raw_bytes = km_fs.read_bytes(
                    pinned_project,
                    resolved_source_rel,
                    max_bytes=10 * 1024 * 1024,
                    label="rewrite source_file",
                    limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
                )
            except (OSError, ValueError) as exc:
                raise ValueError(
                    f"rewrite source_file cannot be read safely under project_root: {exc}"
                ) from exc
        actual_source_sha = hashlib.sha256(raw_bytes).hexdigest()
        raw_text = raw_bytes.decode("utf-8")
        raw_lines = raw_text.splitlines()

        if not expected_source_sha:
            if not allow_unverified_plan:
                raise ValueError(
                    f"unverified rewrite plan is missing source_sha256 digest for {source}; "
                    "re-run `migrate plan` or pass --allow-unverified-plan"
                )
        elif actual_source_sha != expected_source_sha:
            raise ValueError(
                f"source file modified since plan generation (source_sha256 mismatch): {source}"
            )

        for rw in line_rewrites:
            lineno = rw["line_number"]
            if lineno < 1 or lineno > len(raw_lines):
                raise ValueError(
                    f"rewrite line_number {lineno} out of bounds for {source} ({len(raw_lines)} lines)"
                )
            expected_line_sha = str(rw.get("line_sha256") or "").strip()
            if not expected_line_sha:
                if not allow_unverified_plan:
                    raise ValueError(
                        f"unverified rewrite plan is missing line_sha256 digest at {source}:{lineno}; "
                        "re-run `migrate plan` or pass --allow-unverified-plan"
                    )
            else:
                actual_line_sha = hashlib.sha256(raw_lines[lineno - 1].encode("utf-8")).hexdigest()
                if actual_line_sha != expected_line_sha:
                    raise ValueError(
                        f"target line modified since plan generation (line_sha256 mismatch) at {source}:{lineno}"
                    )

        if require_complete_uid_map:
            _require_complete_uid_map(line_rewrites, plan_uid_map, mode=mode)

        if mode == "keeper-uri":
            line_rewrites = _substitute_keeper_uris(
                line_rewrites,
                plan_uid_map,
                file_type=str(file_plan.get("file_type", "unknown")),
            )
        elif mode == "notation":
            line_rewrites = _substitute_uids(line_rewrites, plan_uid_map)
        for r_idx, rw in enumerate(line_rewrites):
            orig_line = raw_lines[int(rw["line_number"]) - 1]
            _validate_replacement_text(
                str(rw["replacement"]),
                file_type=str(file_plan.get("file_type", "unknown")),
                source_file=resolved_source_rel,
                preserve_source_line=bool(rw.get("preserve_source_line", False)),
                label=f"substituted line_rewrites[{r_idx}].replacement",
                allow_keeper_uri=(mode in {"keeper-uri", "notation"}),
                original_line=orig_line,
            )

        prepared_rewrites.append((source, raw_text, line_rewrites))

    if not dry_run:
        if expected_sha_norm is None:
            raise ValueError(
                "refusing non-dry-run apply without external approval digest "
                "(expected_plan_sha256 / --expected-plan-sha256); inspect the canonical "
                "plan_sha256 via `migrate plan` or `migrate apply` dry-run first"
            )
        if is_symlink_or_junction(plan_path):
            raise ValueError(f"rewrite plan path is a symlink or junction: {plan_path}")
        with km_fs.WorkspaceRoot(plan_path.parent, label="rewrite plan root") as plan_root:
            reloaded_text = km_fs.read_text(
                plan_root,
                plan_path.name,
                max_bytes=5 * 1024 * 1024,
                label="rewrite plan",
                limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
            )
        reloaded_data = json_loads_limited(
            reloaded_text,
            max_bytes=5 * 1024 * 1024,
            max_depth=64,
            label="rewrite plan",
            byte_limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
            depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
        )
        if not isinstance(reloaded_data, dict):
            raise ValueError("rewrite plan root must be a JSON object")
        if not hmac.compare_digest(compute_rewrite_plan_sha256(reloaded_data), expected_sha_norm):
            raise ValueError("rewrite plan changed before mutation (expected_plan_sha256 mismatch)")

    changes: list[str] = []
    mutated_files: list[tuple[Path, Path | None, bool, str, int, str | None, str | None]] = []
    written_extras: list[Path] = []

    try:
        for source, verified_text, line_rewrites in prepared_rewrites:
            if verified_text is None:
                changes.append(f"[SKIP] {source} - file not found")
                continue
            if dry_run:
                changes.append(f"[DRY-RUN] Would rewrite {source} ({len(line_rewrites)} line(s)):")
                for rw in line_rewrites:
                    note = safe_text(rw.get("note", ""), mode="terminal", allow_newlines=False)
                    preview = safe_text(
                        rw["replacement"].replace("\n", "\\n"),
                        mode="terminal",
                        allow_newlines=False,
                    )
                    suffix = f" ({note})" if note else ""
                    changes.append(f"  line {rw['line_number']}: {preview}{suffix}")
            else:
                src_lstat = source.lstat()
                if stat.S_ISLNK(src_lstat.st_mode) or is_symlink_or_junction(source):
                    raise ValueError(f"rewrite source_file is a symlink or junction: {source}")
                orig_mode = stat.S_IMODE(src_lstat.st_mode)
                orig_sddl: str | None = None
                orig_owner_sid: str | None = None
                if os.name == "nt":
                    from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

                    if _win_ntfs.is_available():
                        orig_dacl_state = _win_ntfs.capture_protected_dacl_with_owner(source)
                        if orig_dacl_state is not None:
                            orig_sddl, orig_owner_sid = orig_dacl_state
                backup_path = source.with_name(source.name + ".ksm-backup") if backup else None
                backup_created_in_run = _apply_file_rewrites(
                    source,
                    line_rewrites,
                    backup=backup,
                    source_text=verified_text,
                    project_root=project_root,
                    orig_mode=orig_mode,
                    explicit_sddl=orig_sddl,
                    explicit_owner_sid=orig_owner_sid,
                )
                mutated_files.append(
                    (
                        source,
                        backup_path,
                        backup_created_in_run,
                        verified_text,
                        orig_mode,
                        orig_sddl,
                        orig_owner_sid,
                    )
                )
                changes.append(f"[DONE] Rewrote {source} ({len(line_rewrites)} line(s))")

        # Write extra files (ksm-env.sh, ksm_init.py, etc.) relative to project_root.
        for dest, content in extras.items():
            if dry_run:
                changes.append(f"[DRY-RUN] Would write extra file: {dest}")
                for line in content.splitlines():
                    safe_line = safe_text(line, mode="terminal", allow_newlines=False)
                    changes.append(f"  + {safe_line}")
            else:
                existed_before = dest.exists()
                if is_symlink_or_junction(dest):
                    raise ValueError(f"rewrite extra_files path is a symlink or junction: {dest}")
                if existed_before and not _can_overwrite_generated_extra(dest, content):
                    raise ValueError(
                        f"refusing to overwrite existing non-generated extra_files target: {dest}"
                    )
                mode_bits = 0o700 if dest.suffix == ".sh" else 0o644
                atomic_write_text(dest, content, mode=mode_bits, root=project_root)
                if not existed_before:
                    written_extras.append(dest)
                changes.append(f"[DONE] Wrote {dest}")
    except BaseException as commit_exc:
        if not mutated_files and not written_extras:
            raise
        # Use module-level km_fs.

        for created_extra in reversed(written_extras):
            try:
                with km_fs.WorkspaceRoot(
                    created_extra.parent, label="rewriter rollback"
                ) as cleanup_root:
                    km_fs.unlink_if_exists(cleanup_root, created_extra.name, label="rewriter extra")
            except (OSError, ValueError, RuntimeError):
                pass
        restored_paths: list[str] = []
        unrestored_details: list[str] = []
        for (
            mutated_src,
            bak_path,
            bak_created_in_run,
            fallback_text,
            orig_mode,
            orig_sddl,
            orig_owner_sid,
        ) in reversed(mutated_files):
            try:
                restore_body = fallback_text
                if os.name == "nt" and orig_sddl is not None:
                    atomic_write_text(
                        mutated_src,
                        restore_body,
                        mode=0o666,
                        root=project_root,
                        explicit_sddl=orig_sddl,
                        explicit_owner_sid=orig_owner_sid,
                    )
                else:
                    atomic_write_text(
                        mutated_src,
                        restore_body,
                        mode=orig_mode,
                        root=project_root,
                    )
                if bak_path is not None and bak_created_in_run:
                    try:
                        backup_allow = (
                            frozenset({bak_path.name})
                            if bak_path.name.endswith(".ksm-backup")
                            else frozenset()
                        )
                        with km_fs.WorkspaceRoot(
                            bak_path.parent, label="rewriter backup cleanup"
                        ) as cleanup_root:
                            km_fs.unlink_if_exists(
                                cleanup_root,
                                bak_path.name,
                                label="rewriter backup",
                                allow_dot_filenames=backup_allow,
                            )
                    except (OSError, ValueError, RuntimeError) as cleanup_exc:
                        _logger.warning(
                            "Failed to remove temporary migration backup (%s)",
                            type(cleanup_exc).__name__,
                        )
                restored_paths.append(str(mutated_src))
            except (OSError, ValueError, RuntimeError) as restore_exc:
                backup_hint = str(bak_path) if bak_path is not None else "<no-backup>"
                unrestored_details.append(
                    f"{mutated_src} (recovery backup: {backup_hint}; restore error: {restore_exc})"
                )
        if unrestored_details:
            raise OSError(
                f"{commit_exc}; automatic rollback incomplete — restored={restored_paths}, "
                f"unrestored=[{'; '.join(unrestored_details)}]"
            ) from commit_exc
        raise OSError(
            f"{commit_exc}; rolled back {len(restored_paths)} mutated file(s): {restored_paths}"
        ) from commit_exc

    return changes


def _validate_file_plans_shape(raw_file_plans: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_file_plans, list):
        raise ValueError("rewrite plan 'file_plans' must be a list")
    validated: list[dict[str, Any]] = []
    for idx, fp in enumerate(raw_file_plans):
        if not isinstance(fp, dict):
            raise ValueError(f"file_plans[{idx}] must be an object")
        source_raw = fp.get("source_file")
        if not isinstance(source_raw, str) or not source_raw.strip():
            raise ValueError(f"file_plans[{idx}].source_file must be a non-empty string")
        file_type = fp.get("file_type", "unknown")
        if not isinstance(file_type, str):
            raise ValueError(f"file_plans[{idx}].file_type must be a string")
        source_sha = fp.get("source_sha256", "")
        if source_sha is not None and not isinstance(source_sha, str):
            raise ValueError(f"file_plans[{idx}].source_sha256 must be a string")
        extra_files = fp.get("extra_files", {})
        if not isinstance(extra_files, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in extra_files.items()
        ):
            raise ValueError(f"file_plans[{idx}].extra_files must be a string-to-string mapping")
        line_rewrites = fp.get("line_rewrites", [])
        if not isinstance(line_rewrites, list):
            raise ValueError(f"file_plans[{idx}].line_rewrites must be a list")
        for r_idx, rw in enumerate(line_rewrites):
            if not isinstance(rw, dict):
                raise ValueError(f"file_plans[{idx}].line_rewrites[{r_idx}] must be an object")
            lineno = rw.get("line_number")
            if isinstance(lineno, bool) or not isinstance(lineno, int):
                raise ValueError(
                    f"file_plans[{idx}].line_rewrites[{r_idx}].line_number must be an integer"
                )
            if lineno < 1:
                raise ValueError(
                    f"file_plans[{idx}].line_rewrites[{r_idx}].line_number must be >= 1"
                )
            if "replacement" not in rw or not isinstance(rw["replacement"], str):
                raise ValueError(
                    f"file_plans[{idx}].line_rewrites[{r_idx}].replacement must be a string"
                )
            for opt_key in ("uid_ref", "ref_notation", "note", "line_sha256", "original_preview"):
                opt_val = rw.get(opt_key)
                if opt_val is not None and not isinstance(opt_val, str):
                    raise ValueError(
                        f"file_plans[{idx}].line_rewrites[{r_idx}].{opt_key} must be a string"
                    )
            preserve_flag = rw.get("preserve_source_line", False)
            if not isinstance(preserve_flag, bool):
                raise ValueError(
                    f"file_plans[{idx}].line_rewrites[{r_idx}].preserve_source_line must be a boolean"
                )
            _validate_replacement_text(
                rw["replacement"],
                file_type=file_type,
                source_file=source_raw,
                preserve_source_line=preserve_flag,
                label=f"file_plans[{idx}].line_rewrites[{r_idx}].replacement",
            )
            subs = rw.get("substitutions", {})
            if not isinstance(subs, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in subs.items()
            ):
                raise ValueError(
                    f"file_plans[{idx}].line_rewrites[{r_idx}].substitutions must be a string-to-string mapping"
                )
        validated.append(fp)
    return validated


def _prepare_extra_files(
    file_plans: list[dict[str, Any]],
    root: Path,
    *,
    allow_existing: bool = False,
    source_root: Path | None = None,
    verify_content: bool = False,
    custom_hooks_dir: Path | None = None,
    ignore_case: bool = False,
) -> dict[Path, str]:
    extras: dict[Path, str] = {}
    references: dict[str, str] = {}
    raw_root = root.expanduser().absolute()
    resolved_root = raw_root.resolve()
    effective_source_root = (source_root or root).expanduser()
    for fp in file_plans:
        declaring_source = fp.get("source_file")
        for rewrite in fp.get("line_rewrites", []):
            notation = str(rewrite.get("ref_notation", ""))
            if notation.startswith("env:"):
                name = notation[4:]
                reference = str(rewrite.get("uid_ref", ""))
                if references.setdefault(name, reference) != reference:
                    raise ValueError("environment name conflicts with a different secret reference")
            for placeholder, reference in rewrite.get("substitutions", {}).items():
                if placeholder.startswith("${") and placeholder.endswith("}"):
                    name = placeholder[2:-1]
                    if references.setdefault(name, reference) != reference:
                        raise ValueError(
                            "environment name conflicts with a different secret reference"
                        )
        for path, content in fp.get("extra_files", {}).items():
            if _REPLACEMENT_CTRL_RE.search(content):
                raise ValueError(
                    f"extra_files content for {path!r} contains forbidden control characters"
                )
            _validate_extra_file_path(
                path,
                source_file=str(declaring_source) if declaring_source is not None else None,
                source_root=effective_source_root,
            )
            reject_symlink_ancestors(
                resolved_root / path, resolved_root, label="rewrite extra_files path"
            )
            reject_virtualenv_ancestors(
                resolved_root / path, resolved_root, label="rewrite extra_files path"
            )
            destination = confined_path(path, resolved_root, label="rewrite extra_files path")
            if is_symlink_or_junction(destination):
                raise ValueError(
                    f"rewrite extra_files path is a symlink or junction: {destination}"
                )
            rel_posix = destination.relative_to(resolved_root).as_posix()
            _validate_extra_file_path(
                rel_posix,
                source_file=str(declaring_source) if declaring_source is not None else None,
                source_root=effective_source_root,
            )
            _reject_git_hooks_path_target(
                destination,
                custom_hooks_dir=custom_hooks_dir,
                ignore_case=ignore_case,
                label="rewrite extra_files path",
            )
            reject_samefile_forbidden_targets(
                destination,
                resolved_root,
                label="rewrite extra_files path",
                allow_project_config_files=False,
            )
            if verify_content:
                _verify_extra_file_content(rel_posix, content)
            if not allow_existing and destination.exists():
                raise ValueError(
                    f"refusing to overwrite existing extra_files target: {destination}"
                )
            if (
                destination.name
                in {
                    "rewrite-plan.json",
                    "vault-import.yaml",
                    "uid-map.yaml",
                    "MIGRATION-GUIDE.md",
                    "vault-folders.yaml",
                    "secret-scanner-bridge.yaml",
                    "migration-receipt.json",
                }
                and destination.parent == resolved_root
            ):
                raise ValueError("generated artifact conflicts with a migration plan file")
            if destination in extras and extras[destination] != content:
                raise ValueError(f"generated artifact conflict at {path!r}")
            extras[destination] = content
    return extras


_ALLOWED_EXTRA_ROOT_PATHS = frozenset(
    {
        "ksm-env.sh",
        ".env.ksm-template",
        "docker-compose.ksm-override.yml",
        "ksm-provider.tf",
        "ksm-action-step.yml",
        "scripts/rotate-github-secrets.sh",
    }
)
_K8S_ESO_FILENAME_RE = re.compile(r"^k8s-eso-[A-Za-z0-9_.\-]+\.yaml$")
_UID_MAP_KEY_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,256}$")
_UID_MAP_VAL_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_REPLACEMENT_CTRL_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u2028\u2029]"
)
_KEEPER_URI_PATTERN = r"keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+"
_REF_OR_URI_PATTERN = rf"(?:[A-Za-z0-9_.\-]+|{_KEEPER_URI_PATTERN})"
_SHELL_COMMENT_RE = re.compile(r"^\s*# KSM-managed: [A-Za-z0-9_.\-]+$")
_SHELL_COMMENT_URI_RE = re.compile(rf"^\s*# KSM-managed: {_REF_OR_URI_PATTERN}$")
_SHELL_EXPORT_RE = re.compile(
    r'^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*="\$\{[A-Za-z_][A-Za-z0-9_]*:\?Load credentials with ksm-env\.sh first\}"$'
)
_GENERIC_KV_LINE_RE = re.compile(
    r'^\s*[A-Za-z_][A-Za-z0-9_.\-]*\s*[=:]\s*(?:"(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+)"|\$\{[A-Za-z_][A-Za-z0-9_]*\}|keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+)$'
)
_GENERIC_KV_ENV_ONLY_RE = re.compile(
    r'^\s*[A-Za-z_][A-Za-z0-9_.\-]*\s*[=:]\s*(?:"\$\{[A-Za-z_][A-Za-z0-9_]*\}"|\$\{[A-Za-z_][A-Za-z0-9_]*\})$'
)


def _validate_uid_map(uid_map: Any, *, label: str = "uid_map") -> dict[str, str]:
    if not isinstance(uid_map, dict):
        raise ValueError(f"{label} must be a mapping of string keys to string UIDs")
    validated: dict[str, str] = {}
    for k, v in uid_map.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise ValueError(f"{label} must be a mapping of string keys to string UIDs")
        if not _UID_MAP_KEY_RE.fullmatch(k):
            raise ValueError(f"{label} contains invalid key: {k!r}")
        if not _UID_MAP_VAL_RE.fullmatch(v):
            raise ValueError(f"{label} contains invalid UID value for key {k!r}")
        validated[k] = v
    return validated


def _validate_ref_value(value: str, *, label: str) -> None:
    if value and not _UID_MAP_VAL_RE.fullmatch(value):
        raise ValueError(f"{label} contains invalid reference characters: {value!r}")


_YAML_COMMENT_RE = re.compile(
    r"^\s*# KSM-managed: [A-Za-z0-9_.\-]+ \(inject via env: [A-Za-z_][A-Za-z0-9_]*\)$"
)
_YAML_KV_LINE_RE = re.compile(
    r'^\s*"[^"\\]+"\s*:\s*"\$\{\{ [A-Za-z_][A-Za-z0-9_]* \}\}"  # or: \$\{[A-Za-z_][A-Za-z0-9_]*\}$'
)
_YAML_KV_LINE_URI_RE = re.compile(
    rf'^\s*"[^"\\]+"\s*:\s*"(?:\$\{{\{{ [A-Za-z_][A-Za-z0-9_]* \}}\}}|{_KEEPER_URI_PATTERN})"  # or: \$\{{[A-Za-z_][A-Za-z0-9_]*\}}$'
)
_TF_KV_LINE_RE = re.compile(
    r"^\s*[A-Za-z_][A-Za-z0-9_.\-]*\s*=\s*data\.ksm_secret\.[A-Za-z0-9_\-]+\.value$"
)
_DOTENV_KSM_LINE_RE = re.compile(r"^\s*[A-Za-z_][A-Za-z0-9_]*=\s+# KSM-managed: [A-Za-z0-9_.\-]+$")
_DOTENV_SAFE_PLAIN_LINE_RE = re.compile(
    r"""^\s*[A-Za-z_][A-Za-z0-9_]*=(?:[^\s;&|`$()<>\\'"]+|"[^"$`\\]*"|'[^']*')$"""
)
_PY_COMMENT_LINE_RE = re.compile(
    r"^\s*# (?:⚠  MIGRATE TO KSM: [A-Za-z0-9_.\-]+|"
    r"KSM-managed: [A-Za-z0-9_.\-]+|"
    r'Replace [A-Za-z_][A-Za-z0-9_]* with: [A-Za-z_][A-Za-z0-9_]* = os\.environ\["[A-Za-z_][A-Za-z0-9_]*"\]  # KSM-managed)$'
)
_PY_COMMENT_LINE_URI_RE = re.compile(
    rf"^\s*# (?:⚠  MIGRATE TO KSM: {_REF_OR_URI_PATTERN}|"
    rf"KSM-managed: {_REF_OR_URI_PATTERN}|"
    r'Replace [A-Za-z_][A-Za-z0-9_]* with: [A-Za-z_][A-Za-z0-9_]* = os\.environ\["[A-Za-z_][A-Za-z0-9_]*"\]  # KSM-managed)$'
)
_PY_SENTINEL_LINE_RE = re.compile(
    r"^"
    + re.escape(PRESERVE_SOURCE_LINE_SENTINEL)
    + r"  # KSM-MIGRATION-PENDING: [A-Za-z0-9_.\-, ]+$"
)
_PY_SENTINEL_LINE_URI_RE = re.compile(
    r"^"
    + re.escape(PRESERVE_SOURCE_LINE_SENTINEL)
    + rf"  # KSM-MIGRATION-PENDING: {_REF_OR_URI_PATTERN}(?:, {_REF_OR_URI_PATTERN})*$"
)


_ALLOWED_SOURCE_DOT_FILENAMES = frozenset({".npmrc", ".envrc", ".gitlab-ci.yml", ".gitlab-ci.yaml"})


def _source_allowed_dot_filenames(rel_path: str) -> frozenset[str]:
    leaf = PurePosixPath(rel_path.replace("\\", "/")).name.lower()
    if leaf == ".env" or leaf.startswith(".env.") or leaf in _ALLOWED_SOURCE_DOT_FILENAMES:
        return frozenset({leaf})
    return frozenset()


_PY_SOURCE_SUFFIXES = frozenset({".py", ".pyi", ".pyw"})
_SH_SOURCE_SUFFIXES = frozenset({".sh", ".bash", ".zsh", ".ksh", ".dash"})
_OTHER_CODE_SUFFIXES = frozenset(
    {
        ".js",
        ".ts",
        ".mjs",
        ".cjs",
        ".jsx",
        ".tsx",
        ".go",
        ".rb",
        ".java",
        ".kt",
        ".kts",
        ".scala",
        ".rs",
        ".php",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".swift",
        ".lua",
        ".pl",
        ".pm",
        ".ps1",
        ".bat",
        ".cmd",
    }
)
_SHELL_KEEPER_ASSIGN_RE = re.compile(
    r'^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*="keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+"$'
)
_DOTENV_KEEPER_LINE_RE = re.compile(
    r"^\s*[A-Za-z_][A-Za-z0-9_]*=keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+\s+# KSM-managed: [A-Za-z0-9_.\-]+$"
)
_COMPOSE_ENV_LINE_RE = re.compile(
    r"^\s*(?:-\s+[A-Za-z_][A-Za-z0-9_]*=\$\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*:\s*\$\{[A-Za-z_][A-Za-z0-9_]*\})$"
)
_COMPOSE_KEEPER_LINE_RE = re.compile(
    r"^\s*(?:-\s+[A-Za-z_][A-Za-z0-9_]*=keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+|[A-Za-z_][A-Za-z0-9_]*:\s*keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+)$"
)
_GHA_LINE_RE = re.compile(
    r'^\s*(?:"[^"\\]+"|[A-Za-z_][A-Za-z0-9_.\-]*):\s*(?:"?\$\{\{\s*(?:env|secrets)\.[A-Za-z_][A-Za-z0-9_]*\s*\}\}"?)$'
)
_GHA_KEEPER_LINE_RE = re.compile(
    r'^\s*(?:"[^"\\]+"|[A-Za-z_][A-Za-z0-9_.\-]*):\s*"keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+"$'
)
_K8S_SECRET_LINE_RE = re.compile(
    r'^\s*"[^"\\]+":\s*""\s*# KSM-managed: [A-Za-z0-9_.\-]+; apply the generated ESO bridge$'
)
_YAML_KEEPER_LINE_RE = re.compile(
    r'^\s*"[^"\\]+"\s*:\s*"keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+"$'
)
_TF_KEEPER_LINE_RE = re.compile(
    r'^\s*[A-Za-z_][A-Za-z0-9_.\-]*\s*=\s*"keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+"$'
)
_JSON_SAFE_VALUE_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
_JSON_KEEPER_VALUE_RE = re.compile(r"^keeper://[A-Za-z0-9_.-]{1,128}/field/[A-Za-z0-9_.-]+$")


def _parse_json_line_node(line: str, *, label: str) -> tuple[bool, Any] | None:
    stripped = line.strip()
    if not stripped:
        return None
    candidate = stripped.rstrip(",")
    is_container = candidate.startswith("{") or candidate.startswith("[")
    wrapped = candidate if is_container else "{" + candidate + "}"
    try:
        parsed = json_loads_limited(
            wrapped,
            max_bytes=1 * 1024 * 1024,
            max_depth=64,
            label=label,
            byte_limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
            depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
        )
    except ValueError:
        return None
    return is_container, parsed


def _is_valid_json_replacement_line(
    line: str,
    *,
    allow_keeper_uri: bool,
    original_line: str | None = None,
) -> bool:
    parsed_new = _parse_json_line_node(line, label="json replacement line")
    if parsed_new is None:
        return False
    new_is_container, new_node = parsed_new

    def _is_placeholder(val: Any) -> bool:
        return isinstance(val, str) and bool(
            _JSON_SAFE_VALUE_RE.fullmatch(val)
            or (allow_keeper_uri and _JSON_KEEPER_VALUE_RE.fullmatch(val))
        )

    if original_line is not None:
        parsed_orig = _parse_json_line_node(original_line, label="json original line")
        if parsed_orig is None:
            return False
        orig_is_container, orig_node = parsed_orig
        if orig_is_container != new_is_container:
            return False
        replaced_count = 0

        def _match_shape(orig: Any, new: Any) -> bool:
            nonlocal replaced_count
            if isinstance(orig, dict) and isinstance(new, dict):
                if set(orig.keys()) != set(new.keys()):
                    return False
                return all(_match_shape(orig[k], new[k]) for k in orig)
            if isinstance(orig, list) and isinstance(new, list):
                if len(orig) != len(new):
                    return False
                return all(_match_shape(o, n) for o, n in zip(orig, new))
            if type(orig) is type(new) and orig == new:
                return True
            if _is_placeholder(new) and not isinstance(orig, (dict, list)):
                replaced_count += 1
                return True
            return False

        return _match_shape(orig_node, new_node) and replaced_count > 0

    found_ref = False

    def _walk(node: Any) -> None:
        nonlocal found_ref
        if isinstance(node, dict):
            for v in node.values():
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)
        elif _is_placeholder(node):
            found_ref = True

    _walk(new_node)
    return found_ref


_MAKEFILE_NAMES = frozenset({"makefile", "gnumakefile", "bsdmakefile"})
_MAKEFILE_FORBIDDEN_KEYS = frozenset(
    {
        "SHELL",
        "PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "MAKE",
        "MAKEFLAGS",
        "GNUMAKEFLAGS",
        "MFLAGS",
        "ENV",
        "BASH_ENV",
        "PYTHONPATH",
        "PYTHONSTARTUP",
    }
)


def _derive_effective_file_type(source_file: str, declared: str) -> str:
    """Derive a trusted file_type from *source_file* so untrusted plans cannot spoof it."""
    if not source_file:
        return declared
    normalized = source_file.replace("\\", "/")
    posix = PurePosixPath(normalized)
    name = posix.name.lower()
    suffix = posix.suffix.lower()
    if suffix == ".pth":
        return "blocked_pth"
    if name in _MAKEFILE_NAMES or suffix == ".mk":
        return "makefile"
    if suffix in _PY_SOURCE_SUFFIXES:
        return "python"
    if suffix in _SH_SOURCE_SUFFIXES:
        return "shell"
    if suffix in _OTHER_CODE_SUFFIXES:
        return "other_code"
    if ".github/workflows/" in f"/{normalized.lower()}" and suffix in {".yml", ".yaml"}:
        return "github_actions"
    if name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
        return "docker_compose"
    if _is_dotenv_rel_path(source_file):
        return "dotenv"
    if suffix == ".json":
        return "json"
    if suffix in {".tf", ".tfvars"}:
        return "terraform"
    if suffix in {".yml", ".yaml"}:
        return "kubernetes_secret" if declared == "kubernetes_secret" else "yaml"
    if suffix == ".toml":
        return "toml"
    if suffix in {".ini", ".cfg", ".conf", ".config"}:
        return "ini"
    if suffix == ".properties":
        return "properties"
    if declared in {"shell", "python", "other_code", "github_actions", "docker_compose"}:
        return "unknown"
    return declared


def _is_forbidden_makefile_kv(line: str) -> bool:
    stripped = line.lstrip(" \t")
    key = stripped.split("=", 1)[0].split(":", 1)[0].strip()
    return key.upper() in _MAKEFILE_FORBIDDEN_KEYS


def _is_allowed_single_line_replacement(
    line: str,
    *,
    file_type: str,
    source_file: str,
    allow_keeper_uri: bool,
    original_line: str | None = None,
) -> bool:
    effective_ft = _derive_effective_file_type(source_file, file_type)
    # Extension/path checks run BEFORE declared file_type so spoofed plans cannot bypass guards.
    if effective_ft == "blocked_pth":
        return False
    if effective_ft == "python":
        py_comment_re = _PY_COMMENT_LINE_URI_RE if allow_keeper_uri else _PY_COMMENT_LINE_RE
        py_sentinel_re = _PY_SENTINEL_LINE_URI_RE if allow_keeper_uri else _PY_SENTINEL_LINE_RE
        return bool(py_comment_re.fullmatch(line) or py_sentinel_re.fullmatch(line))
    if effective_ft == "shell":
        return bool(
            _SHELL_COMMENT_RE.fullmatch(line)
            or _SHELL_EXPORT_RE.fullmatch(line)
            or (allow_keeper_uri and _SHELL_KEEPER_ASSIGN_RE.fullmatch(line))
        )
    if effective_ft == "other_code":
        return bool(_SHELL_COMMENT_RE.fullmatch(line))
    if effective_ft == "json":
        return _is_valid_json_replacement_line(
            line, allow_keeper_uri=allow_keeper_uri, original_line=original_line
        )
    if effective_ft == "dotenv":
        return bool(
            _DOTENV_KSM_LINE_RE.fullmatch(line)
            or (allow_keeper_uri and _DOTENV_KEEPER_LINE_RE.fullmatch(line))
        )
    if effective_ft == "docker_compose":
        return bool(
            _COMPOSE_ENV_LINE_RE.fullmatch(line)
            or (allow_keeper_uri and _COMPOSE_KEEPER_LINE_RE.fullmatch(line))
        )
    if effective_ft == "github_actions":
        return bool(
            _GHA_LINE_RE.fullmatch(line)
            or (allow_keeper_uri and _GHA_KEEPER_LINE_RE.fullmatch(line))
        )
    if effective_ft == "kubernetes_secret":
        return bool(_K8S_SECRET_LINE_RE.fullmatch(line))
    if effective_ft == "yaml":
        return bool(
            _YAML_COMMENT_RE.fullmatch(line)
            or _YAML_KV_LINE_RE.fullmatch(line)
            or (allow_keeper_uri and _YAML_KEEPER_LINE_RE.fullmatch(line))
        )
    if effective_ft == "terraform":
        return bool(
            _SHELL_COMMENT_RE.fullmatch(line)
            or _TF_KV_LINE_RE.fullmatch(line)
            or (allow_keeper_uri and _TF_KEEPER_LINE_RE.fullmatch(line))
        )
    # Generic / ini / properties / toml / makefile / unknown (non-code extensions only)
    generic_kv_re = _GENERIC_KV_LINE_RE if allow_keeper_uri else _GENERIC_KV_ENV_ONLY_RE
    if effective_ft == "makefile":
        if _SHELL_COMMENT_RE.fullmatch(line):
            return True
        if _is_forbidden_makefile_kv(line):
            return False
        return bool(
            generic_kv_re.fullmatch(line)
            or _DOTENV_KSM_LINE_RE.fullmatch(line)
            or (allow_keeper_uri and _DOTENV_KEEPER_LINE_RE.fullmatch(line))
        )
    return bool(
        _SHELL_COMMENT_RE.fullmatch(line)
        or generic_kv_re.fullmatch(line)
        or _DOTENV_KSM_LINE_RE.fullmatch(line)
        or (allow_keeper_uri and _DOTENV_KEEPER_LINE_RE.fullmatch(line))
    )


def _validate_replacement_text(
    replacement: str,
    *,
    file_type: str,
    preserve_source_line: bool,
    label: str,
    source_file: str = "",
    allow_keeper_uri: bool = False,
    original_line: str | None = None,
) -> None:
    """Reject control characters and unrecognized single- or multi-line payloads in replacements."""
    if _REPLACEMENT_CTRL_RE.search(replacement):
        raise ValueError(f"{label} contains forbidden control characters")
    # Allow a single trailing newline only when there are no internal newlines.
    trimmed = replacement[:-1] if replacement.endswith("\n") else replacement
    if "\n" not in trimmed:
        if _is_allowed_single_line_replacement(
            trimmed,
            file_type=file_type,
            source_file=source_file,
            allow_keeper_uri=allow_keeper_uri,
            original_line=original_line,
        ):
            return
        preview = safe_text(trimmed, mode="terminal", allow_newlines=False)
        raise ValueError(f"{label} contains disallowed replacement content: {preview}")
    lines = trimmed.split("\n")
    effective_ft = _derive_effective_file_type(source_file, file_type)
    if effective_ft == "blocked_pth":
        raise ValueError(f"{label} targets blocked .pth file")
    shell_comment_re = _SHELL_COMMENT_URI_RE if allow_keeper_uri else _SHELL_COMMENT_RE
    yaml_kv_re = _YAML_KV_LINE_URI_RE if allow_keeper_uri else _YAML_KV_LINE_RE
    py_comment_re = _PY_COMMENT_LINE_URI_RE if allow_keeper_uri else _PY_COMMENT_LINE_RE
    py_sentinel_re = _PY_SENTINEL_LINE_URI_RE if allow_keeper_uri else _PY_SENTINEL_LINE_RE
    # 1. Shell transformer comment + export/assignment blocks.
    if effective_ft == "shell" and all(
        shell_comment_re.fullmatch(line) or _SHELL_EXPORT_RE.fullmatch(line) for line in lines
    ):
        return
    # 2. Generic (ini/properties/toml/makefile/unknown) comment + single env-ref (or keeper:// URI) line.
    generic_kv_re = _GENERIC_KV_LINE_RE if allow_keeper_uri else _GENERIC_KV_ENV_ONLY_RE
    if (
        effective_ft in {"ini", "properties", "toml", "makefile", "unknown"}
        and len(lines) == 2
        and shell_comment_re.fullmatch(lines[0])
        and generic_kv_re.fullmatch(lines[1])
        and not (effective_ft == "makefile" and _is_forbidden_makefile_kv(lines[1]))
    ):
        return
    # 3. YAML config comment + env-var interpolation (or keeper:// URI) line.
    if (
        effective_ft == "yaml"
        and len(lines) == 2
        and _YAML_COMMENT_RE.fullmatch(lines[0])
        and yaml_kv_re.fullmatch(lines[1])
    ):
        return
    # 4. Terraform comment + data.ksm_secret reference line.
    if (
        effective_ft == "terraform"
        and len(lines) == 2
        and shell_comment_re.fullmatch(lines[0])
        and _TF_KV_LINE_RE.fullmatch(lines[1])
    ):
        return
    # 5. Python transformer comment lines + PRESERVE_SOURCE_LINE_SENTINEL.
    if (preserve_source_line or effective_ft == "python") and len(lines) >= 2:
        if all(py_comment_re.fullmatch(line) for line in lines[:-1]) and (
            py_sentinel_re.fullmatch(lines[-1])
        ):
            return
    # 6. Dotenv multi-assignment split lines.
    if effective_ft == "dotenv" and all(
        _DOTENV_KSM_LINE_RE.fullmatch(line)
        or _DOTENV_SAFE_PLAIN_LINE_RE.fullmatch(line)
        or (allow_keeper_uri and _DOTENV_KEEPER_LINE_RE.fullmatch(line))
        for line in lines
    ):
        return
    raise ValueError(f"{label} contains disallowed multi-line content")


_SAFE_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_KEY_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")
_SAFE_TITLE_RE = re.compile(r"^[A-Za-z0-9_.:/\- ]{1,200}$")
_KSM_ENV_REFS_LINE_RE = re.compile(r"^REFERENCES = (\{.*\})$", re.MULTILINE)
_KSM_INIT_ENTRY_RE = re.compile(
    r"^    '([A-Za-z_][A-Za-z0-9_]*)',  # KSM: ([A-Za-z0-9_.-]{1,128})$"
)
_ROTATE_CHECK_RE = re.compile(
    r'^\s*: "\$\{([A-Za-z_][A-Za-z0-9_]*):\?Load this value with the Keeper Action in an earlier step\}"$'
)
_GENERATED_EXTRA_MARKERS = (
    "# Generated by keeper-manifest migrate.",
    '"""KSM initialization module - generated by keeper-manifest migrate.',
    "# rotate-github-secrets.sh - generated by keeper-manifest migrate",
    "# ksm-provider.tf - generated by keeper-manifest migrate",
    "# Generated environment extension. Attach it to the intended services before use.",
    "# .env.ksm-template - fill from KSM or use keeper-manifest run",
    "# Insert before steps needing these variables, in each job.",
    "# Replace the KSM config secret name and logical Keeper handles with real UIDs before applying.",
    "# STAGING DRAFT (C321): replace ks_uid and every unresolved keeper_uid_ref alias with a canonical 22-char native Keeper record UID before loading or applying.",
)


def _resolve_git_dirs(project_root: Path) -> tuple[Path, Path] | None:
    """Resolve ``(git_dir, common_dir)`` for a repo or linked worktree without invoking git."""
    dot_git = project_root / ".git"
    if is_symlink_or_junction(dot_git) or not dot_git.exists():
        return None
    if dot_git.is_dir():
        return dot_git, dot_git
    if not dot_git.is_file():
        return None
    try:
        raw = read_text_limited(
            dot_git,
            max_bytes=4096,
            label="gitdir file",
            limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
        ).strip()
    except (OSError, ValueError):
        return None
    if not raw.lower().startswith("gitdir:") or "\x00" in raw or "\n" in raw or "\r" in raw:
        return None
    gitdir_str = raw.split(":", 1)[1].strip()
    if not gitdir_str:
        return None
    git_dir_raw = Path(gitdir_str).expanduser()
    if not git_dir_raw.is_absolute():
        git_dir_raw = project_root / git_dir_raw
    if is_symlink_or_junction(git_dir_raw):
        return None
    git_dir = git_dir_raw.resolve(strict=False)
    if is_symlink_or_junction(git_dir) or not git_dir.is_dir():
        return None
    common_dir = git_dir
    commondir_file = git_dir / "commondir"
    if not is_symlink_or_junction(commondir_file) and commondir_file.is_file():
        try:
            cd_raw = read_text_limited(
                commondir_file,
                max_bytes=4096,
                label="git commondir file",
                limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
            ).strip()
        except (OSError, ValueError):
            cd_raw = ""
        if cd_raw and "\x00" not in cd_raw and "\n" not in cd_raw and "\r" not in cd_raw:
            cd_path = Path(cd_raw).expanduser()
            if not cd_path.is_absolute():
                cd_path = git_dir / cd_path
            if not is_symlink_or_junction(cd_path):
                cd_resolved = cd_path.resolve(strict=False)
                if not is_symlink_or_junction(cd_resolved) and cd_resolved.is_dir():
                    common_dir = cd_resolved
    return git_dir, common_dir


def _unquote_git_config_value(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner = value[1:-1]
        out: list[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                out.append({"n": "\n", "t": "\t", "b": "\b"}.get(nxt, nxt))
                i += 2
            else:
                out.append(ch)
                i += 1
        return "".join(out)
    return value


def _read_git_core_config(project_root: Path) -> configparser.ConfigParser | None:
    git_dirs = _resolve_git_dirs(project_root)
    if git_dirs is None:
        return None
    git_dir, common_dir = git_dirs
    cfg_files = [common_dir / "config"]
    if git_dir != common_dir:
        cfg_files.append(git_dir / "config")
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    loaded = False
    for cfg_file in cfg_files:
        if is_symlink_or_junction(cfg_file) or not cfg_file.is_file():
            continue
        try:
            cfg_text = read_text_limited(
                cfg_file,
                max_bytes=256 * 1024,
                label="git config",
                limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
            )
            parser.read_string(cfg_text)
            loaded = True
        except (OSError, ValueError, configparser.Error):
            continue
    return parser if loaded else None


def _git_ignore_case(project_root: Path) -> bool:
    parser = _read_git_core_config(project_root)
    if parser is not None and parser.has_option("core", "ignorecase"):
        raw = _unquote_git_config_value(parser.get("core", "ignorecase")).lower()
        if raw in {"true", "yes", "on", "1"}:
            return True
        if raw in {"false", "no", "off", "0"}:
            return False
    return sys.platform in {"darwin", "win32"}


def _read_git_hooks_path(project_root: Path) -> Path | None:
    """Return resolved custom ``core.hooksPath`` from ``.git/config`` without invoking git."""
    parser = _read_git_core_config(project_root)
    if parser is None or not parser.has_option("core", "hookspath"):
        return None
    raw_hooks = _unquote_git_config_value(parser.get("core", "hookspath"))
    if not raw_hooks or "\x00" in raw_hooks:
        return None
    hooks_candidate = Path(raw_hooks).expanduser()
    if not hooks_candidate.is_absolute():
        hooks_candidate = project_root / hooks_candidate
    return hooks_candidate.resolve(strict=False)


def _reject_git_hooks_path_target(
    target: Path,
    *,
    custom_hooks_dir: Path | None,
    ignore_case: bool = False,
    label: str,
) -> None:
    if custom_hooks_dir is None:
        return
    resolved_str = str(target.resolve(strict=False))
    hooks_str = str(custom_hooks_dir)
    if ignore_case:
        resolved_str = resolved_str.lower()
        hooks_str = hooks_str.lower()
    else:
        resolved_str = os.path.normcase(resolved_str)
        hooks_str = os.path.normcase(hooks_str)
    try:
        Path(resolved_str).relative_to(Path(hooks_str))
    except ValueError:
        return
    raise ValueError(f"{label} targets configured git core.hooksPath directory: {target}")


def _is_dotenv_rel_path(rel_posix: str) -> bool:
    leaf = PurePosixPath(rel_posix).name.lower()
    return leaf == ".env" or leaf.startswith(".env.")


def _parse_gitignore_line(raw_line: str) -> tuple[bool, bool, bool, str] | None:
    """Parse one gitignore line into ``(negated, dir_only, anchored, pattern)``."""
    line = raw_line.rstrip("\r\n")
    # Strip trailing unescaped spaces.
    end = len(line)
    while end > 0 and line[end - 1] == " ":
        bs = 0
        idx = end - 2
        while idx >= 0 and line[idx] == "\\":
            bs += 1
            idx -= 1
        if bs % 2 == 1:
            break
        end -= 1
    line = line[:end]
    if not line or line.startswith("#"):
        return None
    negated = False
    if line.startswith("!"):
        negated = True
        line = line[1:]
    elif line.startswith(r"\#") or line.startswith(r"\!"):
        line = line[1:]
    if not line:
        return None
    dir_only = line.endswith("/")
    if dir_only:
        line = line[:-1]
    if not line:
        return None
    anchored = line.startswith("/") or "/" in line
    if line.startswith("/"):
        line = line[1:]
    if not line:
        return None
    return negated, dir_only, anchored, line


def _gitignore_glob_to_regex(
    pattern: str, *, anchored: bool, ignore_case: bool = False
) -> re.Pattern[str] | None:
    """Translate a gitignore glob pattern (without leading/trailing slash) to a regex."""
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            out.append(re.escape(pattern[i + 1]))
            i += 2
        elif ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if (i == 0 or pattern[i - 1] == "/") and i + 2 < n and pattern[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                elif i + 2 == n:
                    out.append(".*")
                    i += 2
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape("["))
                i += 1
            else:
                cls = pattern[i + 1 : j]
                if cls.startswith("!"):
                    cls = "^" + cls[1:]
                cls = cls.replace("\\", "\\\\")
                out.append(f"[{cls}]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    body = "".join(out)
    regex = f"^{body}$" if anchored else f"(?:^|/){body}$"
    flags = re.IGNORECASE if ignore_case else 0
    try:
        return re.compile(regex, flags)
    except re.error:
        return None


def _load_gitignore_rules(
    ignore_file: Path, base_rel: str, *, ignore_case: bool = False
) -> list[tuple[str, bool, bool, re.Pattern[str]]]:
    """Read a ``.gitignore`` / ``.git/info/exclude`` file safely without invoking git."""
    if is_symlink_or_junction(ignore_file) or not ignore_file.is_file():
        return []
    try:
        text = read_text_limited(
            ignore_file,
            max_bytes=256 * 1024,
            label="gitignore file",
            limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
        )
    except (OSError, ValueError):
        return []
    rules: list[tuple[str, bool, bool, re.Pattern[str]]] = []
    for raw_line in text.splitlines():
        parsed = _parse_gitignore_line(raw_line)
        if parsed is None:
            continue
        negated, dir_only, anchored, pattern = parsed
        compiled = _gitignore_glob_to_regex(pattern, anchored=anchored, ignore_case=ignore_case)
        if compiled is None:
            continue
        rules.append((base_rel, negated, dir_only, compiled))
    return rules


def _match_gitignore_rules(
    rules: list[tuple[str, bool, bool, re.Pattern[str]]],
    rel_posix: str,
    *,
    is_dir: bool,
) -> bool:
    ignored = False
    for base_rel, negated, dir_only, regex in rules:
        if dir_only and not is_dir:
            continue
        if base_rel:
            prefix = base_rel + "/"
            if not rel_posix.startswith(prefix):
                continue
            target = rel_posix[len(prefix) :]
        else:
            target = rel_posix
        if regex.search(target) is not None:
            ignored = not negated
    return ignored


def _reject_gitignored_source(rel_posix: str, project_root: Path, *, label: str) -> None:
    """Refuse git-ignored ``source_file`` targets except ``.env`` / ``.env.*`` files."""
    if _is_dotenv_rel_path(rel_posix):
        return
    git_dirs = _resolve_git_dirs(project_root)
    if git_dirs is None:
        return
    git_dir, common_dir = git_dirs
    ignore_case = _git_ignore_case(project_root)
    rules: list[tuple[str, bool, bool, re.Pattern[str]]] = []
    rules.extend(
        _load_gitignore_rules(common_dir / "info" / "exclude", "", ignore_case=ignore_case)
    )
    if git_dir != common_dir:
        rules.extend(
            _load_gitignore_rules(git_dir / "info" / "exclude", "", ignore_case=ignore_case)
        )
    rules.extend(_load_gitignore_rules(project_root / ".gitignore", "", ignore_case=ignore_case))
    parts = PurePosixPath(rel_posix).parts
    # Load nested .gitignore files from root down to source.parent.
    current = project_root
    prefix_parts: list[str] = []
    for part in parts[:-1]:
        current = current / part
        prefix_parts.append(part)
        if is_symlink_or_junction(current) or not current.is_dir():
            break
        rules.extend(
            _load_gitignore_rules(
                current / ".gitignore", "/".join(prefix_parts), ignore_case=ignore_case
            )
        )
    if not rules:
        return
    # Per gitignore semantics, if an ancestor directory is ignored, descendants stay ignored.
    for idx in range(1, len(parts)):
        ancestor = "/".join(parts[:idx])
        if _match_gitignore_rules(rules, ancestor, is_dir=True):
            raise ValueError(f"{label} targets a git-ignored file: {rel_posix!r}")
    if _match_gitignore_rules(rules, rel_posix, is_dir=False):
        raise ValueError(f"{label} targets a git-ignored file: {rel_posix!r}")


def _can_overwrite_generated_extra(dest: Path, verified_content: str) -> bool:
    """Allow idempotent updates only for identical or previously generated extra files."""
    try:
        existing = read_text_limited(
            dest,
            max_bytes=1 * 1024 * 1024,
            label="existing extra_files target",
            limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
        )
    except (OSError, ValueError):
        return False
    if existing == verified_content:
        return True
    head = "\n".join(existing.splitlines()[:4])
    return any(marker in head for marker in _GENERATED_EXTRA_MARKERS)


def _dummy_candidate(key_name: str, env_var: str, uid_ref: str, title: str = "") -> Any:
    from keeper_manifest.migrate.scanner import CredentialCandidate  # noqa: PLC0415

    return CredentialCandidate(
        file=Path("placeholder"),
        line_number=1,
        col=1,
        key_name=key_name,
        value_preview="",
        confidence=1.0,
        pattern_type="generic",
        file_type="unknown",
        context="",
        severity="HIGH",
        suggested_uid_ref=uid_ref,
        suggested_env_var=env_var,
        suggested_title=title or uid_ref,
    )


def _verify_extra_file_content(rel_posix: str, content: str) -> None:
    """Verify ``extra_files`` content byte-for-byte against the local generator output.

    Untrusted rewrite plans must never supply arbitrary script or source code in
    ``extra_files``: every allowed artifact is re-rendered locally from strictly
    validated identifiers and rejected on any mismatch.
    """
    from keeper_manifest.migrate.transformers.docker_compose import (  # noqa: PLC0415
        _render_compose_override,
        _render_env_template,
    )
    from keeper_manifest.migrate.transformers.dotenv import _render_ksm_env_sh  # noqa: PLC0415
    from keeper_manifest.migrate.transformers.github_actions import (  # noqa: PLC0415
        _render_ksm_action_step,
        _render_rotate_script,
    )
    from keeper_manifest.migrate.transformers.python_code import (
        _render_ksm_init_py,  # noqa: PLC0415
    )
    from keeper_manifest.migrate.transformers.terraform import (
        _render_ksm_terraform,  # noqa: PLC0415
    )

    leaf = PurePosixPath(rel_posix).name
    expected: str | None = None

    if rel_posix == "ksm-env.sh":
        match = _KSM_ENV_REFS_LINE_RE.search(content)
        if not match:
            raise ValueError("extra_files 'ksm-env.sh' does not match generated template")
        try:
            expr = ast.parse(match.group(1), mode="eval")
        except SyntaxError as exc:
            raise ValueError("extra_files 'ksm-env.sh' has invalid REFERENCES mapping") from exc
        if not isinstance(expr.body, ast.Dict) or not expr.body.keys:
            raise ValueError("extra_files 'ksm-env.sh' REFERENCES must be a non-empty mapping")
        refs: dict[str, str] = {}
        for k_node, v_node in zip(expr.body.keys, expr.body.values):
            if (
                not isinstance(k_node, ast.Constant)
                or not isinstance(k_node.value, str)
                or not isinstance(v_node, ast.Constant)
                or not isinstance(v_node.value, str)
            ):
                raise ValueError("extra_files 'ksm-env.sh' REFERENCES must map strings to strings")
            k, v = k_node.value, v_node.value
            if k in refs:
                raise ValueError(f"extra_files 'ksm-env.sh' duplicate env var name: {k!r}")
            if not _SAFE_ENV_NAME_RE.fullmatch(k):
                raise ValueError(f"extra_files 'ksm-env.sh' invalid env var name: {k!r}")
            from keeper_manifest.core.boundaries.env_export import (
                validate_export_var_name,  # noqa: PLC0415
            )

            validate_export_var_name(k, context="ksm-env.sh")
            if not _UID_MAP_VAL_RE.fullmatch(v):
                raise ValueError(f"extra_files 'ksm-env.sh' invalid uid_ref: {v!r}")
            refs[k] = v
        expected = _render_ksm_env_sh(list(refs.keys()), list(refs.values()))

    elif leaf == "ksm_init.py":
        lines = content.splitlines()
        try:
            start = lines.index("_KSM_ENV_VARS = [") + 1
            end = lines.index("]", start)
        except ValueError as exc:
            raise ValueError(
                f"extra_files {rel_posix!r} does not match generated template"
            ) from exc
        pairs: list[tuple[str, str]] = []
        block = lines[start:end]
        if block == ["    # (no env vars)"]:
            pairs = []
        else:
            for item in block:
                m = _KSM_INIT_ENTRY_RE.fullmatch(item)
                if not m:
                    raise ValueError(
                        f"extra_files {rel_posix!r} contains unexpected _KSM_ENV_VARS entry"
                    )
                pairs.append((m.group(1), m.group(2)))
        expected = _render_ksm_init_py(pairs)

    elif rel_posix == "scripts/rotate-github-secrets.sh":
        env_vars = [
            m.group(1)
            for line in content.splitlines()
            if (m := _ROTATE_CHECK_RE.fullmatch(line)) is not None
        ]
        if not env_vars:
            raise ValueError(
                "extra_files 'scripts/rotate-github-secrets.sh' does not match generated template"
            )
        expected = _render_rotate_script([_dummy_candidate(v, v, v) for v in env_vars])

    elif rel_posix == "ksm-action-step.yml":
        header = (
            "# Insert before steps needing these variables, in each job.\n"
            "# Replace logical record references with real UIDs from uid-map.yaml.\n"
            "# https://docs.keeper.io/keeperpam/secrets-manager/integrations/github-actions\n"
            "# env: destinations persist into subsequent steps and values are masked.\n"
        )
        if not content.startswith(header):
            raise ValueError("extra_files 'ksm-action-step.yml' header mismatch")
        parsed = yaml_safe_load_unique(content[len(header) :])
        if (
            not isinstance(parsed, list)
            or len(parsed) != 1
            or not isinstance(parsed[0], dict)
            or not isinstance(parsed[0].get("with"), dict)
        ):
            raise ValueError("extra_files 'ksm-action-step.yml' invalid structure")
        secrets_str = parsed[0]["with"].get("secrets")
        if not isinstance(secrets_str, str) or not secrets_str.strip():
            raise ValueError("extra_files 'ksm-action-step.yml' missing secrets block")
        candidates = []
        for sline in secrets_str.splitlines():
            m = re.fullmatch(
                r"([A-Za-z0-9_.-]{1,128})/field/password > env:([A-Za-z_][A-Za-z0-9_]*)",
                sline,
            )
            if not m:
                raise ValueError(
                    f"extra_files 'ksm-action-step.yml' invalid secret mapping: {sline!r}"
                )
            candidates.append(_dummy_candidate(m.group(2), m.group(2), m.group(1)))
        expected = _render_ksm_action_step(candidates)

    elif rel_posix == "docker-compose.ksm-override.yml":
        header = (
            "# Generated environment extension. Attach it to the intended services before use.\n"
        )
        if not content.startswith(header):
            raise ValueError("extra_files 'docker-compose.ksm-override.yml' header mismatch")
        parsed = yaml_safe_load_unique(content[len(header) :])
        env_list = (
            parsed.get("x-ksm-managed", {}).get("environment")
            if isinstance(parsed, dict) and isinstance(parsed.get("x-ksm-managed"), dict)
            else None
        )
        if not isinstance(env_list, list) or not env_list:
            raise ValueError("extra_files 'docker-compose.ksm-override.yml' invalid structure")
        candidates = []
        for entry in env_list:
            if not isinstance(entry, str):
                raise ValueError("extra_files 'docker-compose.ksm-override.yml' invalid entry")
            m = re.fullmatch(
                r"([A-Za-z_][A-Za-z0-9_.-]{0,127})=\$\{([A-Za-z_][A-Za-z0-9_]*)\}", entry
            )
            if not m:
                raise ValueError(
                    f"extra_files 'docker-compose.ksm-override.yml' invalid mapping: {entry!r}"
                )
            candidates.append(_dummy_candidate(m.group(1), m.group(2), m.group(2)))
        expected = _render_compose_override(candidates)

    elif rel_posix == ".env.ksm-template":
        lines = content.splitlines()
        if (
            not lines
            or lines[0] != "# .env.ksm-template - fill from KSM or use keeper-manifest run"
        ):
            raise ValueError("extra_files '.env.ksm-template' header mismatch")
        rest = lines[1:]
        if not rest or len(rest) % 2 != 0:
            raise ValueError("extra_files '.env.ksm-template' invalid structure")
        candidates = []
        for i in range(0, len(rest), 2):
            m_ref = re.fullmatch(r"# KSM record: ([A-Za-z0-9_.-]{1,128})", rest[i])
            m_key = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_.-]{0,127})=", rest[i + 1])
            if not m_ref or not m_key:
                raise ValueError("extra_files '.env.ksm-template' invalid entry")
            candidates.append(_dummy_candidate(m_key.group(1), m_key.group(1), m_ref.group(1)))
        expected = _render_env_template(candidates)

    elif rel_posix == "ksm-provider.tf":
        var_matches = re.findall(
            r'variable "([A-Za-z0-9_-]+)_uid" \{\n  description = "KSM record UID for ([^"\\\n]{1,200})"\n',
            content,
        )
        data_matches = re.findall(r'data "ksm_secret" "([A-Za-z0-9_-]+)"', content)
        if not var_matches or [u for u, _ in var_matches] != data_matches:
            raise ValueError("extra_files 'ksm-provider.tf' does not match generated template")
        candidates = []
        for uid_key, title in var_matches:
            if not _UID_MAP_VAL_RE.fullmatch(uid_key) or not _SAFE_TITLE_RE.fullmatch(title):
                raise ValueError("extra_files 'ksm-provider.tf' contains invalid identifier")
            env_placeholder = re.sub(r"[^A-Za-z0-9_]", "_", uid_key).upper()
            candidates.append(_dummy_candidate(uid_key, env_placeholder, uid_key, title=title))
        expected = _render_ksm_terraform(candidates)

    elif _K8S_ESO_FILENAME_RE.fullmatch(leaf):
        from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1  # noqa: PLC0415
        from keeper_manifest.migrate.transformers.kubernetes import (  # noqa: PLC0415
            K8S_ESO_RESOLVED_HEADER,
            K8S_ESO_STAGING_HEADER,
        )

        if content.startswith(K8S_ESO_RESOLVED_HEADER):
            header = K8S_ESO_RESOLVED_HEADER
            parsed = yaml_safe_load_unique(content[len(header) :])
            if not isinstance(parsed, dict):
                raise ValueError(f"extra_files {rel_posix!r} must be a YAML mapping")
            manifest = K8sEsoManifestV1.model_validate(parsed)
            expected = header + yaml.safe_dump(
                manifest.model_dump(by_alias=True, exclude_none=True), sort_keys=False
            )
        elif content.startswith(K8S_ESO_STAGING_HEADER):
            header = K8S_ESO_STAGING_HEADER
            parsed = yaml_safe_load_unique(content[len(header) :])
            if not isinstance(parsed, dict):
                raise ValueError(f"extra_files {rel_posix!r} must be a YAML mapping")
            if set(parsed.keys()) != {"schema", "eso_stores", "external_secrets"}:
                raise ValueError(f"extra_files {rel_posix!r} staging keys invalid")
            if parsed.get("schema") != "keeper-k8s-eso.v1":
                raise ValueError(f"extra_files {rel_posix!r} staging schema invalid")
            stores = parsed.get("eso_stores")
            secrets = parsed.get("external_secrets")
            if not isinstance(stores, list) or not isinstance(secrets, list):
                raise ValueError(f"extra_files {rel_posix!r} staging lists invalid")
            alias_re = re.compile(r"^[A-Za-z0-9_.:-]+$")
            for store in stores:
                if not isinstance(store, dict) or set(store.keys()) != {
                    "name",
                    "ks_uid",
                    "namespace",
                    "allowed_namespaces",
                }:
                    raise ValueError(f"extra_files {rel_posix!r} staging eso_store invalid")
                if not (
                    isinstance(store["name"], str)
                    and store["name"]
                    and isinstance(store["ks_uid"], str)
                    and store["ks_uid"]
                    and isinstance(store["namespace"], str)
                    and store["namespace"]
                    and isinstance(store["allowed_namespaces"], list)
                    and store["allowed_namespaces"]
                    and all(isinstance(ns, str) and ns for ns in store["allowed_namespaces"])
                ):
                    raise ValueError(f"extra_files {rel_posix!r} staging eso_store fields invalid")
            for es in secrets:
                if not isinstance(es, dict) or set(es.keys()) != {
                    "name",
                    "store_ref",
                    "target_k8s_secret",
                    "namespace",
                    "data",
                }:
                    raise ValueError(f"extra_files {rel_posix!r} staging external_secret invalid")
                data_rows = es.get("data")
                if not isinstance(data_rows, list) or not data_rows:
                    raise ValueError(f"extra_files {rel_posix!r} staging data list invalid")
                for row in data_rows:
                    if not isinstance(row, dict) or set(row.keys()) != {
                        "keeper_uid_ref",
                        "remote_key",
                        "property",
                    }:
                        raise ValueError(f"extra_files {rel_posix!r} staging data item invalid")
                    if not (
                        isinstance(row["keeper_uid_ref"], str)
                        and alias_re.fullmatch(row["keeper_uid_ref"])
                        and isinstance(row["remote_key"], str)
                        and row["remote_key"]
                        and isinstance(row["property"], str)
                        and row["property"]
                    ):
                        raise ValueError(f"extra_files {rel_posix!r} staging data values invalid")
            expected = header + yaml.safe_dump(parsed, sort_keys=False)
        else:
            raise ValueError(f"extra_files {rel_posix!r} header mismatch")

    else:
        raise ValueError(f"extra_files path has no local generator verifier: {rel_posix!r}")

    if content != expected:
        raise ValueError(
            f"extra_files content for {rel_posix!r} does not match locally generated template"
        )


def _validate_extra_file_path(
    rel_path: str,
    *,
    source_file: str | None = None,
    source_root: Path | None = None,
) -> None:
    """Restrict ``extra_files`` keys to the exact allowlist of generated artifacts.

    A rewrite plan can arrive in an untrusted pull request. Confinement to the
    project root is not sufficient on its own: writing to `.git/hooks/pre-commit`
    or `node_modules/pkg/index.js` stays inside the root and executes attacker code.
    """
    candidate = validate_repo_write_target(
        rel_path,
        label="extra_files path",
        allow_dot_filenames=frozenset({".env.ksm-template"}),
        allow_github_workflows=False,
    )
    posix_str = candidate.as_posix()
    if posix_str in _ALLOWED_EXTRA_ROOT_PATHS:
        return
    leaf = candidate.name
    if leaf == "ksm_init.py" or (_K8S_ESO_FILENAME_RE.fullmatch(leaf) and ".." not in leaf):
        if source_file is not None and source_root is not None:
            raw_src = Path(source_file)
            if raw_src.is_absolute():
                try:
                    src_rel = raw_src.relative_to(source_root.expanduser().resolve())
                except ValueError:
                    src_rel = raw_src.relative_to(source_root.expanduser().absolute())
            else:
                src_rel = raw_src
            expected_parent = PurePosixPath(src_rel.as_posix().replace("\\", "/")).parent
            if candidate.parent != expected_parent:
                raise ValueError(
                    f"extra_files path {rel_path!r} must reside in declaring source directory "
                    f"{expected_parent.as_posix()!r}"
                )
        return
    raise ValueError(
        f"extra_files path is not an allowed generated migration artifact: {rel_path!r}"
    )


def _apply_file_rewrites(
    source: Path,
    line_rewrites: list[dict[str, Any]],
    *,
    backup: bool,
    source_text: str | None = None,
    project_root: Path | None = None,
    orig_mode: int | None = None,
    explicit_sddl: str | None = None,
    explicit_owner_sid: str | None = None,
) -> bool:
    current_text = (
        source_text
        if source_text is not None
        else read_text_limited(
            source,
            max_bytes=10 * 1024 * 1024,
            label="migration source file",
            limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
        )
    )
    backup_created = False
    created_backup: Path | None = None
    if backup:
        backup_path = source.with_name(source.name + ".ksm-backup")
        if is_symlink_or_junction(backup_path):
            raise ValueError("rewrite backup path is a symlink")
        if project_root is not None:
            reject_symlink_ancestors(backup_path, project_root, label="rewrite backup")
        backup_exists = False
        if os.name == "nt":
            from keeper_manifest.core.boundaries import _win_ntfs  # noqa: PLC0415

            if not _win_ntfs.is_available():
                raise PermissionError(
                    "Windows NT handle helpers are unavailable; refusing to create backup "
                    "without a protected private DACL"
                )
            _canon_parent, parent_handle, _parent_st = _win_ntfs.open_dir_handle_no_follow(
                backup_path.parent, label="rewrite backup"
            )
            try:
                _win_ntfs.write_child_bytes_exclusive(
                    parent_handle,
                    backup_path.name,
                    current_text.encode("utf-8"),
                    label="rewrite backup",
                    private=True,
                )
                backup_created = True
                created_backup = backup_path
            except FileExistsError:
                backup_exists = True
            finally:
                _win_ntfs.close_handle(parent_handle)
        else:
            try:
                write_text_exclusive(backup_path, current_text, mode=0o600)
                backup_created = True
                created_backup = backup_path
            except FileExistsError:
                backup_exists = True
        if backup_exists:
            if is_symlink_or_junction(backup_path):
                raise ValueError("rewrite backup path is a symlink")
            atomic_write_text(backup_path, current_text, mode=0o600, root=project_root)

    lines = current_text.splitlines(keepends=True)
    rewrite_map: dict[int, dict[str, Any]] = {}
    for rw in line_rewrites:
        lineno = int(rw["line_number"])
        if lineno in rewrite_map:
            raise ValueError(f"conflicting duplicate line_rewrites on {source}:{lineno}")
        rewrite_map[lineno] = rw

    new_lines: list[str] = []
    for i, line in enumerate(lines, start=1):
        if i in rewrite_map:
            rw = rewrite_map[i]
            replacement = str(rw["replacement"])
            if rw.get("preserve_source_line") or PRESERVE_SOURCE_LINE_SENTINEL in replacement:
                orig_clean = line.rstrip("\r\n")
                replacement = replacement.replace(PRESERVE_SOURCE_LINE_SENTINEL, orig_clean)
            new_lines.append(replacement.rstrip("\n") + "\n")
        else:
            new_lines.append(line)

    try:
        if orig_mode is None:
            src_lstat = source.lstat()
            if stat.S_ISLNK(src_lstat.st_mode) or is_symlink_or_junction(source):
                raise ValueError(f"rewrite source_file is a symlink or junction: {source}")
            effective_mode = stat.S_IMODE(src_lstat.st_mode)
        else:
            effective_mode = orig_mode
        if os.name == "nt" and explicit_sddl is not None:
            atomic_write_text(
                source,
                "".join(new_lines),
                mode=0o666,
                root=project_root,
                explicit_sddl=explicit_sddl,
                explicit_owner_sid=explicit_owner_sid,
            )
        else:
            atomic_write_text(
                source,
                "".join(new_lines),
                mode=effective_mode,
                root=project_root,
            )
    except BaseException:
        if created_backup is not None:
            # Use module-level km_fs.

            try:
                backup_allow = (
                    frozenset({created_backup.name})
                    if created_backup.name.endswith(".ksm-backup")
                    else frozenset()
                )
                with km_fs.WorkspaceRoot(
                    created_backup.parent, label="rewriter backup cleanup"
                ) as cleanup_root:
                    km_fs.unlink_if_exists(
                        cleanup_root,
                        created_backup.name,
                        label="rewriter backup",
                        allow_dot_filenames=backup_allow,
                    )
            except (OSError, ValueError, RuntimeError) as cleanup_exc:
                _logger.warning(
                    "Failed to remove temporary migration backup (%s)",
                    type(cleanup_exc).__name__,
                )
        raise
    return backup_created


def _substitute_uids(
    line_rewrites: list[dict[str, Any]],
    uid_map: dict[str, str],
) -> list[dict[str, Any]]:
    """Replace uid_ref placeholders with actual KSM UIDs in replacement strings."""
    result = []
    for rw in line_rewrites:
        uid_ref = str(rw.get("uid_ref", "")).strip()
        if not uid_ref:
            raise ValueError("incomplete uid-map for notation mode: rewrite entry missing uid_ref")
        _validate_ref_value(uid_ref, label="uid_ref")
        actual_uid = uid_map.get(uid_ref, "")
        if _is_placeholder_uid(actual_uid):
            raise ValueError(
                f"incomplete uid-map for notation mode: missing concrete UID for {uid_ref!r}"
            )
        _validate_ref_value(actual_uid, label="uid_map value")
        if uid_ref in rw.get("replacement", ""):
            rw = dict(rw)
            replacement = rw["replacement"].replace(uid_ref, actual_uid)
            if "=  # KSM-managed:" in replacement:
                replacement = replacement.replace(
                    "=  # KSM-managed:",
                    f"=keeper://{actual_uid}/field/password  # KSM-managed:",
                )
            rw["replacement"] = replacement
            rw["ref_notation"] = rw.get("ref_notation", "").replace(uid_ref, actual_uid)
        result.append(rw)
    return result


def _substitute_keeper_uris(
    line_rewrites: list[dict[str, Any]],
    uid_map: dict[str, str],
    *,
    file_type: str = "unknown",
) -> list[dict[str, Any]]:
    """Rewrite replacement lines to use ``keeper://<uid_or_ref>/field/password`` URIs."""
    import re as _re  # noqa: PLC0415

    result: list[dict[str, Any]] = []
    for rw in line_rewrites:
        rw_copy = dict(rw)
        uid_ref = str(rw_copy.get("uid_ref") or "").strip()
        _validate_ref_value(uid_ref, label="uid_ref")
        target_uid = uid_map.get(uid_ref) or uid_ref or "RECORD_UID"
        _validate_ref_value(target_uid, label="uid_map value")
        keeper_uri = f"keeper://{target_uid}/field/password"
        replacement = str(rw_copy.get("replacement") or "")
        if file_type == "json" and rw_copy.get("substitutions"):
            for placeholder, reference in rw_copy["substitutions"].items():
                _validate_ref_value(str(reference), label="substitutions value")
                value = uid_map.get(reference) or reference
                _validate_ref_value(str(value), label="uid_map value")
                replacement = replacement.replace(
                    json.dumps(placeholder), json.dumps(f"keeper://{value}/field/password")
                )
        elif file_type in ("properties", "ini", "toml", "unknown") and rw_copy.get("substitutions"):
            for placeholder, reference in rw_copy["substitutions"].items():
                _validate_ref_value(str(reference), label="substitutions value")
                value = uid_map.get(reference) or reference
                _validate_ref_value(str(value), label="uid_map value")
                replacement = replacement.replace(placeholder, f"keeper://{value}/field/password")
                if reference and value != reference:
                    replacement = replacement.replace(
                        f"# KSM-managed: {reference}", f"# KSM-managed: {value}"
                    )
        elif "=  # KSM-managed:" in replacement:

            def _replace_dotenv_ref(match: re.Match[str]) -> str:
                ref = match.group(1)
                resolved_uid = uid_map.get(ref) or ref
                _validate_ref_value(resolved_uid, label="uid_map value")
                return f"=keeper://{resolved_uid}/field/password  # KSM-managed: {ref}"

            replacement = re.sub(
                r"=  # KSM-managed:\s*([A-Za-z0-9_.-]+)",
                _replace_dotenv_ref,
                replacement,
            )
        elif file_type in ("yaml", "json") and "${{" in replacement:
            replacement = _re.sub(r"\"\$\{\{[^}]+\}\}\"", f'"{keeper_uri}"', replacement)
        elif uid_ref and uid_ref in replacement:
            replacement = replacement.replace(uid_ref, keeper_uri)
        rw_copy["replacement"] = replacement
        rw_copy["ref_notation"] = keeper_uri
        result.append(rw_copy)
    return result


def load_uid_map(uid_map_path: Path) -> dict[str, str]:
    """Load uid-map.yaml → dict of uid_ref → actual_ksm_uid."""
    if not uid_map_path.is_file():
        return {}
    raw = (
        read_yaml_file_limited(
            uid_map_path,
            max_bytes=1_048_576,
            max_depth=64,
            label="UID map",
            byte_limit_name="KEEPER_MANIFEST_MAX_UID_MAP_BYTES",
            depth_limit_name="KEEPER_MANIFEST_MAX_PARSE_DEPTH",
        )
        or {}
    )
    if not isinstance(raw, dict):
        raise ValueError("UID map must be a mapping")
    filtered = {str(k): str(v) for k, v in raw.items() if str(v) != "PASTE_UID_HERE"}
    return _validate_uid_map(filtered, label="uid-map.yaml")
