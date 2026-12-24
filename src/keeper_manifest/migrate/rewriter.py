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

import hashlib
import json
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from keeper_manifest.core.path_guard import atomic_write_text, confined_path
from keeper_manifest.core.resource_limits import (
    read_bytes_limited,
    read_text_limited,
    read_yaml_file_limited,
)
from keeper_manifest.migrate.plan import PRESERVE_SOURCE_LINE_SENTINEL


def apply_plan(
    plan_dir: Path,
    *,
    project_root: Path | None = None,
    uid_map: dict[str, str] | None = None,
    mode: str = "env",  # "env" | "notation" | "keeper-uri"
    dry_run: bool = True,
    backup: bool = True,
    allow_unverified_plan: bool = False,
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
    if uid_map is not None and (
        not isinstance(uid_map, dict)
        or not all(isinstance(k, str) and isinstance(v, str) for k, v in uid_map.items())
    ):
        raise ValueError("uid_map must be a mapping of string keys to string UIDs")

    plan_path = plan_dir / "rewrite-plan.json"
    if not plan_path.is_file():
        raise FileNotFoundError(f"No rewrite-plan.json found in {plan_dir}")

    plan_data = json.loads(
        read_text_limited(
            plan_path,
            max_bytes=5 * 1024 * 1024,
            label="rewrite plan",
            limit_name="KEEPER_MANIFEST_MAX_REWRITE_PLAN_BYTES",
        )
    )
    if not isinstance(plan_data, dict):
        raise ValueError("rewrite plan root must be a JSON object")
    file_plans = _validate_file_plans_shape(plan_data.get("file_plans", []))

    plan_uid_map: dict[str, str] = uid_map or {}
    raw_project_root = project_root.expanduser().absolute()
    project_root = raw_project_root.resolve()
    extras = _prepare_extra_files(file_plans, project_root)

    # Whole-plan read-only preflight: validate confinement, symlinks, duplicate targets/lines,
    # and source/line SHA-256 digests for EVERY file in the plan before creating any backup or
    # modifying any file.
    prepared_rewrites: list[tuple[Path, str | None, list[dict[str, Any]]]] = []
    seen_sources: set[Path] = set()
    for file_plan in file_plans:
        source_value = Path(file_plan["source_file"])
        if source_value.is_absolute():
            try:
                source_value = source_value.relative_to(project_root)
            except ValueError:
                source_value = source_value.relative_to(raw_project_root)
        if not any(part == ".." for part in source_value.parts):
            candidate_unres = project_root / source_value
            if candidate_unres.is_symlink():
                raise ValueError(f"rewrite source path is a symlink: {candidate_unres}")
        source = confined_path(source_value, project_root, label="rewrite source_file")
        if source == project_root:
            raise ValueError(f"rewrite source_file must be a file inside project_root: {source}")
        if source.is_symlink():
            raise ValueError(f"rewrite source path is a symlink: {source}")
        if backup and source.with_name(source.name + ".ksm-backup").is_symlink():
            raise ValueError("rewrite backup path is a symlink")
        if source in seen_sources:
            raise ValueError(f"duplicate file_plan entry for {source}")
        seen_sources.add(source)
        if source in extras:
            raise ValueError(f"extra_files destination collides with rewrite source_file: {source}")
        for rel_path in file_plan.get("extra_files", {}):
            _validate_extra_file_path(rel_path)
            confined_path(rel_path, project_root, label="rewrite extra_files path")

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

        raw_bytes = read_bytes_limited(
            source,
            max_bytes=10 * 1024 * 1024,
            label="rewrite source_file",
            limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
        )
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

        if mode == "keeper-uri":
            line_rewrites = _substitute_keeper_uris(
                line_rewrites,
                plan_uid_map,
                file_type=str(file_plan.get("file_type", "unknown")),
            )
        elif mode == "notation" and plan_uid_map:
            line_rewrites = _substitute_uids(line_rewrites, plan_uid_map)

        prepared_rewrites.append((source, raw_text, line_rewrites))

    changes: list[str] = []
    mutated_files: list[tuple[Path, Path | None, str, int]] = []
    written_extras: list[Path] = []

    try:
        for source, verified_text, line_rewrites in prepared_rewrites:
            if verified_text is None:
                changes.append(f"[SKIP] {source} - file not found")
                continue
            if dry_run:
                changes.append(f"[DRY-RUN] Would rewrite {source} ({len(line_rewrites)} line(s)):")
                for rw in line_rewrites:
                    changes.append(f"  line {rw['line_number']}: {rw.get('note', '')}")
            else:
                orig_mode = stat.S_IMODE(source.stat().st_mode)
                backup_path = source.with_name(source.name + ".ksm-backup") if backup else None
                _apply_file_rewrites(
                    source,
                    line_rewrites,
                    backup=backup,
                    source_text=verified_text,
                )
                mutated_files.append((source, backup_path, verified_text, orig_mode))
                changes.append(f"[DONE] Rewrote {source} ({len(line_rewrites)} line(s))")

        # Write extra files (ksm-env.sh, ksm_init.py, etc.) relative to project_root.
        for dest, content in extras.items():
            if dry_run:
                changes.append(f"[DRY-RUN] Would write extra file: {dest}")
            else:
                existed_before = dest.exists()
                atomic_write_text(dest, content, mode=0o700 if dest.suffix == ".sh" else 0o600)
                if not existed_before:
                    written_extras.append(dest)
                changes.append(f"[DONE] Wrote {dest}")
    except BaseException as commit_exc:
        if not mutated_files and not written_extras:
            raise
        for created_extra in reversed(written_extras):
            try:
                created_extra.unlink(missing_ok=True)
            except OSError:
                pass
        restored_paths: list[str] = []
        unrestored_details: list[str] = []
        for mutated_src, bak_path, fallback_text, orig_mode in reversed(mutated_files):
            try:
                restore_body = (
                    read_text_limited(
                        bak_path,
                        max_bytes=10 * 1024 * 1024,
                        label="migration backup file",
                        limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
                    )
                    if (bak_path is not None and not bak_path.is_symlink() and bak_path.is_file())
                    else fallback_text
                )
                atomic_write_text(mutated_src, restore_body, mode=orig_mode)
                if bak_path is not None:
                    try:
                        bak_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                restored_paths.append(str(mutated_src))
            except OSError as restore_exc:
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
            subs = rw.get("substitutions", {})
            if not isinstance(subs, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in subs.items()
            ):
                raise ValueError(
                    f"file_plans[{idx}].line_rewrites[{r_idx}].substitutions must be a string-to-string mapping"
                )
        validated.append(fp)
    return validated


def _prepare_extra_files(file_plans: list[dict[str, Any]], root: Path) -> dict[Path, str]:
    extras: dict[Path, str] = {}
    references: dict[str, str] = {}
    resolved_root = root.expanduser().resolve()
    for fp in file_plans:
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
            _validate_extra_file_path(path)
            raw_dest = resolved_root / path
            if raw_dest.is_symlink():
                raise ValueError(f"rewrite extra_files path is a symlink: {raw_dest}")
            destination = confined_path(path, resolved_root, label="rewrite extra_files path")
            if destination.is_symlink():
                raise ValueError(f"rewrite extra_files path is a symlink: {destination}")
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


_EXTRA_FILE_SUFFIXES = frozenset(
    {".sh", ".py", ".tf", ".yml", ".yaml", ".json", ".md", ".txt", ".env", ".ps1"}
)


def _validate_extra_file_path(rel_path: str) -> None:
    """Reject `extra_files` keys that target dotted/VCS directories or odd suffixes.

    A rewrite plan can arrive in an untrusted pull request. Confinement to the
    project root is not sufficient on its own: writing an executable file to
    `.git/hooks/pre-commit` stays inside the root but runs on the next commit.
    """
    candidate = PurePosixPath(rel_path.replace("\\", "/"))
    if candidate == PurePosixPath(".env.ksm-template"):
        return
    if candidate.is_absolute():
        raise ValueError(f"extra_files path must be relative: {rel_path!r}")
    for part in candidate.parts:
        if part.startswith("."):
            raise ValueError(f"extra_files path may not traverse dotted directories: {rel_path!r}")
    if candidate.suffix.lower() not in _EXTRA_FILE_SUFFIXES:
        raise ValueError(
            f"extra_files path has unsupported suffix {candidate.suffix!r}: {rel_path!r}"
        )


def _apply_file_rewrites(
    source: Path,
    line_rewrites: list[dict[str, Any]],
    *,
    backup: bool,
    source_text: str | None = None,
) -> None:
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
    created_backup: Path | None = None
    if backup:
        backup_path = source.with_name(source.name + ".ksm-backup")
        if backup_path.is_symlink():
            raise ValueError("rewrite backup path is a symlink")
        existed_backup = backup_path.exists()
        atomic_write_text(backup_path, current_text, mode=0o600)
        if not existed_backup:
            created_backup = backup_path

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
        atomic_write_text(source, "".join(new_lines), mode=stat.S_IMODE(source.stat().st_mode))
    except BaseException:
        if created_backup is not None:
            try:
                created_backup.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _substitute_uids(
    line_rewrites: list[dict[str, Any]],
    uid_map: dict[str, str],
) -> list[dict[str, Any]]:
    """Replace uid_ref placeholders with actual KSM UIDs in replacement strings."""
    result = []
    for rw in line_rewrites:
        uid_ref = rw.get("uid_ref", "")
        actual_uid = uid_map.get(uid_ref, "")
        if actual_uid and uid_ref in rw.get("replacement", ""):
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
        target_uid = uid_map.get(uid_ref) or uid_ref or "RECORD_UID"
        keeper_uri = f"keeper://{target_uid}/field/password"
        replacement = str(rw_copy.get("replacement") or "")
        if file_type == "json" and rw_copy.get("substitutions"):
            for placeholder, reference in rw_copy["substitutions"].items():
                value = uid_map.get(reference) or reference
                replacement = replacement.replace(
                    json.dumps(placeholder), json.dumps(f"keeper://{value}/field/password")
                )
        elif file_type in ("properties", "ini", "toml", "unknown") and rw_copy.get("substitutions"):
            for placeholder, reference in rw_copy["substitutions"].items():
                value = uid_map.get(reference) or reference
                replacement = replacement.replace(placeholder, f"keeper://{value}/field/password")
                if reference and value != reference:
                    replacement = replacement.replace(
                        f"# KSM-managed: {reference}", f"# KSM-managed: {value}"
                    )
        elif "=  # KSM-managed:" in replacement:

            def _replace_dotenv_ref(match: re.Match[str]) -> str:
                ref = match.group(1)
                resolved_uid = uid_map.get(ref) or ref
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
    return {str(k): str(v) for k, v in raw.items() if str(v) != "PASTE_UID_HERE"}
