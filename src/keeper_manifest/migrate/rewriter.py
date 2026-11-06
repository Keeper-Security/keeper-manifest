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

import json
import shutil
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from keeper_manifest.core.path_guard import confined_path
from keeper_manifest.core.resource_limits import read_text_limited


def apply_plan(
    plan_dir: Path,
    *,
    project_root: Path | None = None,
    uid_map: dict[str, str] | None = None,
    mode: str = "env",  # "env" | "notation" | "keeper-uri"
    dry_run: bool = True,
    backup: bool = True,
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
    plan_uid_map: dict[str, str] = uid_map or {}
    project_root = project_root.expanduser().resolve()

    changes: list[str] = []

    for file_plan in plan_data.get("file_plans", []):
        try:
            source_value = Path(str(file_plan["source_file"]))
            if source_value.is_absolute():
                source_value = source_value.relative_to(project_root)
            source = confined_path(source_value, project_root, label="rewrite source_file")
        except ValueError as exc:
            raise ValueError(str(exc)) from exc
        if not source.is_file():
            changes.append(f"[SKIP] {source} - file not found")
            continue

        line_rewrites = file_plan.get("line_rewrites", [])
        if not line_rewrites:
            continue

        # Resolve UID references in the replacement strings if mode=notation or keeper-uri
        if mode == "keeper-uri":
            line_rewrites = _substitute_keeper_uris(
                line_rewrites,
                plan_uid_map,
                file_type=str(file_plan.get("file_type", "unknown")),
            )
        elif mode == "notation" and plan_uid_map:
            line_rewrites = _substitute_uids(line_rewrites, plan_uid_map)

        if dry_run:
            changes.append(f"[DRY-RUN] Would rewrite {source} ({len(line_rewrites)} line(s)):")
            for rw in line_rewrites:
                changes.append(f"  line {rw['line_number']}: {rw['note']}")
        else:
            _apply_file_rewrites(source, line_rewrites, backup=backup)
            changes.append(f"[DONE] Rewrote {source} ({len(line_rewrites)} line(s))")

    # Write extra files (ksm-env.sh, ksm_init.py, etc.).
    #
    # The base directory is `project_root`, not `source.parent`. `extra_files` keys
    # are produced source-root-relative (see `transformers/python_code.py`'s
    # `rel_init`, and `plan.py` which writes them relative to `output_dir`), so
    # basing them on a file's parent double-nested them. It was also reading
    # `source` as a leaked loop variable from the previous loop, which meant the
    # destination depended on whichever `file_plan` happened to be processed last
    # -- and raised `NameError` when the first loop wrote nothing.
    for file_plan in plan_data.get("file_plans", []):
        for rel_path, content in file_plan.get("extra_files", {}).items():
            _validate_extra_file_path(rel_path)
            dest = confined_path(rel_path, project_root, label="rewrite extra_files path")
            if dry_run:
                changes.append(f"[DRY-RUN] Would write extra file: {dest}")
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
                # Only shell helpers need the executable bit. `confined_path` keeps
                # writes inside the project but does not say *which* file may be
                # made executable, so an unrestricted 0o755 let a plan drop an
                # executable payload (e.g. a Git hook) into the working tree.
                dest.chmod(0o755 if dest.suffix == ".sh" else 0o644)
                changes.append(f"[DONE] Wrote {dest}")

    return changes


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
) -> None:
    if backup:
        shutil.copy2(source, str(source) + ".ksm-backup")

    lines = source.read_text(encoding="utf-8").splitlines(keepends=True)
    rewrite_map = {rw["line_number"]: rw["replacement"] for rw in line_rewrites}

    new_lines: list[str] = []
    for i, line in enumerate(lines, start=1):
        if i in rewrite_map:
            new_lines.append(rewrite_map[i].rstrip("\n") + "\n")
        else:
            new_lines.append(line)

    source.write_text("".join(new_lines), encoding="utf-8")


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
        if "=  # KSM-managed:" in replacement:
            replacement = replacement.replace(
                "=  # KSM-managed:",
                f"={keeper_uri}  # KSM-managed:",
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
    raw = yaml.safe_load(uid_map_path.read_text(encoding="utf-8")) or {}
    return {str(k): str(v) for k, v in raw.items() if str(v) != "PASTE_UID_HERE"}
