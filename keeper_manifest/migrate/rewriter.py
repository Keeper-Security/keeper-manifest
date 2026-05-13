"""Apply rewrite plans to source files.

Reads a rewrite-plan.json (output of ``migrate plan``), optionally
resolves KSM UIDs from a uid-map.yaml, and rewrites each source file.

Safety model:
  - Every modified file gets a .ksm-backup copy before writing.
  - ``--dry-run`` (default) prints a diff without touching the file.
  - ``--mode env`` (default) replaces values with env-var refs only —
    no KSM credentials are fetched during the rewrite.
  - ``--mode notation`` replaces with KSM notation strings (requires uid-map).

apply_plan(plan_dir, *, uid_map, mode, dry_run, backup)
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import yaml


def apply_plan(
    plan_dir: Path,
    *,
    uid_map: dict[str, str] | None = None,
    mode: str = "env",      # "env" | "notation"
    dry_run: bool = True,
    backup: bool = True,
) -> list[str]:
    """Apply the rewrite plan in *plan_dir*.

    Returns a list of human-readable change descriptions.
    """
    plan_path = plan_dir / "rewrite-plan.json"
    if not plan_path.is_file():
        raise FileNotFoundError(f"No rewrite-plan.json found in {plan_dir}")

    plan_data = json.loads(plan_path.read_text(encoding="utf-8"))
    plan_uid_map: dict[str, str] = uid_map or {}

    changes: list[str] = []

    for file_plan in plan_data.get("file_plans", []):
        source = Path(file_plan["source_file"])
        if not source.is_file():
            changes.append(f"[SKIP] {source} — file not found")
            continue

        line_rewrites = file_plan.get("line_rewrites", [])
        if not line_rewrites:
            continue

        # Resolve UID references in the replacement strings if mode=notation
        if mode == "notation" and plan_uid_map:
            line_rewrites = _substitute_uids(line_rewrites, plan_uid_map)

        if dry_run:
            changes.append(f"[DRY-RUN] Would rewrite {source} ({len(line_rewrites)} line(s)):")
            for rw in line_rewrites:
                changes.append(f"  line {rw['line_number']}: {rw['note']}")
        else:
            _apply_file_rewrites(source, line_rewrites, backup=backup)
            changes.append(f"[DONE] Rewrote {source} ({len(line_rewrites)} line(s))")

    # Write extra files (ksm-env.sh, ksm_init.py, etc.)
    for file_plan in plan_data.get("file_plans", []):
        for rel_path, content in file_plan.get("extra_files", {}).items():
            dest = Path(file_plan["source_file"]).parent / rel_path
            if dry_run:
                changes.append(f"[DRY-RUN] Would write extra file: {dest}")
            else:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
                dest.chmod(0o755)
                changes.append(f"[DONE] Wrote {dest}")

    return changes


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
            rw["replacement"] = rw["replacement"].replace(uid_ref, actual_uid)
            rw["ref_notation"] = rw.get("ref_notation", "").replace(uid_ref, actual_uid)
        result.append(rw)
    return result


def load_uid_map(uid_map_path: Path) -> dict[str, str]:
    """Load uid-map.yaml → dict of uid_ref → actual_ksm_uid."""
    if not uid_map_path.is_file():
        return {}
    raw = yaml.safe_load(uid_map_path.read_text(encoding="utf-8")) or {}
    return {str(k): str(v) for k, v in raw.items() if str(v) != "PASTE_UID_HERE"}
