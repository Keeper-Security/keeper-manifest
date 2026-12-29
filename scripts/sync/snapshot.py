from __future__ import annotations

import argparse
import difflib
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from keeper_manifest.core.path_guard import atomic_write_text
from scripts.sync.baseline import run_local_baseline_audit
from scripts.sync.extractor import build_snapshot
from scripts.sync.formatter import render_markdown
from scripts.sync.utils import _json_loads_sync, _read_sync_text

LOG = logging.getLogger("sync_upstream")

# Repository Roots
_SCRIPT_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_COMMANDER = _SCRIPT_REPO_ROOT.parent / "Commander"
DOCS_DIR = _SCRIPT_REPO_ROOT / "docs"
INTERNAL_DIR = _SCRIPT_REPO_ROOT / ".internal"
BASELINE_PATH = _SCRIPT_REPO_ROOT / ".sync_baseline"


def _snapshot_for_compare(snapshot: dict[str, Any]) -> dict[str, Any]:
    stripped = dict(snapshot)
    stripped.pop("generated_at", None)
    stripped.pop("commander_branch", None)
    return stripped


def check_mode_detects_drift(
    current: dict[str, Any], committed: dict[str, Any]
) -> tuple[bool, str]:
    """Return ``(drift_detected, unified_diff)`` for two snapshots."""
    a = json.dumps(_snapshot_for_compare(committed), indent=2, sort_keys=True).splitlines()
    b = json.dumps(_snapshot_for_compare(current), indent=2, sort_keys=True).splitlines()
    diff = list(difflib.unified_diff(a, b, fromfile="committed", tofile="regenerated", lineterm=""))
    return (bool(diff), "\n".join(diff))


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Extract the Keeper Commander capability surface into snapshots."
    )
    parser.add_argument(
        "--commander",
        type=Path,
        default=DEFAULT_COMMANDER,
        help="Path to the Commander checkout (default: %(default)s)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Compare regenerated snapshot against the committed one and exit 1 on drift.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json", "both"),
        default="both",
        help="Which artifacts to write when not in --check mode.",
    )
    parser.add_argument(
        "--docs-dir",
        type=Path,
        default=DOCS_DIR,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--internal-dir",
        type=Path,
        default=INTERNAL_DIR,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--baseline-check",
        action="store_true",
        help="Audit local installed keepercommander metadata against .sync_baseline.",
    )
    parser.add_argument(
        "--baseline-file",
        type=Path,
        default=BASELINE_PATH,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for regenerating or checking Commander capability snapshots."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    args = _parse_args(argv)

    if args.baseline_check:
        return run_local_baseline_audit(
            baseline_path=args.baseline_file.resolve(), update=args.update_baseline
        )

    commander_path = args.commander.resolve()
    if not commander_path.is_dir():
        if args.check:
            LOG.error("commander path does not exist: %s", commander_path)
            return 2
        return run_local_baseline_audit(
            baseline_path=args.baseline_file.resolve(), update=args.update_baseline
        )

    snapshot, warnings = build_snapshot(commander_path)

    matrix_path = args.docs_dir / "capabilities" / "CAPABILITY_MATRIX.md"
    snapshot_path = args.internal_dir / "capability-snapshot.json"

    if args.check:
        if not snapshot_path.is_file():
            print(f"no committed snapshot at {snapshot_path}", file=sys.stderr)
            return 1
        try:
            committed = _json_loads_sync(
                _read_sync_text(snapshot_path, label="capability snapshot"),
                label="capability snapshot",
            )
        except Exception as exc:
            print(f"committed snapshot is not valid JSON: {exc}", file=sys.stderr)
            return 1
        drift, diff = check_mode_detects_drift(snapshot, committed)
        if drift:
            print(diff, file=sys.stderr)
            return 1
        return 0

    args.docs_dir.mkdir(parents=True, exist_ok=True)
    args.internal_dir.mkdir(parents=True, exist_ok=True)
    matrix_path.parent.mkdir(parents=True, exist_ok=True)
    if args.format in ("json", "both"):
        atomic_write_text(
            snapshot_path,
            json.dumps(snapshot, indent=2, sort_keys=True) + "\n",
            mode=0o644,
        )
    if args.format in ("markdown", "both"):
        atomic_write_text(matrix_path, render_markdown(snapshot, warnings), mode=0o644)

    if warnings:
        for w in warnings:
            LOG.warning("extraction warning: %s", w)
    return 0
