"""Extract the Keeper Commander capability surface into reviewable matrices."""

from __future__ import annotations

import importlib
import logging
import subprocess
import sys
from pathlib import Path

# Direct invocation (`python scripts/sync_upstream.py`, per every doc and the
# CI drift-check job) only puts this file's own directory on sys.path, not
# the repo root - `scripts.sync.*` below needs the root itself on the path.
# This used to work as a side effect of the pre-src-layout editable install
# adding the repo root to sys.path; the src/ layout's editable install only
# adds src/, so it no longer does.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from keeper_manifest.core.resource_limits import ResourceLimitError  # noqa: E402
from scripts.sync.baseline import (  # noqa: E402
    build_local_baseline,
    check_local_baseline,
    run_local_baseline_audit,
)
from scripts.sync.extractor import (  # noqa: E402
    build_snapshot,
    extract_argparse_flags,
    extract_commander_pin,
    extract_enforcements,
    parse_readme_shapes,
)
from scripts.sync.formatter import render_markdown  # noqa: E402
from scripts.sync.snapshot import check_mode_detects_drift, main  # noqa: E402
from scripts.sync.utils import _read_sync_text  # noqa: E402

LOG = logging.getLogger("sync_upstream")

__all__ = [
    "ResourceLimitError",
    "_read_sync_text",
    "build_local_baseline",
    "build_snapshot",
    "check_local_baseline",
    "check_mode_detects_drift",
    "extract_argparse_flags",
    "extract_commander_pin",
    "extract_enforcements",
    "importlib",
    "main",
    "parse_readme_shapes",
    "render_markdown",
    "run_local_baseline_audit",
    "subprocess",
]

if __name__ == "__main__":
    import sys

    sys.exit(main())
