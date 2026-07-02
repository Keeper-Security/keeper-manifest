"""Extract the Keeper Commander capability surface into reviewable matrices."""

from __future__ import annotations

import importlib
import logging
import subprocess

from keeper_manifest.core.resource_limits import ResourceLimitError
from scripts.sync.baseline import (
    build_local_baseline,
    check_local_baseline,
    run_local_baseline_audit,
)
from scripts.sync.extractor import (
    build_snapshot,
    extract_argparse_flags,
    extract_commander_pin,
    extract_enforcements,
    parse_readme_shapes,
)
from scripts.sync.formatter import render_markdown
from scripts.sync.snapshot import check_mode_detects_drift, main
from scripts.sync.utils import _read_sync_text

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
