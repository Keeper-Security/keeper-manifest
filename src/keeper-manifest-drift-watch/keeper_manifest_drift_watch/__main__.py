"""Module execution entrypoint for ``python -m keeper_manifest_drift_watch``."""

from __future__ import annotations

from keeper_manifest_drift_watch.cli import main

if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
