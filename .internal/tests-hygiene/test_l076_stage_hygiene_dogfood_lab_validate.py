"""G-008: lab tree YAML contract — validate keeper-manifest files; skip MCP view fixtures.

Files matching ``*.mcp-view.yaml`` are MCP mock-provider fixtures (``KEEPER_MANIFEST_MCP_MANIFEST``),
not packaged ``schema:`` manifests. Naive ``**/*.yaml`` globs must exclude them or validation
breaks; this tripwire encodes that contract.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_MANIFESTS_ROOT = _REPO_ROOT / "demo" / "msp-lab" / "manifests"


def test_all_lab_keeper_manifest_yamls_validate() -> None:
    """Every ``demo/msp-lab/manifests/**/*.yaml`` that is not ``*.mcp-view.yaml`` must pass ``validate``."""
    yamls = sorted(_MANIFESTS_ROOT.rglob("*.yaml"))
    assert yamls, f"expected YAMLs under {_MANIFESTS_ROOT}"

    for path in yamls:
        if path.name.endswith(".mcp-view.yaml"):
            continue
        result = subprocess.run(
            [sys.executable, "-m", "keeper_manifest.cli", "validate", str(path)],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        rel = path.relative_to(_REPO_ROOT)
        assert result.returncode == 0, (
            f"keeper-manifest validate failed for {rel} (exit {result.returncode})\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
