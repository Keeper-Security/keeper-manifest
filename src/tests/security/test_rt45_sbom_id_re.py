"""Security regression tests for RT-45 (SBOM ID_RE rejects '.' and '..' path traversal)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SBOM_FILES = (
    ".github/actions/link-sbom/attach-sboms.sh",
    ".github/actions/link-sbom/action.yml",
    ".github/actions/resolve-products/action.yml",
    ".github/actions/publish-sbom/action.yml",
)


def test_rt45_sbom_files_reject_dot_and_dotdot_and_parse() -> None:
    for rel in _SBOM_FILES:
        path = _REPO_ROOT / rel
        text = path.read_text(encoding="utf-8")
        if rel.endswith(".yml"):
            assert isinstance(yaml.safe_load(text), dict)
        assert '!= "."' in text and '!= ".."' in text and "!= *..*" in text


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only: executes bash script attach-sboms.sh")
@pytest.mark.parametrize("bad_id", [".", "..", "a..b", "a/../b", ""])
def test_rt45_attach_sboms_rejects_traversal_product_id(bad_id: str) -> None:
    script = _REPO_ROOT / ".github/actions/link-sbom/attach-sboms.sh"
    res = subprocess.run(
        ["bash", str(script)],
        env={
            "PATH": "/usr/bin:/bin",
            "MANIFEST_API_KEY": "fake-unit-test-val",  # pragma: allowlist secret
            "PRODUCT_ID": bad_id,
            "ASSET_IDS": "asset-1",
            "ASSET_NAMES": "app-1",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0


@pytest.mark.skipif(os.name == "nt", reason="POSIX-only: executes bash regex expression")
def test_rt45_id_check_accepts_valid_tokens() -> None:
    check = (
        'ID_RE="^[A-Za-z0-9._-]+$"; '
        "for v in abc-123 asset.v1 prod_US; do "
        '[[ $v =~ $ID_RE && $v != "." && $v != ".." && $v != *..* ]] || exit 1; '
        "done"
    )
    res = subprocess.run(["bash", "-c", check], capture_output=True, text=True, check=False)
    assert res.returncode == 0
