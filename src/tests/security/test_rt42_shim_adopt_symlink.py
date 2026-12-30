"""Regression tests for RT-42: shim/_adopt.py symlink, non-regular, and size guards."""

from __future__ import annotations

from pathlib import Path

import pytest

from keeper_manifest.shim import _adopt


def test_rt42_rejects_symlink_and_oversized_and_reads_regular(tmp_path: Path) -> None:
    target = tmp_path / "secret.txt"
    target.write_text("SYNTHETIC_MARKER_RT42", encoding="utf-8")
    link = tmp_path / "out.yaml"
    link.symlink_to(target)

    # Must refuse symlinks outright (no follow).
    with pytest.raises(ValueError, match="symlink"):
        _adopt._read_manifest_optional(link)

    # Directory must fail closed (not regular file).
    subdir = tmp_path / "adir"
    subdir.mkdir()
    with pytest.raises(ValueError, match="regular file"):
        _adopt._read_manifest_optional(subdir)

    # Oversized regular file must fail closed.
    big = tmp_path / "big.yaml"
    big.write_bytes(b"a" * (_adopt._MAX_ADOPT_MANIFEST_BYTES + 1))
    with pytest.raises(ValueError, match="exceeds"):
        _adopt._read_manifest_optional(big)

    # Normal regular file succeeds; missing file returns None.
    normal = tmp_path / "ok.yaml"
    normal.write_text("schema: keeper-vault.v1\n", encoding="utf-8", newline="\n")
    assert _adopt._read_manifest_optional(normal) == "schema: keeper-vault.v1\n"
    assert _adopt._read_manifest_optional(tmp_path / "missing.yaml") is None
