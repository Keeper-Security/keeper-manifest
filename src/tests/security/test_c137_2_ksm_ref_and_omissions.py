"""Security regression tests for C137-2 (ksm-ref --output 0600 atomic write & Unicode guards)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from click.testing import CliRunner

from keeper_manifest.cli.cmd_ksm_ref import ksm_ref_group


def test_c137_2_ksm_ref_inject_output_writes_0600_under_umask_022(tmp_path: Path) -> None:
    manifest = tmp_path / "in.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "name: synth\n"
        "records:\n"
        "  - uid_ref: app.db\n"
        "    title: KM_SYNTH_MARKER\n"
        "    fields:\n"
        "      - type: password\n"
        "        value: PLACEHOLDER\n",
        encoding="utf-8",
    )
    manifest.chmod(0o600)
    out = tmp_path / "new.yaml"

    old_umask = os.umask(0o022)
    try:
        res = CliRunner().invoke(
            ksm_ref_group,
            [
                "inject",
                str(manifest),
                "--uid-ref",
                "app.db",
                "--ksm-uid",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "--output",
                str(out),
            ],
        )
    finally:
        os.umask(old_umask)

    assert res.exit_code == 0, res.output
    assert out.is_file() and not out.is_symlink()
    if os.name != "nt":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert "KM_SYNTH_MARKER" in out.read_text(encoding="utf-8")


def test_c137_2_ksm_ref_inject_output_rejects_unicode_forbidden_dir(
    tmp_path: Path, monkeypatch
) -> None:
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.chdir(cwd)

    manifest = cwd / "in.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "name: synth\n"
        "records:\n"
        "  - uid_ref: app.db\n"
        "    title: KM_SYNTH_MARKER\n"
        "    fields:\n"
        "      - type: password\n"
        "        value: PLACEHOLDER\n",
        encoding="utf-8",
    )
    evil = outside / "node_module\u017f" / ".env"
    res = CliRunner().invoke(
        ksm_ref_group,
        [
            "inject",
            str(manifest),
            "--uid-ref",
            "app.db",
            "--ksm-uid",
            "AAAAAAAAAAAAAAAAAAAAAA",
            "--output",
            str(evil),
        ],
    )
    assert res.exit_code != 0
    assert not evil.exists()
