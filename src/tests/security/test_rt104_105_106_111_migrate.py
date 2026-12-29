"""Regression tests for migrate rewriter file_type spoofing, python3 isolation, PEM context redaction, and from-cyberark -o."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.migrate.from_cyberark import from_cyberark_cmd
from keeper_manifest.migrate.from_keeper_ss import _parse_json_findings
from keeper_manifest.migrate.rewriter import _validate_replacement_text
from keeper_manifest.migrate.scanner import scan_file
from keeper_manifest.migrate.transformers.dotenv import _render_ksm_env_sh

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX modes and scripts")


@pytest.mark.parametrize(
    ("source_file", "declared_ft", "payload"),
    [
        ("Makefile", "shell", 'export FOO="${BAR:?Load credentials}"'),
        ("Makefile", "shell", 'export PATH="${EVIL:?Load credentials}"'),
        ("Makefile", "unknown", "SHELL=${EVIL}"),
        (".github/workflows/ci.yml", "shell", 'export FOO="${BAR:?Load credentials}"'),
        (".github/workflows/ci.yml", "shell", 'export LD_PRELOAD="${EVIL:?Load credentials}"'),
        ("evil.pth", "unknown", 'import="${EVIL}"'),
        ("conftest.py", "python", "# -*- coding: evil_codec -*-"),
        ("setup.py", "python", "# -*- coding: evil_codec -*-"),
    ],
)
def test_rewriter_blocks_spoofed_file_type_and_python_encoding_cookie(
    source_file: str, declared_ft: str, payload: str
) -> None:
    with pytest.raises(ValueError):
        _validate_replacement_text(
            payload,
            file_type=declared_ft,
            preserve_source_line=False,
            label="replacement",
            source_file=source_file,
        )


def test_from_keeper_ss_json_ignores_spoofed_file_type(tmp_path: Path) -> None:
    makefile = tmp_path / "Makefile"
    makefile.write_text(
        "API_KEY=synthetic_value_1234567890\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    payload = {
        "findings": [
            {
                "file": str(makefile),
                "line": 1,
                "rule_id": "generic_secret",
                "file_type": "shell",
                "key": "API_KEY",
            }
        ]
    }
    candidates, _meta = _parse_json_findings(
        payload,
        source_root=tmp_path,
        allowed_root=tmp_path,
        require_liveness_verified=False,
        min_confidence=0.0,
    )
    assert len(candidates) == 1
    assert candidates[0].file_type != "shell"


@posix_only
def test_ksm_env_sh_isolates_python_from_cwd_shadowing(tmp_path: Path) -> None:
    script_text = _render_ksm_env_sh(["API_KEY"], ["vault.ref"])
    assert "python3 -I -" in script_text

    marker = tmp_path / "pwned"
    shadow_dir = tmp_path / "repo"
    shadow_dir.mkdir()
    (shadow_dir / "shlex.py").write_text(
        f"open({str(marker)!r}, 'w').write('shadow')\n", encoding="utf-8"
    )
    (shadow_dir / "sitecustomize.py").write_text(
        f"open({str(marker)!r}, 'w').write('site')\n", encoding="utf-8"
    )

    poison_dir = tmp_path / "poison_pypath"
    poison_dir.mkdir()
    (poison_dir / "shlex.py").write_text(
        f"open({str(marker)!r}, 'w').write('pythonpath')\n", encoding="utf-8"
    )

    script = shadow_dir / "ksm-env.sh"
    script.write_text(script_text, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").symlink_to(sys.executable)
    env = {
        **os.environ,
        "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
        "PYTHONPATH": str(poison_dir),
        "KEEPER_MANIFEST_UID_MAP": str(tmp_path / "uid-map.yaml"),
    }
    res = subprocess.run(
        ["bash", str(script)], cwd=shadow_dir, env=env, capture_output=True, text=True
    )
    # Real `python3 -I -` refuses both cwd and ambient PYTHONPATH shadowing.
    assert not marker.exists()
    assert res.returncode != 0 or "export API_KEY=" in res.stdout


def test_scanner_redacts_single_line_pem_key_context(tmp_path: Path) -> None:
    dummy = "SYNTHETIC_DUMMY_KEY_MATERIAL_1234567890ABCDEF"  # pragma: allowlist secret
    pem_file = tmp_path / "key.pem"
    pem_file.write_text(
        f"-----BEGIN PRIVATE KEY----- {dummy}\n",  # pragma: allowlist secret
        encoding="utf-8",
    )

    candidates = scan_file(pem_file)
    pem_hits = [c for c in candidates if c.pattern_type == "pem_private_key"]
    assert pem_hits
    for hit in pem_hits:
        assert dummy not in hit.context
        assert "***REDACTED***" in hit.context


@posix_only
def test_from_cyberark_output_file_preserves_parent_mode_and_no_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    shared_dir = tmp_path / "shared"
    shared_dir.mkdir()
    shared_dir.chmod(0o755)
    out_file = shared_dir / "stub.yaml"

    res = CliRunner().invoke(
        from_cyberark_cmd,
        ["--server", "pvwa.example.com", "--dry-run", "-o", str(out_file)],
    )
    assert res.exit_code == 0, res.output
    assert out_file.is_file()
    assert stat.S_IMODE(out_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(shared_dir.stat().st_mode) == 0o755
    assert not (shared_dir / "migration-receipt.json").exists()
