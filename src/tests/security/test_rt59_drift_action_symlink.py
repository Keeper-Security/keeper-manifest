"""Security regression tests for RT-59 (keeper-manifest-drift action symlink/bounded KSM config)."""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[3]
_ACTION_YML = _REPO_ROOT / ".github/actions/keeper-manifest-drift/action.yml"


def _extract_pyconfig() -> str:
    text = _ACTION_YML.read_text(encoding="utf-8")
    assert isinstance(yaml.safe_load(text), dict)
    m = re.search(r"python3\s+-+.*?<<'PYCONFIG'\n(.*?)\n\s*PYCONFIG", text, re.DOTALL)
    assert m is not None, "PYCONFIG block not found"
    raw = m.group(1)
    lines = raw.splitlines()
    indent = min(len(line) - len(line.lstrip()) for line in lines if line.strip())
    return "\n".join(line[indent:] for line in lines)


def _uid_b64(seed: bytes) -> str:
    assert len(seed) == 16
    return base64.urlsafe_b64encode(seed).decode().rstrip("=")


def _run_pyconfig(runner_temp: Path, ksm_config: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "RUNNER_TEMP": str(runner_temp),
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID": _uid_b64(b"0123456789abcdef"),
        "KEEPER_DECLARATIVE_FOLDER": _uid_b64(b"fedcba9876543210"),
        "KEEPER_MANIFEST_KSM_CONFIG": ksm_config,
    }
    return subprocess.run(
        [sys.executable, "-I", "-"],
        input=_extract_pyconfig(),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_rt59_rejects_symlink_source_oversized_source_and_symlink_target(tmp_path: Path) -> None:
    real_cfg = tmp_path / "real.json"
    real_cfg.write_text(json.dumps({"clientId": "ok"}), encoding="utf-8")
    link_cfg = tmp_path / "link.json"
    link_cfg.symlink_to(real_cfg)

    rt1 = tmp_path / "rt1"
    rt1.mkdir()
    assert _run_pyconfig(rt1, str(link_cfg)).returncode == 1
    assert not (rt1 / "keeper-manifest-drift-ksm.json").exists()

    big_cfg = tmp_path / "big.json"
    big_cfg.write_text('{"k":"' + ("a" * 1_100_000) + '"}', encoding="utf-8")
    rt2 = tmp_path / "rt2"
    rt2.mkdir()
    assert _run_pyconfig(rt2, str(big_cfg)).returncode == 1

    victim = tmp_path / "victim.json"
    victim.write_text("KEEP", encoding="utf-8")
    rt3 = tmp_path / "rt3"
    rt3.mkdir()
    (rt3 / "keeper-manifest-drift-ksm.json").symlink_to(victim)
    assert _run_pyconfig(rt3, json.dumps({"clientId": "ok"})).returncode == 1
    assert victim.read_text(encoding="utf-8") == "KEEP"


def test_rt59_accepts_valid_inline_and_regular_file_with_0600(tmp_path: Path) -> None:
    rt1 = tmp_path / "rt1"
    rt1.mkdir()
    res1 = _run_pyconfig(rt1, json.dumps({"clientId": "ok"}))
    assert res1.returncode == 0
    out1 = rt1 / "keeper-manifest-drift-ksm.json"
    assert out1.is_file() and not out1.is_symlink()
    if os.name != "nt":
        assert (out1.stat().st_mode & 0o777) == 0o600

    src = tmp_path / "regular.json"
    src.write_text(json.dumps({"clientId": "file-ok"}), encoding="utf-8")
    rt2 = tmp_path / "rt2"
    rt2.mkdir()
    res2 = _run_pyconfig(rt2, str(src))
    assert res2.returncode == 0
    assert json.loads((rt2 / "keeper-manifest-drift-ksm.json").read_text()) == {
        "clientId": "file-ok"
    }
