"""Hardening tests for ``keeper-manifest pre-commit scan``."""

from __future__ import annotations

import os
import struct
import subprocess
import zlib
from pathlib import Path

import pytest
from click.testing import CliRunner

posix_only = pytest.mark.skipif(os.name == "nt", reason="uses POSIX shell stubs")


def _script(path: Path, body: str) -> Path:
    path.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_png(target_bytes: int, extra_text: bytes = b"") -> bytes:
    """Build a valid-header PNG with incompressible IDAT payload bytes."""
    sig = b"\x89PNG\r\n\x1a\n"

    def chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
    text_chunk = chunk(b"tEXt", extra_text) if extra_text else b""
    iend = chunk(b"IEND", b"")
    overhead = len(sig) + len(ihdr) + len(text_chunk) + len(iend) + 12
    idat = chunk(b"IDAT", os.urandom(max(0, target_bytes - overhead)))
    return sig + ihdr + text_chunk + idat + iend


@pytest.fixture
def isolated_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Create a temporary Git repository isolated from user/system Git config."""
    for name in [n for n in os.environ if n.startswith("GIT_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.chdir(repo)
    monkeypatch.setenv("PATH", os.pathsep.join(["/usr/bin", "/bin", os.environ["PATH"]]))
    subprocess.run(["git", "init", "-q", "."], check=True)
    return repo


@pytest.fixture
def leaky_repo(isolated_repo: Path) -> Path:
    # Assembled at runtime so static scanners do not flag this test file.
    (isolated_repo / ".env").write_text("AWS_ACCESS_KEY_ID=" + "AKIA" + "Q7Z2M4X9K3LPT5VN" + "\n")
    subprocess.run(["git", "add", "-f", ".env"], check=True)
    return isolated_repo


def _scan(*args: str):
    from keeper_manifest.cli._precommit.scan import scan_cmd

    return CliRunner().invoke(scan_cmd, list(args))


def test_b_baseline_scan_blocks(leaky_repo: Path) -> None:
    assert _scan().exit_code == 1


@posix_only
@pytest.mark.parametrize(
    "case",
    [
        "gitattributes",
        "info_attributes",
        "color",
        "external",
        "textconv",
        "diff_command",
        "fsmonitor",
    ],
)
def test_b_scan_cannot_be_blinded_or_made_to_execute(
    leaky_repo: Path, tmp_path: Path, case: str
) -> None:
    marker = tmp_path / "hook-ran"
    hook = _script(tmp_path / "hook.sh", f'touch "{marker}"\n')
    settings = {
        "color": ("color.ui", "always"),
        "external": ("diff.external", str(hook)),
        "textconv": ("diff.x.textconv", str(hook)),
        "diff_command": ("diff.x.command", str(hook)),
        "fsmonitor": ("core.fsmonitor", str(hook)),
    }
    if case == "gitattributes":
        (leaky_repo / ".gitattributes").write_text(".env -diff\n")
    if case == "info_attributes":
        (leaky_repo / ".git" / "info" / "attributes").write_text(".env -diff\n")
    if case in {"textconv", "diff_command"}:
        (leaky_repo / ".gitattributes").write_text(".env diff=x\n")
    if case in settings:
        subprocess.run(["git", "config", *settings[case]], check=True)
    result = _scan()
    assert result.exit_code == 1, result.output
    assert not marker.exists()


@pytest.mark.parametrize("flag", ["--from", "--to"])
def test_b_ref_options_reject_git_options(leaky_repo: Path, tmp_path: Path, flag: str) -> None:
    target = tmp_path / "written"
    result = _scan(f"{flag}=--output={target}")
    assert result.exit_code != 0
    assert not target.exists()


def test_b_binary_png_under_limit_exits_clean(isolated_repo: Path) -> None:
    from keeper_manifest.cli._precommit.scan import EXIT_OK

    (isolated_repo / "asset.png").write_bytes(_make_png(50 * 1024))
    subprocess.run(["git", "add", "-f", "asset.png"], check=True)
    result = _scan()
    assert result.exit_code == EXIT_OK, result.output


def test_b_binary_png_exceeding_limit_fails_closed(
    isolated_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from keeper_manifest.cli._precommit import scan

    monkeypatch.setattr(scan, "_MAX_STAGED_DIFF_BYTES", 32 * 1024)
    (isolated_repo / "large.png").write_bytes(_make_png(50 * 1024))
    subprocess.run(["git", "add", "-f", "large.png"], check=True)
    result = _scan()
    assert result.exit_code == scan.EXIT_FINDINGS
    assert "size limit" in result.output.lower()


def test_b_binary_png_with_text_chunk_token_is_scanned(isolated_repo: Path) -> None:
    from keeper_manifest.cli._precommit.scan import EXIT_FINDINGS

    payload = b"Comment\x00\nAWS_ACCESS_KEY_ID=" + ("AKIA" + "Q7Z2M4X9K3LPT5VN").encode() + b"\n"
    (isolated_repo / "meta.png").write_bytes(_make_png(50 * 1024, extra_text=payload))
    subprocess.run(["git", "add", "-f", "meta.png"], check=True)
    result = _scan()
    assert result.exit_code == EXIT_FINDINGS, result.output


def test_b_nul_prefixed_env_file_is_scanned(isolated_repo: Path) -> None:
    from keeper_manifest.cli._precommit.scan import EXIT_FINDINGS

    content = b"\x00AWS_ACCESS_KEY_ID=" + ("AKIA" + "Q7Z2M4X9K3LPT5VN").encode() + b"\n"
    (isolated_repo / ".env").write_bytes(content)
    subprocess.run(["git", "add", "-f", ".env"], check=True)
    result = _scan()
    assert result.exit_code == EXIT_FINDINGS, result.output
