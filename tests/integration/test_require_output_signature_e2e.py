"""End-to-end rehearsal tests for ``keeper-manifest verify --require-output-signature``."""

from __future__ import annotations

import base64
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keeper_manifest.cli.main import main

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "minisign-rehearsal"


def _copy_and_build_fixture(tmp_path: Path) -> Path:
    run_dir = tmp_path / "minisign-rehearsal"
    shutil.copytree(
        FIXTURE,
        run_dir,
        ignore=shutil.ignore_patterns("signing_key.pem", "__pycache__", "*.pyc"),
    )
    subprocess.run(
        [sys.executable, str(run_dir / "build_fixture.py")],
        cwd=run_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    return run_dir


def _verify(run_dir: Path, *, require_signature: bool = True) -> Any:
    args = ["verify", str(run_dir)]
    if require_signature:
        args.extend(
            [
                "--require-output-signature",
                "--signature-pubkey",
                str(run_dir / "verification_key.minisign.pub"),
            ]
        )
    return CliRunner().invoke(main, args, catch_exceptions=False)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _write_valid_signature_from_different_key(run_dir: Path) -> None:
    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = hashlib.blake2b(public_bytes, digest_size=8).digest()
    message = (run_dir / "SHA256SUMS.txt").read_bytes()
    digest = hashlib.blake2b(message, digest_size=64).digest()
    signature = private_key.sign(digest)
    trusted = "timestamp:1\tfile:SHA256SUMS.txt\thashed"
    global_signature = private_key.sign(signature + trusted.encode("utf-8"))
    (run_dir / "SHA256SUMS.txt.minisig").write_text(
        "\n".join(
            [
                "untrusted comment: attacker-valid-other-key",
                _b64(b"ED" + key_id + signature),
                f"trusted comment: {trusted}",
                _b64(global_signature),
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def test_rehearsal_fixture_signature_required_passes(tmp_path: Path) -> None:
    run_dir = _copy_and_build_fixture(tmp_path)

    result = _verify(run_dir)

    assert result.exit_code == 0, result.output
    assert "verify ok" in result.output


def test_rehearsal_fixture_tampered_record_fails_sha256_gate(tmp_path: Path) -> None:
    run_dir = _copy_and_build_fixture(tmp_path)
    # ATTACK: mutate one exported record after legacy migration signed SHA256SUMS.txt.
    (run_dir / "records_export" / "SRC001.json").write_text('{"uid":"SRC001","tampered":true}\n')

    result = _verify(run_dir)

    # EXPECTED-DEFENSE: signature still verifies, then SHA256SUMS catches the record edit.
    assert result.exit_code == 5
    assert "sha256 fail" in result.output
    assert "records_export/SRC001.json" in result.output


def test_rehearsal_fixture_tampered_manifest_fails_sidecar_gate(tmp_path: Path) -> None:
    run_dir = _copy_and_build_fixture(tmp_path)
    # ATTACK: append a forged pairing after legacy migration wrote manifest.csv.sha256.
    with (run_dir / "manifest.csv").open("a", encoding="utf-8") as fh:
        fh.write("SRC999,TGT999,Forged,login,paired,2026-05-10T00:00:09Z\n")

    result = _verify(run_dir)

    # EXPECTED-DEFENSE: manifest.csv.sha256 refuses the modified CSV before row trust.
    assert result.exit_code == 5
    assert "manifest.csv.sha256 mismatch" in result.output


def test_rehearsal_fixture_tampered_sha256sums_fails_minisign_gate(tmp_path: Path) -> None:
    run_dir = _copy_and_build_fixture(tmp_path)
    # ATTACK: alter the signed checksum manifest itself.
    original = (run_dir / "SHA256SUMS.txt").read_text(encoding="utf-8")
    (run_dir / "SHA256SUMS.txt").write_text(original.replace("a", "b", 1), encoding="utf-8")

    result = _verify(run_dir)

    # EXPECTED-DEFENSE: detached minisign verification fails before SHA rows are trusted.
    assert result.exit_code == 5
    assert "signature error" in result.output
    assert "signature_failed" in result.output


def test_rehearsal_fixture_random_minisig_fails_minisign_gate(tmp_path: Path) -> None:
    run_dir = _copy_and_build_fixture(tmp_path)
    # ATTACK: replace the minisign sidecar with parseable text that is not minisign format.
    (run_dir / "SHA256SUMS.txt.minisig").write_text("random bytes\n", encoding="utf-8")

    result = _verify(run_dir)

    # EXPECTED-DEFENSE: Keeper Manifest rejects malformed sidecars fail-closed.
    assert result.exit_code == 5
    assert "signature error" in result.output
    assert "malformed_signature" in result.output


def test_rehearsal_fixture_other_valid_key_signature_is_rejected(tmp_path: Path) -> None:
    run_dir = _copy_and_build_fixture(tmp_path)
    # ATTACK: sign the unchanged SHA256SUMS.txt with a different valid Ed25519 minisign key.
    _write_valid_signature_from_different_key(run_dir)

    result = _verify(run_dir)

    # EXPECTED-DEFENSE: the committed public key rejects signatures from any other key.
    assert result.exit_code == 5
    assert "signature error" in result.output
    assert "key_id_mismatch" in result.output


def test_rehearsal_fixture_missing_inventory_fails_signed_manifest_ordering(
    tmp_path: Path,
) -> None:
    run_dir = _copy_and_build_fixture(tmp_path)
    # ATTACK: remove inventory.json after it was included in signed SHA256SUMS.txt.
    (run_dir / "inventory.json").unlink()

    result = _verify(run_dir)

    # EXPECTED-DEFENSE: strict signature mode requires inventory in the signed manifest.
    assert result.exit_code == 5
    assert "signed SHA256SUMS.txt lists missing inventory.json" in result.output


def test_rehearsal_fixture_unsigned_mode_stays_opt_in(tmp_path: Path) -> None:
    run_dir = _copy_and_build_fixture(tmp_path)
    # ATTACK: remove the detached signature but do not opt in to strict signature mode.
    (run_dir / "SHA256SUMS.txt.minisig").unlink()

    result = _verify(run_dir, require_signature=False)

    # EXPECTED-DEFENSE: unsigned compatibility remains opt-in; ordinary verify still succeeds.
    assert result.exit_code == 0, result.output
    assert "verify ok" in result.output
