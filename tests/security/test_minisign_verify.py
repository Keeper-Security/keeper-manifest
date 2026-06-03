"""Minisign verifier tests for signed legacy migration SHA256SUMS manifests."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keeper_manifest.security.minisign import (
    MinisignVerificationError,
    verify_minisign,
    verify_sha256sums_signature,
)

_KEY_ID = b"keyid123"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _pubkey(private_key: Ed25519PrivateKey, *, key_id: bytes = _KEY_ID) -> str:
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "untrusted comment: legacy migration fixture pubkey\n" + _b64(
        b"Ed" + key_id + public_bytes
    )


def _minisig(
    private_key: Ed25519PrivateKey,
    message: bytes,
    *,
    key_id: bytes = _KEY_ID,
    untrusted: str = "legacy-migration-fixture-signer-2026-Q2",
    trusted: str = "timestamp:1\tfile:SHA256SUMS.txt\thashed",
) -> str:
    digest = hashlib.blake2b(message, digest_size=64).digest()
    signature = private_key.sign(digest)
    global_signature = private_key.sign(signature + trusted.encode("utf-8"))
    return "\n".join(
        [
            f"untrusted comment: {untrusted}",
            _b64(b"ED" + key_id + signature),
            f"trusted comment: {trusted}",
            _b64(global_signature),
        ]
    )


def _signed_material(message: bytes = b"abc") -> tuple[Ed25519PrivateKey, str, str]:
    private_key = Ed25519PrivateKey.generate()
    return private_key, _pubkey(private_key), _minisig(private_key, message)


def _replace_sig_struct(sidecar: str, sig_struct: bytes) -> str:
    lines = sidecar.splitlines()
    lines[1] = _b64(sig_struct)
    return "\n".join(lines)


def test_valid_signature_returns_untrusted_comment_key_identifier(tmp_path: Path) -> None:
    message = b"hello\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "SHA256SUMS.txt").write_bytes(message)
    (run_dir / "SHA256SUMS.txt.minisig").write_text(sidecar, encoding="utf-8")

    result = verify_sha256sums_signature(run_dir, pubkey)

    assert result.verified is True
    assert result.key_identifier == "legacy-migration-fixture-signer-2026-Q2"
    assert result.key_id == _KEY_ID.hex()


def test_sha256sums_read_accepts_at_byte_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = b"hello\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "SHA256SUMS.txt").write_bytes(message)
    (run_dir / "SHA256SUMS.txt.minisig").write_text(sidecar, encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_MINISIGN_MAX_SHA256SUMS_BYTES", str(len(message)))

    result = verify_sha256sums_signature(run_dir, pubkey)

    assert result.verified is True


def test_sha256sums_read_rejects_just_over_byte_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = b"hello\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "SHA256SUMS.txt").write_bytes(message)
    (run_dir / "SHA256SUMS.txt.minisig").write_text(sidecar, encoding="utf-8")
    monkeypatch.setenv("KEEPER_MANIFEST_MINISIGN_MAX_SHA256SUMS_BYTES", str(len(message) - 1))

    with pytest.raises(MinisignVerificationError) as exc:
        verify_sha256sums_signature(run_dir, pubkey)

    assert exc.value.code == "resource_limit"
    assert "KEEPER_MANIFEST_MINISIGN_MAX_SHA256SUMS_BYTES" in str(exc.value)


def test_minisig_read_accepts_at_byte_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    message = b"hello\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    sidecar_bytes = sidecar.encode("utf-8")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "SHA256SUMS.txt").write_bytes(message)
    (run_dir / "SHA256SUMS.txt.minisig").write_bytes(sidecar_bytes)
    monkeypatch.setenv("KEEPER_MANIFEST_MINISIGN_MAX_MINISIG_BYTES", str(len(sidecar_bytes)))

    result = verify_sha256sums_signature(run_dir, pubkey)

    assert result.verified is True


def test_minisig_read_rejects_just_over_byte_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = b"hello\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    sidecar_bytes = sidecar.encode("utf-8")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "SHA256SUMS.txt").write_bytes(message)
    (run_dir / "SHA256SUMS.txt.minisig").write_bytes(sidecar_bytes)
    monkeypatch.setenv("KEEPER_MANIFEST_MINISIGN_MAX_MINISIG_BYTES", str(len(sidecar_bytes) - 1))

    with pytest.raises(MinisignVerificationError) as exc:
        verify_sha256sums_signature(run_dir, pubkey)

    assert exc.value.code == "resource_limit"
    assert "KEEPER_MANIFEST_MINISIGN_MAX_MINISIG_BYTES" in str(exc.value)


def test_oversized_base64_field_rejected_before_decode() -> None:
    message = b"sha content\n"
    _private_key, _pubkey_text, sidecar = _signed_material(message)
    oversized_pubkey = "untrusted comment: oversized\n" + ("A" * 4096)

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, sidecar, oversized_pubkey)

    assert exc.value.code == "malformed_signature"


def test_wrong_pubkey_fails_closed() -> None:
    message = b"sha content\n"
    _private_key, _pubkey_text, sidecar = _signed_material(message)
    wrong_key = Ed25519PrivateKey.generate()

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, sidecar, _pubkey(wrong_key))

    assert exc.value.code == "signature_failed"


def test_tampered_content_fails_closed() -> None:
    _private_key, pubkey, sidecar = _signed_material(b"original\n")

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(b"tampered\n", sidecar, pubkey)

    assert exc.value.code == "signature_failed"


def test_tampered_signature_fails_closed() -> None:
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    lines = sidecar.splitlines()
    global_sig = bytearray(base64.b64decode(lines[3]))
    global_sig[-1] ^= 0x01
    lines[3] = _b64(bytes(global_sig))

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, "\n".join(lines), pubkey)

    assert exc.value.code == "comment_signature_failed"


def test_malformed_sidecar_truncated_fails_closed() -> None:
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, "\n".join(sidecar.splitlines()[:3]), pubkey)

    assert exc.value.code == "malformed_signature"


def test_malformed_sidecar_wrong_magic_bytes_fails_closed() -> None:
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    sig_struct = bytearray(base64.b64decode(sidecar.splitlines()[1]))
    sig_struct[:2] = b"XX"

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, _replace_sig_struct(sidecar, bytes(sig_struct)), pubkey)

    assert exc.value.code == "unsupported_signature"


def test_missing_untrusted_comment_fails_closed() -> None:
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    lines = sidecar.splitlines()
    lines[0] = "comment: missing prefix"

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, "\n".join(lines), pubkey)

    assert exc.value.code == "missing_untrusted_comment"
