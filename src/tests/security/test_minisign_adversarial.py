"""Adversarial minisign verifier tests for legacy migration SHA256SUMS signatures."""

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

_KEY_ID_A = b"keyidA01"
_KEY_ID_B = b"keyidB02"


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _pubkey(
    private_key: Ed25519PrivateKey,
    *,
    key_id: bytes = _KEY_ID_A,
    magic: bytes = b"Ed",
) -> str:
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "untrusted comment: legacy migration fixture pubkey\n" + _b64(
        magic + key_id + public_bytes
    )


def _minisig(
    private_key: Ed25519PrivateKey,
    message: bytes,
    *,
    key_id: bytes = _KEY_ID_A,
    sig_magic: bytes = b"ED",
    untrusted: str = "legacy-migration-fixture-signer keyidA01",
    trusted: str = "timestamp:1\tfile:SHA256SUMS.txt\thashed",
) -> str:
    digest = hashlib.blake2b(message, digest_size=64).digest()
    signature = private_key.sign(digest)
    global_signature = private_key.sign(signature + trusted.encode("utf-8"))
    return "\n".join(
        [
            f"untrusted comment: {untrusted}",
            _b64(sig_magic + key_id + signature),
            f"trusted comment: {trusted}",
            _b64(global_signature),
        ]
    )


def _signed_material(message: bytes) -> tuple[Ed25519PrivateKey, str, str]:
    private_key = Ed25519PrivateKey.generate()
    return private_key, _pubkey(private_key), _minisig(private_key, message)


def _with_sig_struct(sidecar: str, sig_struct: bytes) -> str:
    lines = sidecar.splitlines()
    lines[1] = _b64(sig_struct)
    return "\n".join(lines)


def test_signature_algorithm_magic_for_non_ed25519_is_rejected() -> None:
    # ATTACK: Label a signed payload as a different minisign algorithm family.
    # EXPECTED-DEFENSE: only current ED signatures are accepted.
    message = b"sha content\n"
    private_key = Ed25519PrivateKey.generate()
    pubkey = _pubkey(private_key)
    sidecar = _minisig(private_key, message, sig_magic=b"RW")

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, sidecar, pubkey)

    assert exc.value.code == "unsupported_signature"


def test_truncated_signature_one_byte_short_is_rejected() -> None:
    # ATTACK: Remove one byte from the 74-byte signature structure.
    # EXPECTED-DEFENSE: malformed signatures fail before crypto verification.
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    sig_struct = base64.b64decode(sidecar.splitlines()[1], validate=True)

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, _with_sig_struct(sidecar, sig_struct[:-1]), pubkey)

    assert exc.value.code == "malformed_signature"


def test_truncated_signature_half_length_is_rejected() -> None:
    # ATTACK: Keep the sidecar shape but replace the signature with half data.
    # EXPECTED-DEFENSE: strict structure length checks reject it.
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    sig_struct = base64.b64decode(sidecar.splitlines()[1], validate=True)

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, _with_sig_struct(sidecar, sig_struct[:37]), pubkey)

    assert exc.value.code == "malformed_signature"


def test_forged_untrusted_comment_claiming_valid_key_id_with_bad_signature_rejected() -> None:
    # ATTACK: Claim the expected key ID in the untrusted comment but corrupt the signature.
    # EXPECTED-DEFENSE: untrusted comments never override failed Ed25519 verification.
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    lines = sidecar.splitlines()
    lines[0] = "untrusted comment: keyidA01 trusted production signer"
    sig_struct = bytearray(base64.b64decode(lines[1], validate=True))
    sig_struct[-1] ^= 0x01
    lines[1] = _b64(bytes(sig_struct))

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, "\n".join(lines), pubkey)

    assert exc.value.code == "signature_failed"


@pytest.mark.parametrize("field", ["public_key", "signature", "trusted_comment_signature"])
def test_invalid_base64_in_any_encoded_field_is_rejected(field: str) -> None:
    # ATTACK: Smuggle non-base64 text into a minisign encoded field.
    # EXPECTED-DEFENSE: strict base64 decoding rejects the sidecar or key without crashing.
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    lines = sidecar.splitlines()
    if field == "public_key":
        pubkey = "untrusted comment: legacy migration fixture pubkey\nnot-base64***"
    elif field == "signature":
        lines[1] = "not-base64***"
        sidecar = "\n".join(lines)
    else:
        lines[3] = "not-base64***"
        sidecar = "\n".join(lines)

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, sidecar, pubkey)

    assert exc.value.code == "malformed_signature"


def test_public_key_and_signature_embedded_key_id_mismatch_is_rejected() -> None:
    # ATTACK: Use a valid signature from the same key material but a different embedded key ID.
    # EXPECTED-DEFENSE: the cryptographic key ID in the pubkey and signature must match.
    message = b"sha content\n"
    private_key = Ed25519PrivateKey.generate()
    pubkey = _pubkey(private_key, key_id=_KEY_ID_A)
    sidecar = _minisig(
        private_key,
        message,
        key_id=_KEY_ID_B,
        untrusted="legacy-migration-fixture-signer keyidA01",
    )

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(message, sidecar, pubkey)

    assert exc.value.code == "key_id_mismatch"


def test_sidecar_with_extra_trailing_payload_is_rejected(tmp_path: Path) -> None:
    # ATTACK: Append a fifth line after a valid sidecar to hide trailing payload.
    # EXPECTED-DEFENSE: Keeper Manifest rejects non-canonical four-line minisign sidecars.
    message = b"sha content\n"
    _private_key, pubkey, sidecar = _signed_material(message)
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "SHA256SUMS.txt").write_bytes(message)
    (run_dir / "SHA256SUMS.txt.minisig").write_text(sidecar + "\nignored=true\n", encoding="utf-8")

    with pytest.raises(MinisignVerificationError) as exc:
        verify_sha256sums_signature(run_dir, pubkey)

    assert exc.value.code == "malformed_signature"


def test_zero_length_content_with_matching_signature_verifies() -> None:
    # ATTACK: Exercise the empty-file boundary that often creates fail-open behavior.
    # EXPECTED-DEFENSE: zero bytes verify only when the signature actually covers zero bytes.
    _private_key, pubkey, sidecar = _signed_material(b"")

    result = verify_minisign(b"", sidecar, pubkey)

    assert result.verified is True
    assert result.key_id == _KEY_ID_A.hex()


def test_zero_length_content_with_non_empty_signature_is_rejected() -> None:
    # ATTACK: Reuse a signature for non-empty data against an empty SHA256SUMS.txt.
    # EXPECTED-DEFENSE: signature verification binds to the exact message bytes.
    _private_key, pubkey, sidecar = _signed_material(b"not empty\n")

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(b"", sidecar, pubkey)

    assert exc.value.code == "signature_failed"


def test_replay_signature_on_different_content_is_rejected() -> None:
    # ATTACK: Replay a valid SHA256SUMS.txt.minisig against different checksum content.
    # EXPECTED-DEFENSE: Ed25519 verification is over the exact BLAKE2b digest of the message.
    _private_key, pubkey, sidecar = _signed_material(b"file-a  inventory.json\n")

    with pytest.raises(MinisignVerificationError) as exc:
        verify_minisign(b"file-b  inventory.json\n", sidecar, pubkey)

    assert exc.value.code == "signature_failed"
