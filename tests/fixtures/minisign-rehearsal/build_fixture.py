#!/usr/bin/env python3
"""Regenerate the minisign rehearsal fixture signature artifacts."""

from __future__ import annotations

import argparse
import base64
import hashlib
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

COMMENT_PREFIX = "untrusted comment: "
KEY_COMMENT = "legacy migration minisign rehearsal public key"
SIGNER_COMMENT = "legacy-migration-minisign-rehearsal-2026-Q2"
TRUSTED_COMMENT = "timestamp:1\tfile:SHA256SUMS.txt\thashed"

SIGNING_KEY = "signing_key.pem"
PUBLIC_KEY = "verification_key.minisign.pub"
SIGNATURE = "SHA256SUMS.txt.minisig"
SHA256SUMS = "SHA256SUMS.txt"
MANIFEST_SIDECAR = "manifest.csv.sha256"

EXCLUDED_NAMES = {
    ".DS_Store",
    "__pycache__",
    "README.md",
    "build_fixture.py",
    SIGNING_KEY,
    PUBLIC_KEY,
    SIGNATURE,
    SHA256SUMS,
}


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _private_key_path(run_dir: Path) -> Path:
    return run_dir / SIGNING_KEY


def _load_or_create_private_key(run_dir: Path) -> Ed25519PrivateKey:
    key_path = _private_key_path(run_dir)
    if key_path.exists():
        loaded = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise TypeError(f"{SIGNING_KEY} must contain an Ed25519 private key")
        return loaded

    private_key = Ed25519PrivateKey.generate()
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return private_key


def _public_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _key_id(public_bytes: bytes) -> bytes:
    return hashlib.blake2b(public_bytes, digest_size=8).digest()


def _write_public_key(run_dir: Path, private_key: Ed25519PrivateKey) -> bytes:
    public_bytes = _public_bytes(private_key)
    key_id = _key_id(public_bytes)
    (run_dir / PUBLIC_KEY).write_text(
        f"{COMMENT_PREFIX}{KEY_COMMENT}\n{_b64(b'Ed' + key_id + public_bytes)}\n",
        encoding="utf-8",
    )
    return key_id


def _artifact_paths(run_dir: Path) -> list[Path]:
    paths: list[Path] = []
    for path in run_dir.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(run_dir).parts
        if any(part in EXCLUDED_NAMES or part.endswith(".pyc") for part in rel_parts):
            continue
        paths.append(path)
    return sorted(paths, key=lambda item: item.relative_to(run_dir).as_posix())


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_manifest_sidecar(run_dir: Path) -> None:
    manifest = run_dir / "manifest.csv"
    if manifest.exists():
        (run_dir / MANIFEST_SIDECAR).write_text(
            f"{_sha256(manifest)}  manifest.csv\n",
            encoding="utf-8",
        )


def _write_sha256sums(run_dir: Path) -> None:
    lines = [
        f"{_sha256(path)}  {path.relative_to(run_dir).as_posix()}\n"
        for path in _artifact_paths(run_dir)
    ]
    (run_dir / SHA256SUMS).write_text("".join(lines), encoding="utf-8")


def _write_minisig(run_dir: Path, private_key: Ed25519PrivateKey, key_id: bytes) -> None:
    message = (run_dir / SHA256SUMS).read_bytes()
    digest = hashlib.blake2b(message, digest_size=64).digest()
    signature = private_key.sign(digest)
    trusted = TRUSTED_COMMENT
    global_signature = private_key.sign(signature + trusted.encode("utf-8"))
    (run_dir / SIGNATURE).write_text(
        "\n".join(
            [
                f"{COMMENT_PREFIX}{SIGNER_COMMENT}",
                _b64(b"ED" + key_id + signature),
                f"trusted comment: {trusted}",
                _b64(global_signature),
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def build(run_dir: Path) -> None:
    run_dir = run_dir.resolve()
    private_key = _load_or_create_private_key(run_dir)
    key_id = _write_public_key(run_dir, private_key)
    _write_manifest_sidecar(run_dir)
    _write_sha256sums(run_dir)
    _write_minisig(run_dir, private_key, key_id)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "run_dir",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Fixture run-dir to rebuild (default: this directory).",
    )
    args = parser.parse_args()
    build(args.run_dir)


if __name__ == "__main__":
    main()
