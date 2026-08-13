"""CLI coverage for ``--require-output-signature`` strict legacy migration mode."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from keeper_manifest.cli.main import main

_KEY_ID = b"clipub01"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_audit_log(path: Path, events: list[dict[str, Any]]) -> None:
    prev_hash = ""
    lines: list[str] = []
    for event in events:
        payload = {**event, "prev_hash": prev_hash}
        payload["signature"] = hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode()
        ).hexdigest()
        line = json.dumps(payload)
        lines.append(line)
        prev_hash = hashlib.sha256(line.encode()).hexdigest()
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _write_pubkey(path: Path, private_key: Ed25519PrivateKey) -> None:
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    path.write_text(
        "untrusted comment: legacy migration fixture pubkey\n"
        + _b64(b"Ed" + _KEY_ID + public_bytes)
        + "\n",
        encoding="utf-8",
    )


def _sign_sha256sums(run_dir: Path, private_key: Ed25519PrivateKey) -> None:
    message = (run_dir / "SHA256SUMS.txt").read_bytes()
    trusted = "timestamp:1\tfile:SHA256SUMS.txt\thashed"
    digest = hashlib.blake2b(message, digest_size=64).digest()
    signature = private_key.sign(digest)
    global_signature = private_key.sign(signature + trusted.encode("utf-8"))
    (run_dir / "SHA256SUMS.txt.minisig").write_text(
        "\n".join(
            [
                "untrusted comment: legacy-migration-fixture-signer-2026-Q2",
                _b64(b"ED" + _KEY_ID + signature),
                f"trusted comment: {trusted}",
                _b64(global_signature),
            ]
        ),
        encoding="utf-8",
    )


def _write_signed_run_dir(tmp_path: Path) -> tuple[Path, Path]:
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "inventory.json").write_text(
        json.dumps({"_contract_version": "1.1", "schema_version": "1.1", "entities": {}}),
        encoding="utf-8",
    )
    (run_dir / "manifest.csv").write_text(
        "source_uid,target_uid,title,type,status,timestamp\nSRC1,TGT1,One,login,paired,\n",
        encoding="utf-8",
    )
    (run_dir / "records_import.json").write_text('{"records":[]}\n', encoding="utf-8")
    _write_audit_log(run_dir / "audit.log", [{"event": "MIGRATION_START"}])
    (run_dir / "manifest.csv.sha256").write_text(
        f"{_sha256(run_dir / 'manifest.csv')}  manifest.csv\n",
        encoding="utf-8",
    )
    files = [
        "inventory.json",
        "manifest.csv",
        "records_import.json",
        "manifest.csv.sha256",
        "audit.log",
    ]
    (run_dir / "SHA256SUMS.txt").write_text(
        "".join(f"{_sha256(run_dir / name)}  {name}\n" for name in files),
        encoding="utf-8",
    )
    private_key = Ed25519PrivateKey.generate()
    pubkey = tmp_path / "minisign.pub"
    _write_pubkey(pubkey, private_key)
    _sign_sha256sums(run_dir, private_key)
    return run_dir, pubkey


def test_import_require_output_signature_valid_signature_passes(tmp_path: Path) -> None:
    run_dir, pubkey = _write_signed_run_dir(tmp_path)

    result = CliRunner().invoke(
        main,
        [
            "adopt",
            str(run_dir),
            "--dry-run",
            "--skip-audit-verify",
            "--require-output-signature",
            "--signature-pubkey",
            str(pubkey),
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    assert "paired" in result.output


def test_import_require_output_signature_and_skip_sha256_are_mutually_exclusive(
    tmp_path: Path,
) -> None:
    """--require-output-signature only covers inventory.json; combined with
    --skip-sha256, manifest.csv would never be hash-verified against the
    signed SHA256SUMS.txt. The CLI must fail closed rather than silently
    accepting the combination."""
    run_dir, pubkey = _write_signed_run_dir(tmp_path)
    (run_dir / "inventory.json").write_text(
        json.dumps({"_contract_version": "1.1", "schema_version": "1.1", "tampered": True}),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        main,
        [
            "adopt",
            str(run_dir),
            "--dry-run",
            "--skip-audit-verify",
            "--skip-sha256",
            "--require-output-signature",
            "--signature-pubkey",
            str(pubkey),
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 5
    assert "cannot be combined" in result.output


def test_verify_require_output_signature_valid_signature_passes(tmp_path: Path) -> None:
    run_dir, pubkey = _write_signed_run_dir(tmp_path)

    result = CliRunner().invoke(
        main,
        [
            "verify",
            str(run_dir),
            "--strict",
            "--require-output-signature",
            "--signature-pubkey",
            str(pubkey),
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    assert "verify ok" in result.output
    assert "output signature" in result.output


def test_require_output_signature_keeper_record_stub_fails_closed(tmp_path: Path) -> None:
    run_dir, _pubkey = _write_signed_run_dir(tmp_path)

    result = CliRunner().invoke(
        main,
        [
            "verify",
            str(run_dir),
            "--require-output-signature",
            "--signature-pubkey-keeper-record",
            "keeper-cmd-fixture-signing-pubkey",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 5
    assert "requires active Keeper" in result.output
    assert "session" in result.output
    assert "offline mode" in result.output
    assert "--signature-pubkey FILE" in result.output
