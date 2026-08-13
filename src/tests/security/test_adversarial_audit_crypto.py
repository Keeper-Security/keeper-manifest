"""Adversarial audit-chain tests for signature and chain edge cases."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.cli.audit_chain import AuditChainCorrupt, explain_audit_log, verify_audit_log


def _signed_line(event: dict[str, Any], prev_hash: str = "") -> str:
    payload = {**event, "prev_hash": prev_hash}
    payload["signature"] = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    return json.dumps(payload)


@pytest.mark.parametrize("signature", ["", "0" * 64, "ed25519:" + "A" * 64])
def test_audit_signature_edge_values_fail_closed(tmp_path: Path, signature: str) -> None:
    log_path = tmp_path / "audit.log"
    log_path.write_text(
        json.dumps({"event": "start", "prev_hash": "", "signature": signature}) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(AuditChainCorrupt):
        verify_audit_log(log_path)


def test_audit_rejects_prev_hash_reset_after_genesis(tmp_path: Path) -> None:
    first = _signed_line({"event": "start"})
    second = _signed_line({"event": "finish"}, prev_hash="")
    log_path = tmp_path / "audit.log"
    log_path.write_text(first + "\n" + second + "\n", encoding="utf-8")

    with pytest.raises(AuditChainCorrupt, match="prev_hash mismatch"):
        verify_audit_log(log_path)


def test_audit_non_object_json_is_structured_failure(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    log_path.write_text('["not", "an", "object"]\n', encoding="utf-8")

    result = explain_audit_log(log_path)

    assert not result.ok
    assert "JSON value is not an object" in (result.failures[0].error or "")


def test_audit_symlink_input_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "real-audit.log"
    target.write_text(_signed_line({"event": "start"}) + "\n", encoding="utf-8")
    link = tmp_path / "audit.log"
    link.symlink_to(target)

    with pytest.raises(AuditChainCorrupt, match="symlink"):
        verify_audit_log(link)


def test_audit_signature_algorithm_label_does_not_bypass_sha_check(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    log_path.write_text(
        json.dumps(
            {
                "event": "start",
                "prev_hash": "",
                "signature_alg": "ed25519",
                "signature": "0" * 128,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    with pytest.raises(AuditChainCorrupt, match="signature mismatch"):
        verify_audit_log(log_path)
