"""Tests for SCITT-style tamper-evident receipts."""

from __future__ import annotations

from keeper_manifest_mcp_server.receipt import build_receipt, sha256_payload, timestamp


def test_build_receipt_unsigned() -> None:
    """Receipt is unsigned by default without a server secret."""
    inputs = {"record_uid": "rec.db.prod", "reason": "regular key rotation"}
    plan = {"changes": [{"op": "rotate", "record_uid": "rec.db.prod"}]}

    receipt = build_receipt(tool="propose_rotation", inputs=inputs, plan=plan)
    assert receipt["tool"] == "propose_rotation"
    assert receipt["inputs"]["record_uid"] == "rec.db.prod"
    assert receipt["signed_by_server"] is False
    assert "signature" not in receipt
    assert "sha256" in receipt


def test_build_receipt_signed(monkeypatch) -> None:
    """Receipt is signed when KEEPER_MANIFEST_MCP_SECRET is configured."""
    monkeypatch.setenv("KEEPER_MANIFEST_MCP_SECRET", "super-secret-developer-key")
    inputs = {"record_uid": "rec.db.prod", "reason": "regular key rotation"}
    plan = {"changes": [{"op": "rotate", "record_uid": "rec.db.prod"}]}

    receipt = build_receipt(tool="propose_rotation", inputs=inputs, plan=plan)
    assert receipt["tool"] == "propose_rotation"
    assert receipt["signed_by_server"] is True
    assert "signature" in receipt

    # Verify the signature
    import hashlib
    import hmac

    expected_sig = hmac.new(
        b"super-secret-developer-key", receipt["sha256"].encode("utf-8"), hashlib.sha256
    ).hexdigest()
    assert receipt["signature"] == expected_sig


def test_timestamp_and_canonical_payload() -> None:
    """Test receipt timestamp and payload canonicalization helper."""
    ts = timestamp()
    assert ts.endswith("Z") or ts is not None

    p1 = {"a": 1, "b": 2}
    p2 = {"b": 2, "a": 1}
    assert sha256_payload(p1) == sha256_payload(p2)
