"""Tamper-evident receipts for proposal tools."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from typing import Any

from .redact import redact


def timestamp() -> str:
    """Return a stable UTC timestamp, overridable for tests."""

    override = os.environ.get("KEEPER_MANIFEST_MCP_TIMESTAMP")
    if override:
        return override
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_payload(payload: Any) -> str:
    """Hash a JSON-canonical payload."""

    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(encoded).hexdigest()


def build_receipt(*, tool: str, inputs: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
    """Build a SCITT-style signed or unsigned receipt for a proposed change."""

    ts = timestamp()
    redacted_inputs = redact(inputs)
    redacted_plan = redact(plan)
    plan_sha256 = sha256_payload(redacted_plan)
    receipt_core = {
        "tool": tool,
        "inputs": redacted_inputs,
        "plan_sha256": plan_sha256,
        "timestamp": ts,
    }
    sha = sha256_payload(receipt_core)
    receipt = {
        "sha256": sha,
        "timestamp": ts,
        "tool": tool,
        "inputs": redacted_inputs,
        "plan_sha256": plan_sha256,
        "signed_by_server": False,
    }
    secret = os.environ.get("KEEPER_MANIFEST_MCP_SECRET")
    if secret:
        import hmac

        msg = sha.encode("utf-8")
        sig = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
        receipt["signed_by_server"] = True
        receipt["signature"] = sig
    return receipt
