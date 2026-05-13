"""L075 tripwire — lock x-keeper-live-proof.status for keeper-ksm.v1 (ksm/ksm.v1.schema.json).

ONLY change the literal in this file alongside the schema-marker-bump commit (Y₁.6).
Bump schema + this test in the SAME commit per the no-corners-cut directive (D.3).

Current value: "preview-gated" (Y₁.5 live smoke not yet run).
Y₁.6 will change this to "live-proven" (apps) once Y₁.5 evidence is captured.

Coordination: Sibling-T tripwire pattern for keeper-enterprise.v1 and
msp-target-admin-bootstrap.v1 are at tests/test_keeper_enterprise_schema_tripwire.py
and tests/test_msp_target_admin_bootstrap_schema_tripwire.py respectively.
This file covers ksm.v1, which Sibling-D owns.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_REPO = Path(__file__).resolve().parents[1]
_SCHEMA_PATH = (
    _REPO / "keeper_manifest" / "core" / "schemas" / "ksm" / "ksm.v1.schema.json"
)


def _proof() -> dict[str, Any]:
    schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    return schema["x-keeper-live-proof"]


def test_ksm_v1_live_proof_status_locked() -> None:
    # L075 tripwire — Sibling-D: ONLY change this literal in commit Y₁.6 (schema marker bump).
    # When Y₁.5 live smoke succeeds: bump to "live-proven" in same commit that updates this.
    assert _proof()["status"] == "preview-gated"  # Y₁.6: change to "live-proven"


def test_ksm_v1_live_proof_since_pin_is_stable() -> None:
    """since_pin must not change without an explicit live-proof re-run."""
    assert _proof()["since_pin"] == "89047920a0df857e01fb59adcb0bfb9fa6db70bf"


def test_ksm_v1_live_proof_evidence_pending_until_y1_5() -> None:
    """evidence field stays 'pending' until Y₁.5 produces a sanitized transcript."""
    # Y₁.6: update this to the actual evidence path once Y₁.5 evidence is captured.
    assert _proof()["evidence"] == "pending"
