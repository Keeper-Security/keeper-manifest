"""L075 tripwire - lock x-keeper-live-proof.status for keeper-ksm.v1 (ksm/ksm.v1.schema.json).

ONLY change the literal in this file alongside the schema-marker-bump commit (Y₁.6).
Bump schema + this test in the SAME commit per the no-corners-cut directive (D.3).

Current value: "partial-live" (Commander app create live-proven; clean live re-plan pending).
Future live-proof work will change this to "live-proven" once app/share rows re-plan cleanly.

Coordination: Sibling-T tripwire pattern for keeper-enterprise.v1 and
msp-target-admin-bootstrap.v1 are at tests/test_keeper_enterprise_schema_tripwire.py
and tests/test_msp_target_admin_bootstrap_schema_tripwire.py respectively.
This file covers ksm.v1, which Sibling-D owns.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_REPO = Path(__file__).resolve().parents[2]
_SCHEMA_PATH = _REPO / "src" / "keeper_manifest" / "core" / "schemas" / "ksm" / "ksm.v1.schema.json"


def _proof() -> dict[str, Any]:
    schema = json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))
    return schema["x-keeper-live-proof"]


def test_ksm_v1_live_proof_status_locked() -> None:
    # L075 tripwire - change only with an explicit schema marker bump.
    # When live smoke succeeds: bump to "live-proven" in same commit that updates this.
    assert _proof()["status"] == "partial-live"


def test_ksm_v1_live_proof_since_pin_is_stable() -> None:
    """since_pin must not change without an explicit live-proof re-run."""
    assert _proof()["since_pin"] == "89047920a0df857e01fb59adcb0bfb9fa6db70bf"


def test_ksm_v1_live_proof_evidence_points_to_live_results() -> None:
    """evidence field points to the live-results note until a sanitized transcript lands."""
    assert _proof()["evidence"] == "docs/capabilities/LIVE_TEST_RESULTS.md"
