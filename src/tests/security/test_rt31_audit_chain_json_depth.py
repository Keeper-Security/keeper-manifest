"""Regression and normal-use tests for RT-31 (audit_chain.py JSON depth cap)."""

from __future__ import annotations

import json
from pathlib import Path

from keeper_manifest.cli.audit_chain import _event_signature, explain_audit_log


def test_rt31_explain_audit_log_rejects_deeply_nested_json_line(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.log"
    deep_line = ("[" * 80) + "1" + ("]" * 80)
    log_file.write_text(deep_line + "\n", encoding="utf-8")

    result = explain_audit_log(log_file)
    assert result.ok is False
    assert len(result.failures) == 1
    assert "ResourceLimitError" in (result.failures[0].error or "")


def test_rt31_explain_audit_log_accepts_valid_signed_line(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.log"
    event = {"operation": "create", "timestamp": "2026-12-25T00:00:00Z", "prev_hash": ""}
    event["signature"] = _event_signature(event, compact=True)
    log_file.write_text(json.dumps(event, separators=(",", ":")) + "\n", encoding="utf-8")

    result = explain_audit_log(log_file)
    assert result.ok is True
    assert len(result.entries) == 1
    assert result.entries[0].operation == "create"
