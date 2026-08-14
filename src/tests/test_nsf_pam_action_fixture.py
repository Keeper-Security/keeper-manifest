"""NSF pam-action path fixture loads (no live support claim)."""

from __future__ import annotations

import json
from pathlib import Path


def test_nsf_pam_action_fixture_documents_path() -> None:
    path = Path(__file__).resolve().parent / "fixtures" / "nsf" / "pam_action_command_path.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["command_family"] == "pam"
    assert "action" in doc["subcommand_path"]
