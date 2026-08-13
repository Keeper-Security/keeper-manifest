"""NSF-shaped sharing fixtures (offline; no live NSF claim)."""

from __future__ import annotations

import json
from pathlib import Path

from keeper_manifest.core.domains.vault.sharing_diff_helpers import grantee_parts

_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "nsf" / "tree_grantee_row.json"


def test_nsf_fixture_loads() -> None:
    payload = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    kind, ident = grantee_parts(payload)
    assert kind == "user"
    assert ident == "user@example.com"
