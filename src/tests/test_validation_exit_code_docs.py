"""Tripwires for validation exit-code documentation."""

from __future__ import annotations

from pathlib import Path


def test_validation_stages_doc_lists_binding_exit_codes() -> None:
    doc = Path("docs/reference/VALIDATION_STAGES.md").read_text(encoding="utf-8")

    for code_name in (
        "EXIT_OK",
        "EXIT_GENERIC",
        "EXIT_SCHEMA",
        "EXIT_REF",
        "EXIT_CONFLICT",
        "EXIT_CAPABILITY",
    ):
        assert code_name in doc
    assert "intentionally overloaded" in doc
    assert "From `validate`" in doc


def test_cli_reference_lists_canonical_exit_codes() -> None:
    doc = Path("docs/reference/CLI_REFERENCE.md").read_text(encoding="utf-8")

    assert "| 1 | Unexpected/internal error." in doc
    assert (
        "| 2 | Schema invalid for `validate`; changes present for `plan` / `diff` / `apply --dry-run`."
        in doc
    )
    assert "| 3 | Reference error or dependency cycle." in doc
    assert "| 4 | Plan conflict (" in doc
    assert "| 5 | Provider/capability error (" in doc
