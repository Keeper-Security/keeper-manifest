"""CI tripwire: Reflect-and-Reorient (RR) gate language in watcher and boot prompts.

Scans committed watcher prompts under ``.internal/scripts/co-orchestrator-watcher/prompts/``
and optional boot prompts under ``.internal/orchestration/boot-prompts-archive/``. Missing RR
discipline strings fail fast with file + missing-check detail.

CONTEXT: closes the watcher-pattern audit gap where enforcement relied on prompt
text alone (Sibling-T track Q14).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]

_WATCHER_PROMPTS_GLOB = _REPO_ROOT / ".internal/scripts/co-orchestrator-watcher/prompts"
_BOOT_PROMPTS_DIR = _REPO_ROOT / ".internal/orchestration/boot-prompts-archive"
_RR_PROTOCOL_PATH = _REPO_ROOT / ".internal/orchestration/agent-reflect-and-reorient-protocol.md"
_VALIDATE_PROMPTS_SH = _REPO_ROOT / ".internal/scripts/co-orchestrator-watcher/validate-prompts.sh"


def _five_reads_present(text: str) -> bool:
    lowered = text.lower()
    if "read these 5" in lowered:
        return True
    if "five reads" in lowered:
        return True
    return re.search(r"(?<![0-9])5\s+reads", text, re.IGNORECASE) is not None


def _decision_markers_present(text: str) -> bool:
    lowered = text.lower()
    if "BOOT-RR" in text:
        return True
    if "reorient-decision" in lowered:
        return True
    if "PROCEED|REORIENT-NEEDED|ABORT" in text:
        return True
    return (
        "PROCEED" in text and "REORIENT-NEEDED" in text and "ABORT" in text
    )


def _rr_keyword_failures(rel_path: str, content: str) -> list[str]:
    """Return human-readable failure reasons (empty if all checks pass)."""
    lowered = content.lower()
    failures: list[str] = []

    if "reflect-and-reorient" not in lowered:
        failures.append("missing phrase Reflect-and-Reorient (case-insensitive)")
    if not any(k in lowered for k in ("rr gate", "rr protocol", "rr ritual")):
        failures.append("missing any of RR gate / RR protocol / RR ritual (case-insensitive)")
    if not _decision_markers_present(content):
        failures.append(
            "missing RR decision linkage: need BOOT-RR, or reorient-decision, "
            "or literal PROCEED|REORIENT-NEEDED|ABORT, or all three tokens "
            "PROCEED, REORIENT-NEEDED, ABORT",
        )
    if not _five_reads_present(content):
        failures.append(
            "missing 5-read discipline cue (need read these 5, five reads, "
            "or a standalone 5 reads token)",
        )

    return failures


@pytest.mark.parametrize(
    "prompt_path",
    sorted(_WATCHER_PROMPTS_GLOB.glob("*.md")),
    ids=lambda p: str(p.relative_to(_REPO_ROOT)),
)
def test_watcher_prompts_have_rr_gate(prompt_path: Path) -> None:
    """Every watcher heartbeat prompt must embed RR gate vocabulary."""
    assert prompt_path.is_file(), f"Expected watcher prompt file at {prompt_path}"
    text = prompt_path.read_text(encoding="utf-8")
    failures = _rr_keyword_failures(str(prompt_path.relative_to(_REPO_ROOT)), text)
    assert not failures, (
        f"{prompt_path.relative_to(_REPO_ROOT)} failed RR gate checks: "
        + "; ".join(failures)
    )


def test_rr_protocol_doc_exists_and_documents_parent_ritual() -> None:
    """Protocol doc exists and documents parent/orchestrator ritual + decisions."""
    assert _RR_PROTOCOL_PATH.is_file(), (
        f"Missing RR protocol doc at {_RR_PROTOCOL_PATH.relative_to(_REPO_ROOT)}"
    )
    raw = _RR_PROTOCOL_PATH.read_text(encoding="utf-8")

    heading_hits = [
        line.lower()
        for line in raw.splitlines()
        if re.match(r"^#{1,6}\s+", line.strip())
    ]
    assert any("parent" in h or "orchestrator" in h for h in heading_hits), (
        f"{_RR_PROTOCOL_PATH.relative_to(_REPO_ROOT)}: no markdown heading mentioning "
        "'parent' or 'orchestrator'"
    )

    lowered = raw.lower()
    assert "5 reads" in raw or "five reads" in lowered, (
        f"{_RR_PROTOCOL_PATH.relative_to(_REPO_ROOT)}: missing '5 reads' or 'five reads'"
    )

    for token in ("PROCEED", "REORIENT-NEEDED", "ABORT"):
        assert token in raw, (
            f"{_RR_PROTOCOL_PATH.relative_to(_REPO_ROOT)}: missing decision token {token!r}"
        )


def test_subagent_prompt_archive_rr_gates() -> None:
    """Boot prompts archive should carry the same RR vocabulary (future-proof)."""
    if not _BOOT_PROMPTS_DIR.is_dir():
        pytest.skip(f"No boot prompts dir at {_BOOT_PROMPTS_DIR.relative_to(_REPO_ROOT)}")

    failures_report: list[str] = []
    for md_path in sorted(_BOOT_PROMPTS_DIR.glob("*.md")):
        text = md_path.read_text(encoding="utf-8")
        fails = _rr_keyword_failures(str(md_path.relative_to(_REPO_ROOT)), text)
        if fails:
            rel = md_path.relative_to(_REPO_ROOT)
            failures_report.append(f"  {rel}: " + "; ".join(fails))

    assert not failures_report, (
        "Boot prompt RR gate drift:\n" + "\n".join(failures_report)
    )


def test_rr_gate_keywords_in_validate_prompts_sh() -> None:
    """Optional shell validator should mention RR / reorient checks."""
    if not _VALIDATE_PROMPTS_SH.is_file():
        pytest.skip(
            f"No validate script at {_VALIDATE_PROMPTS_SH.relative_to(_REPO_ROOT)}",
        )
    script_text = _VALIDATE_PROMPTS_SH.read_text(encoding="utf-8")
    lowered = script_text.lower()

    rr_blob_ok = (
        "reflect-and-reorient" in lowered
        or "reflect and reorient" in lowered
        or ("rr" in lowered and "gate" in lowered)
        or "reorient" in lowered
    )
    assert rr_blob_ok, (
        f"{_VALIDATE_PROMPTS_SH.relative_to(_REPO_ROOT)}: "
        "expected RR / Reflect-and-Reorient / reorient references for CI alignment"
    )
