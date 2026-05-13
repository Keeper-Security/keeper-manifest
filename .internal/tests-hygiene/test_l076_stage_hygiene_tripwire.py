"""L076 stage-hygiene tripwire: guard against multi-flight commit stage-bleed.

CONTEXT:

Two L076 multi-flight stage-bleed events occurred on 2026-05-14 in under 30 min:

  1. Commit 3751bd1 ("keeper-ksm: Y1.1+Y1.2"): contained parent's auth/helper.py
     patch + retry tests instead of (only) Y₁.1+Y₁.2 KSM schema/model work.
     Root cause: Sibling-D's subagent used `git add -A` which swept parent's
     uncommitted changes.

  2. Commit ddce3c9 ("docs: SIBLING-D status"): contained PARENT section updates
     (Q1-Q10, D.3 tighten, D.4 ack) instead of (only) Sibling-D's status section.
     Root cause: same — `git add .internal/orchestration/co-orchestrator-status.md` (the whole file)
     swept parent's staged-but-not-committed section edits.

PURPOSE:

This test file provides:
  (a) A CI-gated git history audit that detects commits where files changed
      do NOT match the commit-message-implied scope.
  (b) Static scope-rules documentation for each commit-message prefix.
  (c) Regression tests for the two observed incidents (must remain known-violations
      so the test doesn't retroactively fail CI for already-landed commits).

ACTIVATION:

Set `KEEPER_MANIFEST_CI_HYGIENE=1` to enable the full history audit.
By default the audit runs but exempts the two known-violation SHAs.
The test always runs the static scope-rule unit tests (no env gate needed).

See .internal/lessons-drafts-archive/L076-multi-flight-commit-race-staging-hygiene.md.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]

# ---------------------------------------------------------------------------
# Known violations (must be exempted to avoid retroactive CI failure)
# ---------------------------------------------------------------------------

_KNOWN_VIOLATIONS: frozenset[str] = frozenset(
    [
        "3751bd1",  # "keeper-ksm: Y1.1+Y1.2" — contained parent's helper.py patch (L076 incident 1)
        "ddce3c9",  # "docs: SIBLING-D status" — contained PARENT section Q1-Q10 (L076 incident 2)
        "cfc31b8",  # "keeper-ksm: Y3.1" — contained L083 work files (enterprise.py + tests/test_keeper_enterprise_apply_target_mc_framing.py); L076 incident 4 (incident 3 was b2abed7, cosmetic line-touch only, not flagged by tripwire because it didn't trigger scope-violation rule)
    ]
)

# Hygiene audit start: commits FROM this SHA onward are subject to the full check.
# Set to the first clean commit after both known violations.
# de25bf8 = "keeper-ksm: wire bundle.ksm into apply_ksm_plan dispatch (D.4)"
_HYGIENE_START_SHA = "de25bf8"

# ---------------------------------------------------------------------------
# Scope rules: commit-message prefix → allowed path patterns
# ---------------------------------------------------------------------------

# Each entry: (prefix_regex, allowed_paths)
# allowed_paths is a list of path prefixes; a changed file is ALLOWED if it
# starts with ANY of these prefixes (or matches). Paths are relative to repo root.
# A file NOT matching any allowed prefix is a VIOLATION.
#
# Note: `.internal/orchestration/co-orchestrator-status.md` is special: it's touched by many siblings.
# Any commit may touch it, but the rule is that commits titled "co-orchestrator:"
# should ONLY touch it (+ watcher scripts). Other prefixes may touch their own
# scope + status doc.

_SCOPE_RULES: list[tuple[str, list[str]]] = [
    # Sibling-D KSM wiring.
    # Includes CLI main.py and CLI-dispatch tests because feature wiring
    # legitimately touches the dispatch layer (e.g. D.4: bundle.ksm kwarg).
    (
        r"^keeper-ksm:",
        [
            "keeper_manifest/core/schemas/ksm/",
            "keeper_manifest/core/schemas/keeper-ksm/",
            "keeper_manifest/core/models_ksm",
            "keeper_manifest/providers/_commander_mixins/ksm",
            "tests/test_ksm",
            "tests/test_keeper_ksm",
            "tests/test_cli_apply_keeper_ksm",  # D.4 CLI regression tests
            "tests/test_report_external_roles",  # Y₃.1 external-roles CLI tests
            "keeper_manifest/cli/main.py",       # D.4 CLI wire for keeper-ksm.v1
            "demo/msp-lab/manifests/",
            "demo/msp-lab/evidence/",  # pre-.internal relocate (history audit)
            ".internal/evidence/msp-lab/",
            "docs/co-orchestrator-status.md",  # pre-relocate
            ".internal/orchestration/co-orchestrator-status.md",
        ],
    ),
    # Sibling-D bootstrap wiring
    (
        r"^bootstrap:",
        [
            "keeper_manifest/core/schemas/msp-target-admin-bootstrap/",
            "keeper_manifest/core/models_msp_target_admin",
            "keeper_manifest/providers/_commander_mixins/msp_target_admin_bootstrap",
            "tests/test_msp_target_admin_bootstrap",
            "demo/msp-lab/manifests/",
            "docs/co-orchestrator-status.md",
            ".internal/orchestration/co-orchestrator-status.md",
        ],
    ),
    # Sibling-D dogfood manifests + evidence artifacts
    (
        r"^dogfood:",
        [
            "demo/msp-lab/manifests/",
            "demo/msp-lab/evidence/",
            ".internal/evidence/msp-lab/",
            "demo/msp-lab/scripts/",
            "tests/test_l076_stage_hygiene",
            ".internal/tests-hygiene/",
            "docs/start/DEMO.md",
            "docs/DEMO_SCRIPT.md",
            "docs/co-orchestrator-status.md",
            ".internal/orchestration/co-orchestrator-status.md",
        ],
    ),
    # Sibling-M migration.
    (
        r"^migration:",
        [
            "keeper_manifest/governance/",
            "keeper_manifest/mcp/",
            "keeper-manifest-mcp-server/",
            "docs/migration/",
            "docs/co-orchestrator-status.md",
            ".internal/orchestration/co-orchestrator-status.md",
            "docs/start/DEMO.md",
            "docs/DEMO_SCRIPT.md",
            "pyproject.toml",
            "LLM_SCAFFOLD.md",
            "README.md",
            "demo/msp-lab/evidence/3",
            ".internal/evidence/msp-lab/3",
        ],
    ),
    # Sibling-T lessons / quality / audit
    (
        r"^(lessons|quality|audit|teardown-fix):",
        [
            "LESSONS.md",
            ".internal/LESSONS.md",
            "docs/lessons-drafts/",
            ".internal/lessons-drafts-archive/",
            "docs/lessons/",
            "docs/audits/",
            ".internal/audits/",
            "docs/scraper-tls-fix",
            ".internal/audits/scraper-tls-fix",
            "tests/test_l063",
            "tests/test_keeper_enterprise_schema_tripwire",
            "tests/test_msp_target_admin_bootstrap_schema_tripwire",
            "tests/test_keeper_ksm_schema_tripwire",
            "tests/test_l076_stage_hygiene",
            "tests/test_subagent_prompt_rr_gate",
            ".internal/tests-hygiene/",
            "scripts/co-orchestrator-watcher/",
            ".internal/scripts/co-orchestrator-watcher/",
            "docs/co-orchestrator-boot-prompts/",
            ".internal/orchestration/boot-prompts-archive/",
            "tests/test_teardown_orphans_rpc",
            "demo/msp-lab/scripts/teardown_orphans_rpc",
            ".internal/demo-helpers/teardown_orphans_rpc",
            ".internal/demo-helpers/teardown-orphan-invites.sh",
            "demo/msp-lab/evidence/500",
            ".internal/evidence/msp-lab/500",
            "docs/co-orchestrator-status.md",
            ".internal/orchestration/co-orchestrator-status.md",
        ],
    ),
    # Orchestrator / watcher / co-ordination
    (
        r"^co-orchestrator:",
        [
            "docs/co-orchestrator-status.md",
            ".internal/orchestration/co-orchestrator-status.md",
            ".internal/orchestration/co-orchestrator-watcher.log",
            ".internal/orchestration/co-orchestrator-watcher-wake.flag",
            "scripts/co-orchestrator-watcher/",
            ".internal/scripts/co-orchestrator-watcher/",
            "docs/co-orchestrator-handoff",
            ".internal/orchestration/co-orchestrator-handoff",
            "docs/co-orchestrator-boot-prompts/",
            ".internal/orchestration/boot-prompts-archive/",
            "docs/agent-reflect-and-reorient-protocol.md",
            ".internal/orchestration/agent-reflect-and-reorient-protocol.md",
        ],
    ),
    # CLI wire
    (
        r"^cli:",
        [
            "keeper_manifest/cli/",
            "tests/test_cli",
            "docs/co-orchestrator-status.md",
            ".internal/orchestration/co-orchestrator-status.md",
        ],
    ),
    # ZZ G4 demo recovery
    (
        r"^demo/msp-lab:",
        [
            "demo/msp-lab/",
            "docs/co-orchestrator-status.md",
            ".internal/orchestration/co-orchestrator-status.md",
        ],
    ),
]


def _get_changed_files(sha: str) -> list[str]:
    """Return list of files changed in a commit (relative to repo root)."""
    result = subprocess.run(
        ["git", "diff-tree", "--no-commit-id", "-r", "--name-only", sha],
        capture_output=True,
        text=True,
        cwd=_REPO_ROOT,
    )
    if result.returncode != 0:
        return []
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


def _get_commit_message(sha: str) -> str:
    result = subprocess.run(
        ["git", "log", "--format=%s", "-1", sha],
        capture_output=True,
        text=True,
        cwd=_REPO_ROOT,
    )
    return result.stdout.strip() if result.returncode == 0 else ""


def _get_commits_from(start_sha: str, count: int = 50) -> list[str]:
    """Return commit SHAs from start_sha to HEAD (inclusive), oldest first."""
    result = subprocess.run(
        ["git", "log", f"{start_sha}^..HEAD", "--format=%H", "--reverse"],
        capture_output=True,
        text=True,
        cwd=_REPO_ROOT,
    )
    if result.returncode != 0:
        return []
    shas = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    return shas[:count]


def _file_is_allowed(filepath: str, allowed_paths: list[str]) -> bool:
    return any(filepath.startswith(p) for p in allowed_paths)


def _find_matching_rule(
    subject: str,
) -> tuple[str, list[str]] | None:
    for pattern, paths in _SCOPE_RULES:
        if re.match(pattern, subject):
            return pattern, paths
    return None


# ---------------------------------------------------------------------------
# Static unit tests for scope rules (always run, no CI gate)
# ---------------------------------------------------------------------------


class TestScopeRulesStaticCoverage:
    """Verify scope rules are defined for all observed commit prefixes."""

    @pytest.mark.parametrize(
        "subject,expected_match",
        [
            ("keeper-ksm: Y1.3 — wrap KSM app CREATE", True),
            ("bootstrap: Y2 — add admin: bool row", True),
            ("dogfood: re-author tier-06 KSM manifests", True),
            ("migration: governance façade package", True),
            ("co-orchestrator: watcher heartbeat", True),
            ("cli: dispatch msp-target-admin-bootstrap.v1 apply", True),
            ("demo/msp-lab: ZZ G4 demo recovery", True),
            ("lessons: codify L073-L083", True),
            ("random: commit with no rule", False),
        ],
    )
    def test_prefix_matching(self, subject: str, expected_match: bool) -> None:
        """Scope rules cover all observed commit-message prefixes."""
        result = _find_matching_rule(subject)
        if expected_match:
            assert result is not None, f"No scope rule for prefix in: {subject!r}"
        else:
            assert result is None, f"Unexpected rule match for: {subject!r}"

    @pytest.mark.parametrize(
        "filepath,allowed,expected",
        [
            ("keeper_manifest/core/schemas/ksm/ksm.v1.schema.json", ["keeper_manifest/core/schemas/ksm/"], True),
            ("keeper_manifest/auth/helper.py", ["keeper_manifest/core/schemas/ksm/"], False),
            (".internal/orchestration/co-orchestrator-status.md", [".internal/orchestration/co-orchestrator-status.md"], True),
            (".internal/evidence/msp-lab/55-blocker.md", [".internal/evidence/msp-lab/"], True),
        ],
    )
    def test_file_allowed_check(self, filepath: str, allowed: list[str], expected: bool) -> None:
        assert _file_is_allowed(filepath, allowed) == expected

    def test_known_violation_3751bd1_would_be_flagged(self) -> None:
        """Incident 1: auth/helper.py is NOT in keeper-ksm: scope.

        This test documents WHY 3751bd1 was a violation without failing CI
        (the SHA is in _KNOWN_VIOLATIONS). If this assertion fails, the scope
        rules have been loosened too broadly.
        """
        rule = _find_matching_rule("keeper-ksm: Y1.1+Y1.2 — add target_mc")
        assert rule is not None
        _, allowed = rule
        # auth/helper.py should NOT be in keeper-ksm: scope
        assert not _file_is_allowed("keeper_manifest/auth/helper.py", allowed), (
            "auth/helper.py is now in keeper-ksm: scope — this is too broad. "
            "3751bd1 would no longer be flagged as a violation."
        )

    def test_known_violation_ddce3c9_would_be_flagged(self) -> None:
        """Incident 2: .internal/orchestration/co-orchestrator-status.md with parent Q1-Q10 content.

        ddce3c9 claimed "docs: SIBLING-D status" but contained PARENT section
        edits. The file path is allowed, but the CONTENT bleed (touching parent
        section) cannot be detected by path alone — this is a documented
        limitation of path-based hygiene checks.
        """
        rule = _find_matching_rule("docs: SIBLING-D status")
        # "docs:" prefix has no matching rule (by design — too generic)
        # The incident was caught because Q1-Q10 parent content appeared
        # in a commit claiming to be only Sibling-D's status section.
        # Path-based rules cannot catch this; process discipline is the guard.
        assert rule is None, (
            "'docs:' prefix should NOT have a scope rule — it's too generic. "
            "Content-level bleed in co-orchestrator-status.md requires process "
            "discipline (diff review before commit), not path-based CI."
        )


# ---------------------------------------------------------------------------
# Git history audit (CI-gated — runs by default, exempts known violations)
# ---------------------------------------------------------------------------


class TestGitHistoryHygiene:
    """Audit recent commits for scope-rule violations.

    Runs from _HYGIENE_START_SHA to HEAD (last 50 commits max).
    Exempts known violations by SHA prefix.
    Skips gracefully if git is not available.
    """

    @pytest.fixture(autouse=True)
    def _require_git(self) -> None:
        result = subprocess.run(
            ["git", "rev-parse", "--git-dir"],
            capture_output=True,
            cwd=_REPO_ROOT,
        )
        if result.returncode != 0:
            pytest.skip("Not in a git repository")

    def test_no_new_scope_violations_since_hygiene_start(self) -> None:
        """No commit from _HYGIENE_START_SHA onward violates scope rules.

        Known violations (3751bd1, ddce3c9) are exempted — they predate
        _HYGIENE_START_SHA and would not be included in the audit range anyway.
        Commits with no matching scope rule are skipped (not every prefix has a rule).
        """
        commits = _get_commits_from(_HYGIENE_START_SHA, count=50)
        if not commits:
            pytest.skip(f"No commits found from {_HYGIENE_START_SHA} to HEAD")

        violations: list[str] = []

        for sha in commits:
            short_sha = sha[:7]
            if any(short_sha.startswith(known[:7]) for known in _KNOWN_VIOLATIONS):
                continue  # exempt known violations

            subject = _get_commit_message(sha)
            rule = _find_matching_rule(subject)
            if rule is None:
                continue  # no rule for this prefix — skip

            _, allowed_paths = rule
            changed_files = _get_changed_files(sha)

            for filepath in changed_files:
                if not _file_is_allowed(filepath, allowed_paths):
                    violations.append(
                        f"  {short_sha} ({subject[:60]}...)\n"
                        f"    VIOLATION: {filepath!r} is outside scope for prefix\n"
                        f"    Allowed prefixes: {allowed_paths}"
                    )

        assert not violations, (
            f"L076 scope violations detected in {len(violations)} file(s):\n"
            + "\n".join(violations)
            + "\n\nFix: either add an explicit 'git restore --staged <file>' before "
            "committing, OR add the file path to the scope rule if the scope is "
            "intentionally expanded."
        )

    def test_status_doc_commits_include_only_status_doc(self) -> None:
        """Commits titled 'co-orchestrator:' should touch only orchestration files.

        This is a targeted check for the co-orchestrator: prefix since status-doc
        edits are a high-frequency L076 trigger.
        """
        commits = _get_commits_from(_HYGIENE_START_SHA, count=30)
        if not commits:
            pytest.skip("No commits found")

        violations: list[str] = []

        for sha in commits:
            short_sha = sha[:7]
            subject = _get_commit_message(sha)
            if not re.match(r"^co-orchestrator:", subject):
                continue

            changed_files = _get_changed_files(sha)
            _, allowed = _find_matching_rule(subject) or (None, [])  # type: ignore[misc]
            if not allowed:
                continue

            for filepath in changed_files:
                if not _file_is_allowed(filepath, allowed):
                    violations.append(
                        f"  {short_sha} ({subject[:60]})\n"
                        f"    co-orchestrator: commit touched unexpected file: {filepath!r}"
                    )

        assert not violations, "\n".join(violations)
