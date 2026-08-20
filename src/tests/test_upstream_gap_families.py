"""Offline tests for upstream-gap resource families.

These families have no Commander API support yet. They should:
- Load their JSON Schema without errors and carry status="upstream-gap".
- Return CapabilityError (not crash) when apply is attempted with the
  CommanderCliProvider in isolation (for families that have no Commander apply
  path at all, e.g. nhi-agent, ai-agent).
- Plan cleanly in mock mode with a documented upstream-gap note in the schema.
- Apply cleanly in mock mode (MockProvider simulates the apply without crashing).

Covers 10 upstream-gap families (task T13-13 requires ≥ 8).
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main as cli_main
from keeper_manifest.core import CapabilityError
from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY
from keeper_manifest.providers._commander_mixins import workflow_epm as workflow_epm_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_ROOT = REPO_ROOT / "src" / "keeper_manifest" / "core" / "schemas"
EXAMPLES_ROOT = REPO_ROOT / "examples"

# ---------------------------------------------------------------------------
# Family fixture definitions: each maps a canonical family id to an example
# manifest file path (relative to REPO_ROOT).
# ---------------------------------------------------------------------------

_UPSTREAM_GAP_EXAMPLES: list[tuple[str, str]] = [
    ("nhi-agent.v1", "examples/nhi/smoke-minimal.yaml"),
    ("ai-agent.v1", "examples/ai-agent/smoke-minimal.yaml"),
    ("cloud-jit.v1", "examples/cloud-jit/acme-cloud-jit.yaml"),
    ("pqc-policy.v1", "examples/pqc/acme-pqc-policy.yaml"),
    ("mcp-server-allowlist.v1", "examples/mcp/acme-mcp-allowlist.yaml"),
    ("mcp-secrets-binding.v1", "examples/mcp/acme-mcp-secrets.yaml"),
    ("spiffe-binding.v1", "examples/spiffe/acme-spiffe-binding.yaml"),
    ("itsm-approval-gate.v1", "examples/itsm-gate/acme-itsm-approval.yaml"),
    ("slack-approval-gate.v1", "examples/slack-gate/acme-slack-approval.yaml"),
    ("db-access-policy.v1", "examples/db-access/acme-db-access-policy.yaml"),
    # cspm-remediation.v1 and secret-scanner-bridge.v1 are now status="partial"
    # (bridge is fully wired; live Keeper API is a planned future GA milestone)
    ("pipeline-ephemeral-environment.v1", "examples/pipeline-envs/acme-pipeline-envs.yaml"),
    ("ai-act-profile.v1", "examples/ai-act/acme-ai-act-profile.yaml"),
    ("ai-agent-trust-chain.v1", "examples/trust-chain/acme-trust-chain.yaml"),
    ("keeper-agent-kit.v1", "examples/agent-kit/acme-agent-kit.yaml"),
    ("agent-memory-policy.v1", "examples/ai-coding-agents/acme-memory-policy.yaml"),
    ("agentic-skill-policy.v1", "examples/ai-coding-agents/acme-skill-policy.yaml"),
]

# Families for which the CommanderCLI provider's apply raises CapabilityError
# (not just the mock provider, which always simulates successfully).
_COMMANDER_APPLY_RAISES: set[str] = {"nhi-agent.v1", "ai-agent.v1"}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _schema_for(family: str) -> dict[str, Any]:
    rel = SCHEMA_RESOURCE_BY_FAMILY[family]
    return json.loads((SCHEMA_ROOT / rel).read_text(encoding="utf-8"))


def _example_path(rel: str) -> Path:
    return REPO_ROOT / rel


def _run(args: list[str], manifest_path: Path) -> Any:
    """Run a CLI command with a manifest, returning the CliRunner result."""
    runner = CliRunner()
    with runner.isolated_filesystem() as tmpdir:
        dst = Path(tmpdir) / "manifest.yaml"
        shutil.copy(manifest_path, dst)
        return runner.invoke(cli_main, args + [str(dst)], catch_exceptions=False)


# ---------------------------------------------------------------------------
# T13-13.1 - Schema metadata: every upstream-gap family must carry the proof
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family,_example", _UPSTREAM_GAP_EXAMPLES)
def test_upstream_gap_schema_loads_and_has_correct_status(family: str, _example: str) -> None:
    """Schema file must exist, parse as JSON, and carry status='upstream-gap'."""
    assert family in SCHEMA_RESOURCE_BY_FAMILY, f"{family} not found in SCHEMA_RESOURCE_BY_FAMILY"
    schema = _schema_for(family)
    proof = schema.get("x-keeper-live-proof")
    assert isinstance(proof, dict), f"{family}: missing x-keeper-live-proof block in schema"
    status = proof.get("status")
    assert status == "upstream-gap", f"{family}: expected status='upstream-gap', got {status!r}"


# ---------------------------------------------------------------------------
# T13-13.2 - Example manifests exist and carry the correct schema field
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family,example", _UPSTREAM_GAP_EXAMPLES)
def test_upstream_gap_example_exists_and_matches_family(family: str, example: str) -> None:
    """Example YAML must exist and declare the correct schema family."""
    path = _example_path(example)
    assert path.exists(), f"Example not found: {example}"

    docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(d, dict)]
    schemas_declared = [d["schema"] for d in docs if d.get("schema")]
    assert schemas_declared, f"{example}: no 'schema:' field found in any YAML document"
    assert family in schemas_declared, (
        f"{example}: expected schema={family!r}, found {schemas_declared}"
    )


# ---------------------------------------------------------------------------
# T13-13.3 - Mock plan: must not crash; exit 0 (empty) or 2 (changes present)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family,example", _UPSTREAM_GAP_EXAMPLES)
def test_upstream_gap_mock_plan_does_not_crash(family: str, example: str) -> None:
    """Mock plan for upstream-gap families must exit 0 (no resources) or 2 (CREATE changes).

    Exit 2 for plan means 'changes present' (CREATE because no live readback
    for upstream-gap families).  Neither exit 1 nor an unhandled exception is
    acceptable.
    """
    result = _run(["--provider", "mock", "plan"], _example_path(example))
    assert result.exit_code in (0, 2), (
        f"{family}: unexpected plan exit code {result.exit_code}.\nOutput:\n{result.output[:800]}"
    )


# ---------------------------------------------------------------------------
# T13-13.4 - Mock apply: must succeed (exit 0); MockProvider simulates apply
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("family,example", _UPSTREAM_GAP_EXAMPLES)
def test_upstream_gap_mock_apply_does_not_crash(family: str, example: str) -> None:
    """Mock apply for upstream-gap families must succeed (exit 0).

    MockProvider simulates apply for all families including upstream-gap ones,
    so apply should complete without error.
    """
    result = _run(
        ["--provider", "mock", "apply", "--yes"],
        _example_path(example),
    )
    assert result.exit_code == 0, (
        f"{family}: unexpected apply exit code {result.exit_code}.\nOutput:\n{result.output[:800]}"
    )


# ---------------------------------------------------------------------------
# T13-13.5 - Commander apply stubs: nhi and ai-agent raise CapabilityError
# ---------------------------------------------------------------------------


def _commander_provider_for_apply(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    """Create a CommanderCliProvider instance patched for offline apply tests."""
    monkeypatch.setattr(
        workflow_epm_mixin,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    setattr(provider, "_manifest_source", {})
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: object())
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda fn: fn())
    return provider


def _minimal_plan(resource_type: str = "nhi") -> Any:
    """Build a minimal one-item Plan for testing Commander apply stubs."""
    from keeper_manifest.core.diff import Change, ChangeKind  # noqa: PLC0415
    from keeper_manifest.core.planner import Plan  # noqa: PLC0415

    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="test.resource",
        resource_type=resource_type,
        title="Test Resource",
        keeper_uid="",
        after={"uid_ref": "test.resource"},
    )
    return Plan("test-manifest", [change], ["test.resource"])


@pytest.mark.parametrize(
    "family,apply_method,resource_type",
    [
        ("nhi-agent.v1", "apply_nhi_plan", "nhi"),
        ("ai-agent.v1", "apply_ai_agent_plan", "ai_agent"),
    ],
)
def test_commander_apply_raises_capability_error_with_message(
    family: str,
    apply_method: str,
    resource_type: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CommanderCliProvider.apply_*_plan raises CapabilityError for upstream-gap families.

    These families have no Commander apply path; the provider must raise
    CapabilityError with a descriptive message rather than crashing silently.
    """
    provider = _commander_provider_for_apply(monkeypatch)
    plan = _minimal_plan(resource_type)

    with pytest.raises(CapabilityError) as exc_info:
        getattr(provider, apply_method)(plan)

    err = exc_info.value
    assert err.reason, f"{family}: CapabilityError.reason must not be empty"
    assert err.next_action, f"{family}: CapabilityError.next_action must not be empty"
    # Reason must mention the upstream-gap context, not be a generic error.
    reason_lower = err.reason.lower()
    assert any(
        keyword in reason_lower
        for keyword in ("unavailable", "upstream", "nhi", "ai-agent", "commander", "api")
    ), f"{family}: CapabilityError.reason does not mention the gap context: {err.reason!r}"


# ---------------------------------------------------------------------------
# T13-13.6 - Discover upstream gaps raise CapabilityError
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "family,discover_method,expected",
    [
        ("nhi-agent.v1", "discover_nhi", "NHI PAM identity lifecycle API"),
        ("ai-agent.v1", "discover_ai_agent", "AI Agent lifecycle API"),
        ("jit-access.v1", "discover_jit", "Vendor PAM v0.2.0"),
        ("jit-access.v1", "discover_jit_access", "Vendor PAM v0.2.0"),
    ],
)
def test_commander_discover_upstream_gap_raises_capability_error(
    family: str,
    discover_method: str,
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Commander discovery gaps must fail closed with an actionable version note."""
    provider = _commander_provider_for_apply(monkeypatch)
    with pytest.raises(CapabilityError) as exc_info:
        getattr(provider, discover_method)(None)

    assert expected in str(exc_info.value), (
        f"{family}.{discover_method}(): missing version note in {exc_info.value!s}"
    )


# ---------------------------------------------------------------------------
# T13-13.7 - Validate: upstream-gap example validates against its schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "family,example",
    [
        ("nhi-agent.v1", "examples/nhi/smoke-minimal.yaml"),
        ("pqc-policy.v1", "examples/pqc/acme-pqc-policy.yaml"),
        ("mcp-server-allowlist.v1", "examples/mcp/acme-mcp-allowlist.yaml"),
        ("spiffe-binding.v1", "examples/spiffe/acme-spiffe-binding.yaml"),
        ("itsm-approval-gate.v1", "examples/itsm-gate/acme-itsm-approval.yaml"),
        ("slack-approval-gate.v1", "examples/slack-gate/acme-slack-approval.yaml"),
        ("cloud-jit.v1", "examples/cloud-jit/acme-cloud-jit.yaml"),
        ("db-access-policy.v1", "examples/db-access/acme-db-access-policy.yaml"),
    ],
)
def test_upstream_gap_example_validates_against_schema(family: str, example: str) -> None:
    """Example manifest must pass `keeper-manifest validate` without errors."""
    runner = CliRunner()
    path = _example_path(example)
    with runner.isolated_filesystem() as tmpdir:
        dst = Path(tmpdir) / "manifest.yaml"
        shutil.copy(path, dst)
        result = runner.invoke(
            cli_main,
            ["validate", str(dst)],
            catch_exceptions=False,
        )
    assert result.exit_code == 0, (
        f"{family}: validate failed (exit {result.exit_code}).\nOutput:\n{result.output[:600]}"
    )
