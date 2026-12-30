"""Validation and mock-plan coverage for all ``examples/**/*.{yaml,yml}`` files and CI gates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli.main import main as cli_main
from keeper_manifest.core.errors import ManifestError, SchemaError
from keeper_manifest.core.manifest import (
    load_declarative_manifest,
    load_declarative_manifest_document,
    read_manifest_document,
)
from keeper_manifest.core.schema import SCHEMA_RESOURCE_BY_FAMILY, validate_manifest

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLES_DIR = REPO_ROOT / "examples"
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"

# Root-level examples (original subset)
EXAMPLE_MANIFESTS: tuple[Path, ...] = tuple(sorted(EXAMPLES_DIR.glob("*.yaml")))

# All examples including subdirectories (.yaml and .yml)
ALL_EXAMPLE_FILES: tuple[Path, ...] = tuple(
    sorted([*EXAMPLES_DIR.rglob("*.yaml"), *EXAMPLES_DIR.rglob("*.yml")])
)
ALL_EXAMPLE_MANIFESTS = ALL_EXAMPLE_FILES

# Explicit non-manifest YAML fixtures under examples/ (zero blanket skips allowed).
EXPLICIT_NON_MANIFEST_YAML: dict[str, str] = {
    "05-mcp-server-local-dev/fixtures/mcp-manifest.yml": "MCP local-dev sample fixture (`kind:`)",
    "ci/github-actions.yml": "GitHub Actions workflow template (`jobs:`)",
    "demo/showcase/migrate-demo/docker-compose.yml": "Docker Compose demo (`services:`)",
    "msp-demo/compose/gw-healthcare.yml": "Docker Compose gateway fixture (`services:`)",
    "msp-demo/compose/gw-ot.yml": "Docker Compose gateway fixture (`services:`)",
    "msp-demo/compose/gw-saas.yml": "Docker Compose gateway fixture (`services:`)",
}

# Explicit legacy `version: 1` PAM manifests without top-level `schema:` key.
EXPLICIT_PAM_V1_MANIFESTS: frozenset[str] = frozenset(
    {
        "db-proxy/pam-database-keeperdb-proxy.yaml",
        "pam/pam-environment.yaml",
        "pam-database-cluster.yaml",
        "pam-machine-multi.yaml",
        "pamDatabase.yaml",
        "pamDirectory.yaml",
        "pamMachine.yaml",
        "pamRemoteBrowser.yaml",
    }
)

# Explicit preview-gated cross-reference example that intentionally emits 1 conflict row
# unless KEEPER_MANIFEST_PREVIEW=1 is enabled.
EXPLICIT_PREVIEW_GATED_PLAN_EXAMPLES: frozenset[str] = frozenset(
    {
        "jit/jit-access-with-rotation-link.yaml",
    }
)

# Memberships cannot safely resolve a native IdP group ID from an empty mock
# inventory. These examples must fail closed with only this specific conflict.
EXPLICIT_NATIVE_GROUP_ID_PLAN_EXAMPLES: dict[str, int] = {
    "privileged-access/keeper-privileged-access.yaml": 2,
    "privileged-access/smoke-minimal.yaml": 1,
    "showcase/per-mc/manufacturing/privileged-access.yaml": 1,
}

GALLERY_EXAMPLES: tuple[Path, ...] = tuple(
    EXAMPLES_DIR / path
    for path in (
        "pam/acme-pam-gateway.yaml",
        "pam/acme-rotation.yaml",
        "pam/acme-jit-access.yaml",
        "enterprise/acme-enterprise-setup.yaml",
        "enterprise/acme-policy.yaml",
        "enterprise/acme-scim.yaml",
        "enterprise/acme-enterprise-api-key.yaml",
        "ksm/acme-ksm-apps.yaml",
        "ksm/acme-ksm-pipeline.yaml",
        "siem/acme-siem-alerts.yaml",
        "integrations/acme-webhook-routing.yaml",
        "compliance/acme-compliance-bundle.yaml",
        "k8s/acme-eso.yaml",
        "terraform/acme-terraform.yaml",
    )
)


def _example_id(manifest_path: Path) -> str:
    try:
        return manifest_path.relative_to(EXAMPLES_DIR).as_posix()
    except ValueError:
        return manifest_path.name


DECLARATIVE_EXAMPLE_MANIFESTS: tuple[Path, ...] = tuple(
    path for path in ALL_EXAMPLE_FILES if _example_id(path) not in EXPLICIT_NON_MANIFEST_YAML
)


def test_root_examples_exist() -> None:
    assert len(EXAMPLE_MANIFESTS) >= 10


def test_all_examples_exist_and_partition_cleanly_without_blanket_skips() -> None:
    """KM-32: All 266 examples/**/*.{yaml,yml} partition into 252 schema + 8 PAM v1 + 6 non-manifest."""
    assert len(ALL_EXAMPLE_FILES) == 266
    rel_ids = {_example_id(p) for p in ALL_EXAMPLE_FILES}
    assert set(EXPLICIT_NON_MANIFEST_YAML) <= rel_ids
    assert EXPLICIT_PAM_V1_MANIFESTS <= rel_ids
    assert set(EXPLICIT_NON_MANIFEST_YAML).isdisjoint(EXPLICIT_PAM_V1_MANIFESTS)

    schema_rels: set[str] = set()
    for path in DECLARATIVE_EXAMPLE_MANIFESTS:
        rel = _example_id(path)
        docs = [
            doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if doc is not None
        ]
        assert docs, f"{rel} is empty"
        if rel in EXPLICIT_PAM_V1_MANIFESTS:
            assert len(docs) == 1 and isinstance(docs[0], dict)
            assert str(docs[0].get("version")) == "1"
            assert "schema" not in docs[0]
        else:
            assert all(isinstance(d, dict) and isinstance(d.get("schema"), str) for d in docs), (
                f"{rel} has neither schema: nor explicit PAM v1 / non-manifest classification"
            )
            schema_rels.add(rel)

    assert len(schema_rels) == 252
    assert len(EXPLICIT_PAM_V1_MANIFESTS) == 8
    assert len(EXPLICIT_NON_MANIFEST_YAML) == 6
    assert len(DECLARATIVE_EXAMPLE_MANIFESTS) == 260

    # Verify non-manifest YAML files are valid YAML with their expected top-level markers.
    for rel in EXPLICIT_NON_MANIFEST_YAML:
        parsed = yaml.safe_load((EXAMPLES_DIR / rel).read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)
        assert "schema" not in parsed


def test_all_registry_families_have_example() -> None:
    """Every registered family (58/58) must have at least one schema-field example."""
    from scripts.coverage.capability_audit import example_schema_coverage

    coverage = example_schema_coverage(EXAMPLES_DIR)

    assert coverage["covered_count"] == len(SCHEMA_RESOURCE_BY_FAMILY) == 58
    assert coverage["missing"] == []
    assert coverage["extra"] == []


def test_gallery_examples_exist() -> None:
    missing = [
        path.relative_to(EXAMPLES_DIR).as_posix() for path in GALLERY_EXAMPLES if not path.is_file()
    ]

    assert missing == []


@pytest.mark.parametrize("manifest_path", EXAMPLE_MANIFESTS, ids=_example_id)
def test_root_example_validate_manifest_succeeds(manifest_path: Path) -> None:
    document = read_manifest_document(manifest_path)

    family = validate_manifest(document)

    assert family


@pytest.mark.parametrize("manifest_path", DECLARATIVE_EXAMPLE_MANIFESTS, ids=_example_id)
def test_all_examples_validate_and_typed_load_succeeds_without_skips(
    manifest_path: Path,
) -> None:
    """KM-32: All 260 declarative example manifests pass schema + semantic + typed-model loading."""
    rel = _example_id(manifest_path)
    if rel in EXPLICIT_PAM_V1_MANIFESTS:
        doc = read_manifest_document(manifest_path)
        assert validate_manifest(doc) == "pam-environment.v1"
        loaded_pam = load_declarative_manifest(manifest_path)
        assert loaded_pam is not None
        return

    documents = [
        document
        for document in yaml.safe_load_all(manifest_path.read_text(encoding="utf-8"))
        if document is not None
    ]
    assert documents, f"{rel} has no YAML documents"
    for document in documents:
        assert isinstance(document, dict) and isinstance(document.get("schema"), str)
        family = validate_manifest(document)
        assert family in SCHEMA_RESOURCE_BY_FAMILY
        loaded = load_declarative_manifest_document(document, validate=True)
        assert loaded is not None


def test_km32_all_declarative_examples_mock_plan_valid_json_and_zero_unexpected_conflicts() -> None:
    """KM-32: Examples have no conflicts except explicit fail-closed capability gates."""
    runner = CliRunner()
    failures: list[str] = []

    for manifest_path in DECLARATIVE_EXAMPLE_MANIFESTS:
        rel = _example_id(manifest_path)
        if rel in EXPLICIT_PREVIEW_GATED_PLAN_EXAMPLES:
            # Verify both sides of the documented preview gate: conflict==1 when off, 0 when on.
            gated_off = runner.invoke(
                cli_main,
                ["--provider", "mock", "plan", str(manifest_path), "--json"],
                env={"KEEPER_MANIFEST_PREVIEW": ""},
                catch_exceptions=False,
            )
            assert gated_off.exit_code == 4, f"{rel} expected exit 4 when preview off"
            off_payload = json.loads(gated_off.stdout)
            assert off_payload["summary"]["conflict"] == 1

            gated_on = runner.invoke(
                cli_main,
                ["--provider", "mock", "plan", str(manifest_path), "--json"],
                env={"KEEPER_MANIFEST_PREVIEW": "1"},
                catch_exceptions=False,
            )
            assert gated_on.exit_code in (0, 2), f"{rel} failed with preview=1: {gated_on.output}"
            on_payload = json.loads(gated_on.stdout)
            assert on_payload["summary"]["conflict"] == 0
            continue
        if rel in EXPLICIT_NATIVE_GROUP_ID_PLAN_EXAMPLES:
            guarded = runner.invoke(
                cli_main,
                ["--provider", "mock", "plan", str(manifest_path), "--json"],
                catch_exceptions=False,
            )
            assert guarded.exit_code == 4, f"{rel} must refuse unverified IdP membership"
            guarded_payload = json.loads(guarded.stdout)
            assert (
                guarded_payload["summary"]["conflict"]
                == (EXPLICIT_NATIVE_GROUP_ID_PLAN_EXAMPLES[rel])
            )
            assert all(
                change.get("kind") != "conflict"
                or change.get("reason")
                == "unique native group ID in the user's PAM configuration is required"
                for change in guarded_payload["changes"]
            )
            continue

        res = runner.invoke(
            cli_main,
            ["--provider", "mock", "plan", str(manifest_path), "--json"],
            catch_exceptions=False,
        )
        if res.exit_code not in (0, 2):
            failures.append(f"{rel}: exit_code={res.exit_code} output={res.output[:200]!r}")
            continue
        try:
            payload = json.loads(res.stdout)
        except json.JSONDecodeError as exc:
            failures.append(f"{rel}: invalid JSON stdout ({exc}): {res.stdout[:200]!r}")
            continue
        if payload.get("schema") == "keeper-manifest-apply-envelope.v1":
            summary_by_ctx = payload.get("summary_by_context")
            if not isinstance(summary_by_ctx, dict) or not summary_by_ctx:
                failures.append(f"{rel}: malformed envelope summary_by_context: {summary_by_ctx!r}")
                continue
            for ctx_name, ctx_summary in summary_by_ctx.items():
                if not isinstance(ctx_summary, dict) or set(ctx_summary) < {
                    "create",
                    "update",
                    "delete",
                    "conflict",
                    "noop",
                }:
                    failures.append(f"{rel}[{ctx_name}]: malformed summary keys: {ctx_summary!r}")
                elif ctx_summary["conflict"] != 0:
                    failures.append(
                        f"{rel}[{ctx_name}]: unexpected mock-plan conflict count: {ctx_summary!r}"
                    )
            continue

        summary = payload.get("summary")
        if not isinstance(summary, dict) or set(summary) < {
            "create",
            "update",
            "delete",
            "conflict",
            "noop",
        }:
            failures.append(f"{rel}: malformed summary keys: {summary!r}")
            continue
        if summary["conflict"] != 0:
            failures.append(f"{rel}: unexpected mock-plan conflict count: {summary!r}")

    assert failures == [], "\n".join(failures)


def test_km32_synthetic_nested_invalid_typed_model_manifest_is_caught(tmp_path: Path) -> None:
    """KM-32: Negative control proving nested typed-model/schema errors fail closed."""
    nested_dir = tmp_path / "examples" / "nested" / "deep"
    nested_dir.mkdir(parents=True)
    bad_manifest = nested_dir / "broken-spiffe.yaml"
    bad_manifest.write_text(
        yaml.safe_dump(
            {
                "schema": "spiffe-binding.v1",
                "name": "broken-spiffe",
                "trust_domain": "acme.com",
                "allowed_audience": ["typo-singular-field"],
            }
        ),
        encoding="utf-8",
    )
    doc = yaml.safe_load(bad_manifest.read_text(encoding="utf-8"))
    with pytest.raises((SchemaError, ManifestError, ValueError)):
        load_declarative_manifest_document(doc, validate=True)

    res = CliRunner().invoke(cli_main, ["validate", str(bad_manifest)], catch_exceptions=False)
    assert res.exit_code != 0


def test_km32_ci_workflow_does_not_suppress_docs_or_examples_and_never_swallows_plan_failures() -> (
    None
):
    """KM-32: .github/workflows/ci.yml must not paths-ignore docs/md/examples or use || true on plan."""
    raw_ci = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    ci_doc = yaml.safe_load(raw_ci)
    on_block = ci_doc.get("on") or ci_doc.get(True)
    assert isinstance(on_block, dict)

    for event_name in ("push", "pull_request"):
        event_cfg = on_block.get(event_name) or {}
        ignored = set(event_cfg.get("paths-ignore") or [])
        for forbidden_ignore in ("**.md", "docs/**", "examples/**", "examples/**.yaml"):
            assert forbidden_ignore not in ignored, (
                f"CI {event_name}.paths-ignore suppresses {forbidden_ignore!r}"
            )

    assert "|| true" not in raw_ci, (
        "CI workflow must not swallow non-zero command exit codes with || true"
    )
    assert "test_examples_validate.py" in raw_ci or "run_local_gates.sh" in raw_ci
    assert "mkdocs build --strict" in raw_ci


def test_c1d_01_03_epm_policy_and_workflow_gate_examples_honest_and_mock_plan() -> None:
    """C1D-01/C1D-03: Maintained EPM & workflow-gate examples contain no passive fields and plan cleanly."""
    epm_examples = (
        EXAMPLES_DIR / "epm/acme-epm-policies.yaml",
        EXAMPLES_DIR / "showcase/per-mc/saas/epm-policy.yaml",
    )
    wf_examples = (
        EXAMPLES_DIR / "showcase/per-mc/saas/workflow-gate.yaml",
        EXAMPLES_DIR / "workflow-gate/acme-workflow-gates.yaml",
        EXAMPLES_DIR / "workflows/acme-workflow-gates.yaml",
    )

    for path in epm_examples:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert doc["schema"] == "epm-policy.v1"
        assert "default_policies" not in doc
        assert doc.get("policies"), f"{path} must declare at least one policy"
        for pol in doc["policies"]:
            for forbidden in ("rules", "applies_to_groups", "default_policy_category", "audit_log"):
                assert forbidden not in pol, f"{path} carries passive field {forbidden!r}"
            assert pol.get("default_effect") != "elevate"
        validate_manifest(doc)
        load_declarative_manifest_document(doc, validate=True)
        val_res = CliRunner().invoke(cli_main, ["validate", str(path)], catch_exceptions=False)
        assert val_res.exit_code == 0, val_res.output
        plan_res = CliRunner().invoke(
            cli_main,
            ["plan", str(path), "--provider", "mock", "--dry-run", "--json"],
            catch_exceptions=False,
        )
        assert plan_res.exit_code in {0, 2}, plan_res.output

    for path in wf_examples:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert doc["schema"] == "workflow-gate.v1"
        assert doc.get("workflows"), f"{path} must declare at least one workflow"
        for wf in doc["workflows"]:
            steps = wf.get("steps", [])
            assert len(steps) <= 1, f"{path} declares unsupported multi-step workflow"
            for step in steps:
                for forbidden in ("timeout_minutes", "auto_deny_on_timeout"):
                    assert forbidden not in step, f"{path} carries passive step field {forbidden!r}"
                for approver in step.get("approvers", []):
                    for forbidden in ("notify", "fallback_email"):
                        assert forbidden not in approver, (
                            f"{path} carries passive approver field {forbidden!r}"
                        )
        validate_manifest(doc)
        load_declarative_manifest_document(doc, validate=True)
        val_res = CliRunner().invoke(cli_main, ["validate", str(path)], catch_exceptions=False)
        assert val_res.exit_code == 0, val_res.output
        plan_res = CliRunner().invoke(
            cli_main,
            ["plan", str(path), "--provider", "mock", "--dry-run", "--json"],
            catch_exceptions=False,
        )
        assert plan_res.exit_code in {0, 2}, plan_res.output
