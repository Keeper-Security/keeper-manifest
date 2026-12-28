"""Tests for the declarative diff kernel and collapsed core domain shims."""

from __future__ import annotations

import importlib
import sys
from types import SimpleNamespace

import pytest

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    compute_family_diff,
    index_live_collection_unique,
    select_live_unique,
)
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import OwnershipError


class _Item:
    def __init__(self, **kwargs: object) -> None:
        self._data = dict(kwargs)
        for key, value in kwargs.items():
            setattr(self, key, value)

    def model_dump(self, *, mode: str = "python", exclude_none: bool = True) -> dict[str, object]:
        assert mode == "python"
        if exclude_none:
            return {k: v for k, v in self._data.items() if v is not None}
        return dict(self._data)


_MIGRATED_DIFF_MODULES = (
    ("ai", "ai_agent_diff", "compute_ai_agent_diff"),
    ("ai", "nhi_diff", "compute_nhi_diff"),
    ("ai", "agent_kit_diff", "compute_agent_kit_diff"),
    ("ai", "agent_memory_policy_diff", "compute_agent_memory_policy_diff"),
    ("ai", "agentic_skill_policy_diff", "compute_agentic_skill_policy_diff"),
    ("ai", "ai_act_diff", "compute_ai_act_diff"),
    ("compliance", "trust_chain_diff", "compute_trust_chain_diff"),
    ("compliance", "pqc_diff", "compute_pqc_diff"),
    ("compliance", "cmmc_diff", "compute_cmmc_diff"),
    ("compliance", "dora_diff", "compute_dora_diff"),
    ("compliance", "evidence_stream_diff", "compute_evidence_stream_diff"),
    ("integrations", "itsm_gate_diff", "compute_itsm_gate_diff"),
    ("integrations", "slack_gate_diff", "compute_slack_gate_diff"),
    ("integrations", "mcp_allowlist_diff", "compute_mcp_allowlist_diff"),
    ("jit", "cloud_jit_diff", "compute_cloud_jit_diff"),
    ("pam", "db_access_diff", "compute_db_access_diff"),
    ("pam", "pipeline_env_diff", "compute_pipeline_env_diff"),
    ("pam", "secret_scanner_diff", "compute_secret_scanner_diff"),
    ("spiffe", "spiffe_diff", "compute_spiffe_diff"),
)


def test_index_live_collection_unique_fails_closed_on_duplicate_uid_ref() -> None:
    live = {
        "resources": [
            {"uid_ref": "dup", "name": "one", "enabled": True},
            {"uid_ref": "dup", "name": "two", "enabled": False},
        ]
    }
    with pytest.raises(OwnershipError, match="ambiguous"):
        index_live_collection_unique(live, ("resources",), "unsupported")


def test_index_live_collection_unique_fails_closed_on_duplicate_name_or_cross_key() -> None:
    same_name = {
        "resources": [
            {"uid_ref": "a", "name": "shared"},
            {"uid_ref": "b", "name": "shared"},
        ]
    }
    with pytest.raises(OwnershipError, match="ambiguous"):
        index_live_collection_unique(same_name, ("resources",), "unsupported")

    cross_collection = {
        "skills": [{"uid_ref": "shared-id", "name": "skill-one"}],
        "role_policies": [{"uid_ref": "shared-id", "name": "role-one"}],
    }
    with pytest.raises(OwnershipError, match="ambiguous"):
        index_live_collection_unique(cross_collection, ("skills", "role_policies"), "unsupported")


def test_index_live_collection_unique_allows_single_row_sharing_own_uid_and_name() -> None:
    live = {"resources": [{"uid_ref": "agent-1", "name": "agent-1", "enabled": True}]}
    indexed = index_live_collection_unique(live, ("resources",), "unsupported")
    assert indexed["agent-1"]["enabled"] is True


def test_index_live_collection_unique_raises_not_implemented_for_unknown_shape() -> None:
    with pytest.raises(NotImplementedError, match="pass live=None"):
        index_live_collection_unique({"unexpected": []}, ("resources",), "pass live=None")


def test_select_live_unique_fails_closed_on_ambiguity() -> None:
    rows = [{"uid_ref": "r1", "name": "alpha"}, {"uid_ref": "r2", "name": "ALPHA"}]
    assert select_live_unique(rows, "alpha", key=lambda r: r["name"], casefold=False) == rows[0]
    with pytest.raises(OwnershipError, match="ambiguous"):
        select_live_unique(rows, "alpha", key=lambda r: r["name"], casefold=True)
    assert select_live_unique(rows, "missing", key=lambda r: r["name"]) is None


def test_compute_family_diff_classifies_create_update_noop_and_orphans() -> None:
    spec = FamilyDiffSpec(
        live_keys=("items",),
        live_unsupported_error="unsupported",
        default_manifest_name="demo",
        include_orphans=True,
        collections=(CollectionDiffSpec(attr="items", resource_type="demo_item"),),
    )
    manifest = SimpleNamespace(
        name="demo",
        items=[
            _Item(uid_ref="c1", name="create-me", value=1),
            _Item(uid_ref="u1", name="update-me", value=2),
            _Item(uid_ref="n1", name="noop-me", value=3),
        ],
    )
    live = {
        "items": [
            {"uid_ref": "u1", "name": "update-me", "value": 99, "keeper_uid": "uid-u1"},
            {"uid_ref": "n1", "name": "noop-me", "value": 3, "keeper_uid": "uid-n1"},
            {
                "uid_ref": "orphan-1",
                "name": "stale",
                "keeper_uid": "uid-orphan",
                "_policy_artifact": True,
                "_artifact_resource_type": "demo_item",
            },
        ]
    }
    skip_changes = compute_family_diff(spec, manifest, live, allow_delete=False)
    by_ref = {c.uid_ref: c for c in skip_changes}
    assert by_ref["c1"].kind == ChangeKind.CREATE
    assert by_ref["u1"].kind == ChangeKind.UPDATE
    assert by_ref["n1"].kind == ChangeKind.NOOP
    assert by_ref["orphan-1"].kind == ChangeKind.SKIP

    del_changes = compute_family_diff(spec, manifest, live, allow_delete=True)
    by_ref_del = {c.uid_ref: c for c in del_changes}
    assert by_ref_del["orphan-1"].kind == ChangeKind.DELETE


@pytest.mark.parametrize("domain,stem,fn_name", _MIGRATED_DIFF_MODULES)
def test_migrated_diff_modules_alias_and_resolve(domain: str, stem: str, fn_name: str) -> None:
    flat = importlib.import_module(f"keeper_manifest.core.{stem}")
    canonical = importlib.import_module(f"keeper_manifest.core.domains.{domain}.{stem}")
    assert flat is canonical
    assert callable(getattr(flat, fn_name))


def test_collapsed_shim_finder_is_idempotent_on_reload() -> None:
    core = importlib.import_module("keeper_manifest.core")
    importlib.reload(core)
    finders = [f for f in sys.meta_path if getattr(f, "_km_domain_shim_finder", False)]
    assert len(finders) == 1
    assert len(core._DOMAIN_SHIM_TARGETS) == 101


def test_c330_agentic_skill_policy_duplicate_display_name_distinct_uid_ref_replan() -> None:
    """C330: two skills sharing name='lint' with distinct uid_ref replan as NOOP/NOOP."""
    from keeper_manifest.core.domains.ai.agentic_skill_policy_diff import (
        compute_agentic_skill_policy_diff,
    )
    from keeper_manifest.core.domains.ai.models_agentic_skill_policy import (
        load_agentic_skill_policy_manifest,
    )

    manifest = load_agentic_skill_policy_manifest(
        {
            "schema": "agentic-skill-policy.v1",
            "name": "demo-skills",
            "skills": [
                {
                    "uid_ref": "skill.cursor",
                    "name": "lint",
                    "skill_id": "cursor-lint-01",
                    "platform": "cursor",
                },
                {
                    "uid_ref": "skill.codex",
                    "name": "lint",
                    "skill_id": "codex-lint-01",
                    "platform": "codex",
                },
            ],
        }
    )
    live = {
        "skills": [
            {
                **manifest.skills[0].model_dump(mode="python", exclude_none=True),
                "keeper_uid": "UID_CURSOR_1",
            },
            {
                **manifest.skills[1].model_dump(mode="python", exclude_none=True),
                "keeper_uid": "UID_CODEX_1",
            },
        ]
    }
    changes = compute_agentic_skill_policy_diff(manifest, live)
    assert [(c.uid_ref, c.kind) for c in changes] == [
        ("skill.cursor", ChangeKind.NOOP),
        ("skill.codex", ChangeKind.NOOP),
    ]

    # Fallback lookup by ambiguous display name 'lint' (when uid_ref misses) still fails closed.
    missing_uid = load_agentic_skill_policy_manifest(
        {
            "schema": "agentic-skill-policy.v1",
            "name": "demo-skills",
            "skills": [
                {
                    "uid_ref": "skill.unmatched",
                    "name": "lint",
                    "skill_id": "other-lint-01",
                    "platform": "claude",
                },
            ],
        }
    )
    with pytest.raises(OwnershipError, match="ambiguous"):
        compute_agentic_skill_policy_diff(missing_uid, live)


def test_codex342_cross_key_primary_vs_alias_collision_fails_closed() -> None:
    """Codex 342 / C330: display name matching another row's uid_ref must fail closed."""
    spec = FamilyDiffSpec(
        live_keys=("items",),
        live_unsupported_error="unsupported",
        default_manifest_name="demo",
        collections=(CollectionDiffSpec(attr="items", resource_type="demo_item"),),
    )
    manifest = SimpleNamespace(
        name="demo",
        items=[_Item(uid_ref="want", name="foo", value=1)],
    )
    live = {
        "items": [
            {"uid_ref": "foo", "name": "bar", "keeper_uid": "A", "value": 9},
            {"uid_ref": "baz", "name": "foo", "keeper_uid": "B", "value": 1},
        ]
    }
    with pytest.raises(OwnershipError, match="ambiguous"):
        compute_family_diff(spec, manifest, live)
