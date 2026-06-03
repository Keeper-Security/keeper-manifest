"""Vault manifest + MockProvider: diff, plan, apply (PR-V3)."""

from __future__ import annotations

from keeper_manifest.core import (
    build_plan,
    compute_vault_diff,
    load_vault_manifest,
    vault_record_apply_order,
)
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.providers import MockProvider


def _minimal_vault_doc() -> dict:
    return {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "vault.login.alpha",
                "type": "login",
                "title": "Alpha",
                "fields": [{"type": "login", "label": "Login", "value": ["u"]}],
            }
        ],
    }


def _login_record(uid_ref: str, *, depends_on: str | None = None) -> dict:
    record = {
        "uid_ref": uid_ref,
        "type": "login",
        "title": uid_ref.rsplit(".", 1)[-1].title(),
        "fields": [{"type": "login", "label": "Login", "value": [f"{uid_ref}@example.com"]}],
    }
    if depends_on is not None:
        record["custom"] = [
            {
                "type": "text",
                "label": "Depends On",
                "value": [f"keeper-vault:records:{depends_on}"],
            }
        ]
    return record


def test_vault_apply_then_replan_is_clean() -> None:
    manifest = load_vault_manifest(_minimal_vault_doc())
    name = "fixture-stem"
    provider = MockProvider(name)
    order = vault_record_apply_order(manifest)

    changes = compute_vault_diff(manifest, provider.discover(), manifest_name=name)
    plan = build_plan(name, changes, order)
    outcomes = provider.apply_plan(plan)
    assert any(o.action == "create" for o in outcomes)

    changes2 = compute_vault_diff(manifest, provider.discover(), manifest_name=name)
    assert [c for c in changes2 if c.kind is ChangeKind.CREATE] == []


def test_vault_allow_delete_orphan() -> None:
    manifest = load_vault_manifest(_minimal_vault_doc())
    name = "fixture-stem"
    provider = MockProvider(name)
    order = vault_record_apply_order(manifest)

    provider.apply_plan(
        build_plan(
            name,
            compute_vault_diff(manifest, provider.discover(), manifest_name=name),
            order,
        )
    )
    provider.seed_payload(
        title="Orphan",
        resource_type="login",
        payload={"title": "Orphan"},
        marker_uid_ref="orphan-ref",
        manifest_name=name,
    )

    changes = compute_vault_diff(
        manifest, provider.discover(), manifest_name=name, allow_delete=True
    )
    deletes = [c for c in changes if c.kind is ChangeKind.DELETE]
    assert any(c.title == "Orphan" for c in deletes)

    plan2 = build_plan(name, changes, order)
    outcomes = provider.apply_plan(plan2)
    assert any(o.action == "delete" for o in outcomes)


def test_vault_empty_manifest_has_zero_creates() -> None:
    manifest = load_vault_manifest({"schema": "keeper-vault.v1", "records": []})
    name = "empty-fixture"
    provider = MockProvider(name)

    changes = compute_vault_diff(manifest, provider.discover(), manifest_name=name)
    creates = [c for c in changes if c.kind is ChangeKind.CREATE]
    assert creates == []


def test_vault_update_cycle_converges() -> None:
    name = "update-cycle"
    provider = MockProvider(name)

    def _doc(title: str) -> dict:
        return {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "vault.login.x",
                    "type": "login",
                    "title": title,
                    "fields": [{"type": "login", "label": "Login", "value": ["u@example.com"]}],
                }
            ],
        }

    initial = load_vault_manifest(_doc("V1"))
    order = vault_record_apply_order(initial)
    provider.apply_plan(
        build_plan(
            name, compute_vault_diff(initial, provider.discover(), manifest_name=name), order
        )
    )

    updated = load_vault_manifest(_doc("V2"))
    update_changes = compute_vault_diff(updated, provider.discover(), manifest_name=name)
    updates = [c for c in update_changes if c.kind is ChangeKind.UPDATE]
    assert len(updates) == 1

    provider.apply_plan(build_plan(name, update_changes, order))
    converged = compute_vault_diff(updated, provider.discover(), manifest_name=name)
    assert [c for c in converged if c.kind is not ChangeKind.NOOP] == []


def test_vault_discover_count_matches_applied() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": f"vault.login.r{i}",
                "type": "login",
                "title": f"Record {i}",
                "fields": [{"type": "login", "label": "Login", "value": [f"u{i}@example.com"]}],
            }
            for i in range(5)
        ],
    }
    manifest = load_vault_manifest(doc)
    name = "count-fixture"
    provider = MockProvider(name)
    order = vault_record_apply_order(manifest)

    provider.apply_plan(
        build_plan(
            name, compute_vault_diff(manifest, provider.discover(), manifest_name=name), order
        )
    )
    assert len(provider.discover()) == 5


def test_vault_multi_record_apply_order() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            _login_record("vault.login.a"),
            _login_record("vault.login.b", depends_on="vault.login.a"),
            _login_record("vault.login.c", depends_on="vault.login.b"),
        ],
    }
    manifest = load_vault_manifest(doc)
    name = "ordering-fixture"
    provider = MockProvider(name)

    order = vault_record_apply_order(manifest)
    assert order == ["vault.login.a", "vault.login.b", "vault.login.c"]

    changes = compute_vault_diff(manifest, provider.discover(), manifest_name=name)
    outcomes = provider.apply_plan(build_plan(name, changes, order))

    assert [outcome.uid_ref for outcome in outcomes] == order
    assert [record.marker["uid_ref"] for record in provider.discover()] == order
