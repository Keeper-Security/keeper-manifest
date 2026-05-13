"""Offline smoke for keeper-vault.v1 login field updates."""

from __future__ import annotations

from keeper_manifest.core import (
    build_plan,
    compute_vault_diff,
    load_vault_manifest,
    vault_record_apply_order,
)
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.providers import MockProvider

MANIFEST_NAME = "vault-update-smoke"
UID_REF = "vault.login.update"
UID_ALPHA = "vault.login.alpha"
UID_BETA = "vault.login.beta"
UID_FILE_DOC = "vault.file.doc"


def _fields(password: str) -> list[dict[str, object]]:
    return [
        {"type": "login", "label": "Login", "value": ["user@example.invalid"]},
        {"type": "password", "label": "Password", "value": [password]},
    ]


def _vault_doc(password: str) -> dict[str, object]:
    return {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": UID_REF,
                "type": "login",
                "title": "Update Smoke Login",
                "fields": _fields(password),
            }
        ],
    }


def _two_login_doc(alpha_password: str, beta_password: str) -> dict[str, object]:
    return {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": UID_ALPHA,
                "type": "login",
                "title": "Alpha Login",
                "fields": _fields(alpha_password),
            },
            {
                "uid_ref": UID_BETA,
                "type": "login",
                "title": "Beta Login",
                "fields": _fields(beta_password),
            },
        ],
    }


def test_vault_login_password_update_apply_converge_destroy() -> None:
    initial = load_vault_manifest(_vault_doc("initial-secret"))
    provider = MockProvider(MANIFEST_NAME)
    order = vault_record_apply_order(initial)

    create_changes = compute_vault_diff(initial, provider.discover(), manifest_name=MANIFEST_NAME)
    assert [change.kind for change in create_changes] == [ChangeKind.CREATE]
    create_outcomes = provider.apply_plan(build_plan(MANIFEST_NAME, create_changes, order))
    assert [outcome.action for outcome in create_outcomes] == ["create"]

    updated = load_vault_manifest(_vault_doc("rotated-secret"))
    update_changes = compute_vault_diff(updated, provider.discover(), manifest_name=MANIFEST_NAME)
    updates = [change for change in update_changes if change.kind is ChangeKind.UPDATE]
    assert len(updates) == 1
    assert updates[0].uid_ref == UID_REF
    assert updates[0].before == {"fields": _fields("initial-secret")}
    assert updates[0].after == {"fields": _fields("rotated-secret")}

    update_outcomes = provider.apply_plan(build_plan(MANIFEST_NAME, updates, order))
    assert [outcome.action for outcome in update_outcomes] == ["update"]

    converged = compute_vault_diff(updated, provider.discover(), manifest_name=MANIFEST_NAME)
    assert [change for change in converged if change.kind is not ChangeKind.NOOP] == []

    empty = load_vault_manifest({"schema": "keeper-vault.v1", "records": []})
    destroy_changes = compute_vault_diff(
        empty,
        provider.discover(),
        manifest_name=MANIFEST_NAME,
        allow_delete=True,
    )
    deletes = [change for change in destroy_changes if change.kind is ChangeKind.DELETE]
    assert len(deletes) == 1
    assert deletes[0].uid_ref == UID_REF

    destroy_outcomes = provider.apply_plan(build_plan(MANIFEST_NAME, destroy_changes, []))
    assert [outcome.action for outcome in destroy_outcomes] == ["delete"]
    assert provider.discover() == []


def test_vault_two_records_independent_lifecycle() -> None:
    initial = load_vault_manifest(_two_login_doc("alpha-initial", "beta-initial"))
    provider = MockProvider(MANIFEST_NAME)
    order = vault_record_apply_order(initial)

    create_changes = compute_vault_diff(initial, provider.discover(), manifest_name=MANIFEST_NAME)
    assert len(create_changes) == 2
    assert all(change.kind is ChangeKind.CREATE for change in create_changes)
    create_outcomes = provider.apply_plan(build_plan(MANIFEST_NAME, create_changes, order))
    assert sorted(outcome.action for outcome in create_outcomes) == sorted(["create", "create"])

    updated = load_vault_manifest(_two_login_doc("alpha-rotated", "beta-initial"))
    after_pw_change = compute_vault_diff(updated, provider.discover(), manifest_name=MANIFEST_NAME)
    kinds = sorted((change.uid_ref, change.kind) for change in after_pw_change)
    assert kinds == sorted(
        [
            (UID_ALPHA, ChangeKind.UPDATE),
            (UID_BETA, ChangeKind.NOOP),
        ]
    )
    update_outcomes = provider.apply_plan(build_plan(MANIFEST_NAME, after_pw_change, order))
    assert [outcome.action for outcome in update_outcomes] == ["update"]

    converged = compute_vault_diff(updated, provider.discover(), manifest_name=MANIFEST_NAME)
    assert [change for change in converged if change.kind is not ChangeKind.NOOP] == []


def test_vault_file_record_create_and_delete() -> None:
    doc: dict[str, object] = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": UID_FILE_DOC,
                "type": "file",
                "title": "Important Doc",
                "fields": [],
            }
        ],
    }
    manifest = load_vault_manifest(doc)
    provider = MockProvider(MANIFEST_NAME)
    order = vault_record_apply_order(manifest)

    create_changes = compute_vault_diff(manifest, provider.discover(), manifest_name=MANIFEST_NAME)
    assert [change.kind for change in create_changes] == [ChangeKind.CREATE]
    create_outcomes = provider.apply_plan(build_plan(MANIFEST_NAME, create_changes, order))
    assert [outcome.action for outcome in create_outcomes] == ["create"]

    empty = load_vault_manifest({"schema": "keeper-vault.v1", "records": []})
    destroy_changes = compute_vault_diff(
        empty,
        provider.discover(),
        manifest_name=MANIFEST_NAME,
        allow_delete=True,
    )
    deletes = [change for change in destroy_changes if change.kind is ChangeKind.DELETE]
    assert len(deletes) == 1
    assert deletes[0].uid_ref == UID_FILE_DOC

    destroy_outcomes = provider.apply_plan(build_plan(MANIFEST_NAME, destroy_changes, []))
    assert [outcome.action for outcome in destroy_outcomes] == ["delete"]


def test_vault_title_change_triggers_update() -> None:
    uid = "vault.login.titleflip"

    def _manifest(title: str) -> dict[str, object]:
        return {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": uid,
                    "type": "login",
                    "title": title,
                    "fields": _fields("same-password"),
                }
            ],
        }

    first = load_vault_manifest(_manifest("Original Title"))
    provider = MockProvider(MANIFEST_NAME)
    order = vault_record_apply_order(first)

    create_changes = compute_vault_diff(first, provider.discover(), manifest_name=MANIFEST_NAME)
    provider.apply_plan(build_plan(MANIFEST_NAME, create_changes, order))

    second = load_vault_manifest(_manifest("Updated Title"))
    diff_after_title = compute_vault_diff(second, provider.discover(), manifest_name=MANIFEST_NAME)
    updates = [c for c in diff_after_title if c.kind is ChangeKind.UPDATE]
    assert len(updates) == 1
    assert updates[0].uid_ref == uid
    after_payload = updates[0].after
    assert after_payload.get("title") == "Updated Title" or "Updated Title" in str(after_payload)


def test_vault_plan_dry_run_preserves_discovered_state_after_create_plan() -> None:
    """apply_plan(..., dry_run=True) must not mutate provider backing store."""
    initial = load_vault_manifest(_vault_doc("offline-only"))
    provider = MockProvider(MANIFEST_NAME)
    plan = build_plan(
        MANIFEST_NAME,
        compute_vault_diff(initial, provider.discover(), manifest_name=MANIFEST_NAME),
        vault_record_apply_order(initial),
    )

    outcomes = provider.apply_plan(plan, dry_run=True)

    assert [o.action for o in outcomes] == ["create"]
    assert outcomes[0].details.get("dry_run") is True
    assert provider.discover() == []


def test_vault_record_drop_without_allow_delete_surfaces_conflict() -> None:
    """Managed records disappearing from manifest must conflict until operator opts in."""
    initial = load_vault_manifest(_two_login_doc("a", "b"))
    provider = MockProvider(MANIFEST_NAME)
    order = vault_record_apply_order(initial)
    create_changes = compute_vault_diff(initial, provider.discover(), manifest_name=MANIFEST_NAME)
    provider.apply_plan(build_plan(MANIFEST_NAME, create_changes, order))

    pruned = load_vault_manifest(
        {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": UID_ALPHA,
                    "type": "login",
                    "title": "Alpha Login",
                    "fields": _fields("a"),
                }
            ],
        }
    )

    reconcile = compute_vault_diff(pruned, provider.discover(), manifest_name=MANIFEST_NAME)
    conflicting = [change for change in reconcile if change.kind is ChangeKind.CONFLICT]
    assert conflicting
    assert any(c.uid_ref == UID_BETA for c in conflicting)
