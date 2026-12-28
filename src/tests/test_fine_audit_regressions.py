"""Regression coverage for ownership identity and apply conflict boundaries."""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from keeper_manifest.core import compute_diff, compute_vault_diff, load_vault_manifest
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models import Manifest
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.mock import MockProvider

cli = importlib.import_module("keeper_manifest.cli.main")


def _row(family: str, ref: str, *, title: str = "Database", value: str = "user-a") -> dict:
    row: dict[str, Any] = {"uid_ref": ref, "title": title}
    if family == "pam":
        row.update(type="pamMachine", host=value)
    else:
        row.update(type="login", fields=[{"type": "login", "value": [value]}])
    return row


def _live(
    family: str,
    ref: str,
    *,
    uid: str = "LIVE_A",
    title: str = "Database",
    manifest: str = "current",
    marked: bool = True,
) -> LiveRecord:
    payload = _row(family, ref, title=title)
    return LiveRecord(
        keeper_uid=uid,
        title=title,
        resource_type=payload["type"],
        payload=payload,
        marker=encode_marker(uid_ref=ref, manifest=manifest, resource_type=payload["type"])
        if marked
        else None,
    )


def _diff(family: str, rows: list[dict], live: list[LiveRecord], **kwargs: Any) -> list[Change]:
    if family == "pam":
        manifest = Manifest.model_validate({"version": "1", "name": "current", "resources": rows})
        return compute_diff(manifest, live, **kwargs)
    manifest = load_vault_manifest({"schema": "keeper-vault.v1", "records": rows})
    return compute_vault_diff(manifest, live, manifest_name="current", **kwargs)


@pytest.mark.parametrize("family", ["pam", "vault"])
@pytest.mark.parametrize("same_ref", [False, True])
@pytest.mark.parametrize("adopt", [False, True])
def test_other_manifest_ownership_is_always_conflict(
    family: str, same_ref: bool, adopt: bool
) -> None:
    live = _live(family, "db-a", manifest="production")
    ref = "db-a" if same_ref else "staging-db"
    changes = _diff(family, [_row(family, ref, value="different")], [live], adopt=adopt)
    assert [c.kind for c in changes] == [ChangeKind.CONFLICT]
    assert changes[0].keeper_uid == "LIVE_A"


@pytest.mark.parametrize("family", ["pam", "vault"])
@pytest.mark.parametrize("reverse", [False, True])
def test_new_same_title_identity_does_not_overwrite_declared_record(
    family: str, reverse: bool
) -> None:
    rows = [_row(family, "db-a"), _row(family, "db-b", value="user-b")]
    if reverse:
        rows.reverse()
    changes = _diff(family, rows, [_live(family, "db-a")])
    by_ref = {c.uid_ref: c for c in changes}
    assert by_ref["db-a"].kind is ChangeKind.NOOP
    assert by_ref["db-b"].kind is ChangeKind.CREATE
    assert by_ref["db-b"].keeper_uid is None


@pytest.mark.parametrize("family", ["pam", "vault"])
def test_ambiguous_title_fallback_is_conflict_and_never_orphan_delete(family: str) -> None:
    live = [_live(family, "old-a"), _live(family, "old-b", uid="LIVE_B")]
    changes = _diff(family, [_row(family, "new-ref")], live, allow_delete=True)
    assert [c.kind for c in changes] == [ChangeKind.CONFLICT]
    assert "LIVE_A" in (changes[0].reason or "")
    assert "LIVE_B" in (changes[0].reason or "")


@pytest.mark.parametrize("family", ["pam", "vault"])
@pytest.mark.parametrize("reverse", [False, True])
def test_unmanaged_adoption_cannot_bind_one_record_twice(family: str, reverse: bool) -> None:
    rows = [_row(family, "db-a"), _row(family, "db-b", value="user-b")]
    if reverse:
        rows.reverse()
    changes = _diff(family, rows, [_live(family, "unmanaged", marked=False)], adopt=True)
    assert len(changes) == 2
    assert all(c.kind is ChangeKind.CONFLICT for c in changes)


@pytest.mark.parametrize("family", ["pam", "vault"])
def test_exact_refs_disambiguate_duplicate_live_titles(family: str) -> None:
    live = [_live(family, "db-a"), _live(family, "db-b", uid="LIVE_B")]
    changes = _diff(family, [_row(family, "db-a"), _row(family, "db-b")], live)
    assert [(c.kind, c.keeper_uid) for c in changes] == [
        (ChangeKind.NOOP, "LIVE_A"),
        (ChangeKind.NOOP, "LIVE_B"),
    ]


@pytest.mark.parametrize("family", ["pam", "vault"])
def test_same_manifest_title_and_unique_handle_renames_remain_supported(family: str) -> None:
    live = _live(family, "old-ref")
    changes = _diff(family, [_row(family, "old-ref", title="Renamed")], [live])
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].keeper_uid == live.keeper_uid
    changes = _diff(family, [_row(family, "new-ref", value="different")], [live])
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].keeper_uid == live.keeper_uid


@pytest.mark.parametrize("family", ["pam", "vault"])
def test_legacy_missing_manifest_and_unmanaged_adoption_remain_supported(family: str) -> None:
    live = _live(family, "old-ref")
    assert live.marker is not None
    live.marker.pop("manifest")
    assert _diff(family, [_row(family, "new-ref")], [live])[0].kind is ChangeKind.NOOP
    unmanaged = _live(family, "unused", marked=False)
    assert _diff(family, [_row(family, "new-ref")], [unmanaged])[0].kind is ChangeKind.CONFLICT
    assert (
        _diff(family, [_row(family, "new-ref")], [unmanaged], adopt=True)[0].kind
        is ChangeKind.UPDATE
    )


@pytest.mark.parametrize("family", ["pam", "vault"])
def test_foreign_manager_and_newer_marker_version_still_fail_closed(family: str) -> None:
    live = _live(family, "db-a")
    assert live.marker is not None
    live.marker["manager"] = "another-tool"
    assert _diff(family, [_row(family, "db-a")], [live], adopt=True)[0].kind is ChangeKind.CONFLICT
    live.marker["manager"] = "keeper-pam-declarative"
    live.marker["version"] = "future"
    with pytest.raises(OwnershipError):
        _diff(family, [_row(family, "db-a")], [live])


@pytest.mark.parametrize("family", ["pam", "vault"])
def test_allow_delete_only_removes_current_manifest_orphans(family: str) -> None:
    changes = _diff(
        family,
        [],
        [
            _live(family, "current-orphan"),
            _live(family, "foreign", uid="OTHER", manifest="other", title="Other"),
        ],
        allow_delete=True,
    )
    assert [(c.kind, c.keeper_uid) for c in changes] == [(ChangeKind.DELETE, "LIVE_A")]


@pytest.mark.parametrize("entrypoint", ["click", "library"])
def test_allow_delete_does_not_bypass_foreign_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entrypoint: str
) -> None:
    path = tmp_path / "current.json"
    path.write_text(
        json.dumps(
            {
                "schema": "keeper-vault.v1",
                "records": [
                    _row("vault", "db-a"),
                    _row("vault", "independent", title="Independent"),
                ],
            }
        )
    )
    provider = MockProvider("current")
    foreign = _live("vault", "db-a")
    assert foreign.marker is not None
    foreign.marker["manager"] = "another-tool"
    provider.seed([foreign])
    calls: list[Plan] = []
    apply = provider.apply_plan

    def track(plan: Plan, *, dry_run: bool = False):
        calls.append(plan)
        return apply(plan, dry_run=dry_run)

    monkeypatch.setattr(provider, "apply_plan", track)
    monkeypatch.setattr(cli, "MockProvider", lambda manifest_name: provider)
    if entrypoint == "click":
        result = CliRunner().invoke(
            cli.main, ["--provider", "mock", "apply", str(path), "--allow-delete", "--auto-approve"]
        )
        code = result.exit_code
    else:
        code = cli._apply_manifest(
            path, "mock", cli.ApplyOptions(allow_delete=True, auto_approve=True)
        )
    assert code == cli.EXIT_CONFLICT
    assert calls == []
    assert len(provider.discover()) == 1


@pytest.mark.parametrize("entrypoint", ["click", "library"])
def test_allow_delete_still_applies_current_manifest_orphan_removal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entrypoint: str
) -> None:
    path = tmp_path / "current.json"
    path.write_text(json.dumps({"schema": "keeper-vault.v1", "records": []}))
    provider = MockProvider("current")
    provider.seed([_live("vault", "orphan")])
    monkeypatch.setattr(cli, "MockProvider", lambda manifest_name: provider)
    if entrypoint == "click":
        refused = CliRunner().invoke(
            cli.main,
            ["--provider", "mock", "apply", str(path), "--allow-delete", "--auto-approve"],
        )
        assert refused.exit_code == cli.EXIT_CAPABILITY
        assert "allow-empty-delete" in refused.output
        assert len(provider.discover()) == 1

        result = CliRunner().invoke(
            cli.main,
            [
                "--provider",
                "mock",
                "apply",
                str(path),
                "--allow-delete",
                "--allow-empty-delete",
                "--auto-approve",
            ],
        )
        code = result.exit_code
    else:
        refused_code = cli._apply_manifest(
            path, "mock", cli.ApplyOptions(allow_delete=True, auto_approve=True)
        )
        assert refused_code == cli.EXIT_CAPABILITY
        assert len(provider.discover()) == 1

        code = cli._apply_manifest(
            path,
            "mock",
            cli.ApplyOptions(allow_delete=True, allow_empty_delete=True, auto_approve=True),
        )
    assert code == cli.EXIT_OK
    assert provider.discover() == []


def test_envelope_conflict_blocks_all_context_writes_with_allow_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "envelope.json"
    path.write_text(
        json.dumps(
            {
                "schema": "keeper-manifest-apply-envelope.v1",
                "name": "audit",
                "contexts": [
                    {
                        "name": "msp",
                        "manifest": {
                            "schema": "msp-environment.v1",
                            "name": "msp",
                            "manager": "audit",
                            "managed_companies": [],
                        },
                    },
                    {"name": "vault", "manifest": {"schema": "keeper-vault.v1", "records": []}},
                ],
            }
        )
    )
    writes: list[str] = []

    def build(ctx, manifest_path, *, allow_delete):
        schema = cli.read_manifest_document(manifest_path)["schema"]
        kind = ChangeKind.CREATE if schema == "msp-environment.v1" else ChangeKind.CONFLICT
        ctx.obj["_plan_bundle"] = SimpleNamespace(provider=object(), k8s_eso=None, terraform=None)
        return Plan(schema, [Change(kind, "row", "test", "test", reason="blocked")], ["row"])

    def dispatch(bundle, provider, plan, **kwargs):
        writes.append(plan.manifest_name)
        return []

    monkeypatch.setattr(cli, "_build_plan", build)
    monkeypatch.setattr(cli, "_dispatch_apply_plan", dispatch)
    result = CliRunner().invoke(
        cli.main, ["--provider", "mock", "apply", str(path), "--allow-delete", "--auto-approve"]
    )
    assert result.exit_code == cli.EXIT_CONFLICT, result.output
    assert writes == []


@pytest.mark.parametrize("family", ["pam", "vault"])
def test_unsupported_orphan_marker_version_never_becomes_delete(family):
    live = _live(family, "orphan")
    live.marker["version"] = "999"
    with pytest.raises(OwnershipError, match="version"):
        _diff(family, [], [live], allow_delete=True)
