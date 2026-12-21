"""Lock-intent extraction + planner-gate behaviour.

These tests cover Option A (soft lock via in-manifest field) end-to-end:

* :func:`extract_lock_intents` walks any family-shaped manifest, strips
  ``lock:`` blocks, and returns a sidecar map keyed by ``uid_ref`` (with
  ``None`` for the manifest-level default).
* :func:`check_plan_against_locks` consumes that map and refuses planned
  UPDATE / DELETE rows when ``lock.mode`` is ``enforce`` (CREATE is always
  permitted - additive-only posture).

Companion public docs live in ``docs/reference/VALIDATION_STAGES.md``.
"""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import LockedResourceError, SchemaError
from keeper_manifest.core.locks import (
    LockIntent,
    check_plan_against_locks,
    extract_lock_intents,
)
from keeper_manifest.core.planner import Plan


def _change(
    kind: ChangeKind,
    uid_ref: str,
    *,
    resource_type: str = "login",
    title: str | None = None,
) -> Change:
    return Change(
        kind=kind,
        uid_ref=uid_ref,
        resource_type=resource_type,
        title=title or uid_ref,
    )


def _plan_with(*changes: Change, name: str = "test-manifest") -> Plan:
    return Plan(manifest_name=name, changes=list(changes), order=[])


def test_extract_lock_intents_empty_manifest_returns_no_intents() -> None:
    cleaned, intents = extract_lock_intents({"schema": "keeper-vault.v1", "records": []})
    assert intents == {}
    assert cleaned == {"schema": "keeper-vault.v1", "records": []}


def test_extract_lock_intents_manifest_level_lock_captured_under_none_key() -> None:
    manifest = {
        "schema": "keeper-vault.v1",
        "lock": {"mode": "enforce", "unlock": "gitops", "reason": "PCI scope"},
        "records": [{"uid_ref": "rec.a", "title": "A", "type": "login"}],
    }
    cleaned, intents = extract_lock_intents(manifest)

    assert None in intents
    assert intents[None].mode == "enforce"
    assert intents[None].unlock == "gitops"
    assert intents[None].reason == "PCI scope"
    assert intents[None].source == "manifest"
    assert "lock" not in cleaned


def test_extract_lock_intents_per_resource_lock_captured_under_uid_ref() -> None:
    manifest = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "rec.locked",
                "title": "Locked",
                "type": "login",
                "lock": {"mode": "enforce", "unlock": "env_flag"},
            },
            {"uid_ref": "rec.open", "title": "Open", "type": "login"},
        ],
    }
    cleaned, intents = extract_lock_intents(manifest)

    assert "rec.locked" in intents
    assert intents["rec.locked"].mode == "enforce"
    assert intents["rec.locked"].unlock == "env_flag"
    assert intents["rec.locked"].source == "resource"
    assert "rec.open" not in intents
    assert None not in intents


def test_extract_lock_intents_strips_lock_from_yaml_so_family_schema_doesnt_see_it() -> None:
    manifest = {
        "schema": "keeper-vault.v1",
        "lock": {"mode": "enforce"},
        "records": [
            {
                "uid_ref": "rec.x",
                "title": "X",
                "type": "login",
                "lock": {"mode": "warn"},
            }
        ],
    }
    cleaned, _intents = extract_lock_intents(manifest)

    assert "lock" not in cleaned
    assert all("lock" not in r for r in cleaned["records"])
    assert cleaned["records"][0]["uid_ref"] == "rec.x"


def test_extract_lock_intents_per_resource_overrides_manifest_default() -> None:
    manifest = {
        "schema": "keeper-vault.v1",
        "lock": {"mode": "warn"},
        "records": [
            {
                "uid_ref": "rec.tightened",
                "title": "Tightened",
                "type": "login",
                "lock": {"mode": "enforce", "unlock": "env_flag"},
            },
            {"uid_ref": "rec.inherits", "title": "Inherits", "type": "login"},
        ],
    }
    cleaned, intents = extract_lock_intents(manifest)

    assert intents[None].mode == "warn"
    assert intents["rec.tightened"].mode == "enforce"
    assert intents["rec.tightened"].unlock == "env_flag"
    assert "rec.inherits" not in intents


def test_extract_lock_intents_rejects_invalid_mode() -> None:
    manifest = {
        "schema": "keeper-vault.v1",
        "lock": {"mode": "frozen"},
        "records": [],
    }
    with pytest.raises(SchemaError) as exc:
        extract_lock_intents(manifest)
    assert "mode" in str(exc.value).lower()


def test_extract_lock_intents_handles_nested_resource_collections() -> None:
    manifest = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "rec.r",
                "title": "R",
                "type": "login",
                "lock": {"mode": "enforce"},
            }
        ],
        "folders": [
            {
                "uid_ref": "fld.f",
                "title": "F",
                "lock": {"mode": "warn"},
            }
        ],
    }
    cleaned, intents = extract_lock_intents(manifest)

    assert intents["rec.r"].mode == "enforce"
    assert intents["fld.f"].mode == "warn"
    assert cleaned["records"][0] == {"uid_ref": "rec.r", "title": "R", "type": "login"}
    assert cleaned["folders"][0] == {"uid_ref": "fld.f", "title": "F"}


def test_check_plan_blocks_update_on_enforce_locked_resource() -> None:
    plan = _plan_with(_change(ChangeKind.UPDATE, "rec.locked"))
    intents = {"rec.locked": LockIntent(mode="enforce", unlock="gitops", source="resource")}

    with pytest.raises(LockedResourceError) as exc:
        check_plan_against_locks(plan, intents, manifest_path="m.yaml")

    assert "rec.locked" in str(exc.value)
    assert "gitops" in str(exc.value).lower() or "unlock" in str(exc.value).lower()


def test_check_plan_blocks_delete_on_enforce_locked_resource() -> None:
    plan = _plan_with(_change(ChangeKind.DELETE, "rec.locked"))
    intents = {"rec.locked": LockIntent(mode="enforce", source="resource")}

    with pytest.raises(LockedResourceError):
        check_plan_against_locks(plan, intents, manifest_path="m.yaml")


def test_check_plan_allows_create_on_enforce_locked_resource() -> None:
    plan = _plan_with(_change(ChangeKind.CREATE, "rec.new"))
    intents = {None: LockIntent(mode="enforce", source="manifest")}

    check_plan_against_locks(plan, intents, manifest_path="m.yaml")


def test_check_plan_warn_mode_emits_warning_does_not_raise(
    caplog: pytest.LogCaptureFixture,
) -> None:
    plan = _plan_with(_change(ChangeKind.DELETE, "rec.warn"))
    intents = {"rec.warn": LockIntent(mode="warn", source="resource")}

    with caplog.at_level(logging.WARNING, logger="keeper_manifest.core.locks"):
        check_plan_against_locks(plan, intents, manifest_path="m.yaml")

    warn_records = [r for r in caplog.records if "manifest.lock.warn" in r.getMessage()]
    assert warn_records, f"expected warn log, got: {[r.getMessage() for r in caplog.records]}"


def test_check_plan_off_mode_is_noop() -> None:
    plan = _plan_with(_change(ChangeKind.UPDATE, "rec.x"), _change(ChangeKind.DELETE, "rec.y"))
    intents = {
        None: LockIntent(mode="off", source="manifest"),
        "rec.y": LockIntent(mode="off", source="resource"),
    }

    check_plan_against_locks(plan, intents, manifest_path="m.yaml")


def test_check_plan_env_flag_unlock_bypasses_for_matching_manifest_path() -> None:
    plan = _plan_with(_change(ChangeKind.DELETE, "rec.locked"))
    intents = {"rec.locked": LockIntent(mode="enforce", unlock="env_flag", source="resource")}

    check_plan_against_locks(
        plan,
        intents,
        manifest_path="manifests/locked.yaml",
        env={"KEEPER_MANIFEST_UNLOCK": "manifests/locked.yaml"},
    )


def test_check_plan_env_flag_unlock_does_not_bypass_for_different_manifest_path() -> None:
    plan = _plan_with(_change(ChangeKind.DELETE, "rec.locked"))
    intents = {"rec.locked": LockIntent(mode="enforce", unlock="env_flag", source="resource")}

    with pytest.raises(LockedResourceError):
        check_plan_against_locks(
            plan,
            intents,
            manifest_path="manifests/locked.yaml",
            env={"KEEPER_MANIFEST_UNLOCK": "manifests/other.yaml"},
        )


def test_env_flag_unlock_supports_windows_pathsep_and_drive_letters(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core import locks as locks_module

    monkeypatch.setattr(locks_module.os, "pathsep", ";")
    env = {
        "KEEPER_MANIFEST_UNLOCK": r"C:\manifests\other.yaml;C:\manifests\locked.yaml",
    }
    assert locks_module._env_flag_grants_bypass(r"C:\manifests\locked.yaml", env) is True
    assert locks_module._env_flag_grants_bypass(r"C:\manifests\unlisted.yaml", env) is False


def test_check_plan_workflow_approval_unlock_raises_not_yet_implemented() -> None:
    plan = _plan_with(_change(ChangeKind.UPDATE, "rec.cab"))
    intents = {"rec.cab": LockIntent(mode="enforce", unlock="workflow_approval", source="resource")}

    with pytest.raises(NotImplementedError) as exc:
        check_plan_against_locks(plan, intents, manifest_path="m.yaml")

    msg = str(exc.value).lower()
    assert "workflow_approval" in msg
    assert "approval receipt hook" in msg


def test_apply_locked_manifest_via_cli_exits_non_zero_with_error_message(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Integration: the apply path refuses on locked DELETE before any provider call.

    A ``keeper-vault.v1`` manifest carrying ``lock.mode=enforce`` is parsed via
    the real loader; we then monkeypatch the diff stage so a synthetic DELETE
    row is queued (mirroring the production case where a previously-applied
    record is later removed from the YAML). The lock gate must refuse with a
    non-zero exit code and emit the uid_ref + the unlock options in the message.
    """
    import importlib

    cli_main = importlib.import_module("keeper_manifest.cli.main")

    manifest_path = tmp_path / "locked.yaml"
    manifest_path.write_text(
        """\
schema: keeper-vault.v1
lock:
  mode: enforce
  unlock: gitops
  reason: "Demo: locked vault for the integration test"
records:
  - uid_ref: rec.locked.demo
    title: "Locked demo record"
    type: login
    fields:
      - type: login
        value: ["demo"]
""",
        encoding="utf-8",
    )

    def _fake_compute_vault_diff(*_args, **_kwargs):
        return [
            _change(
                ChangeKind.DELETE,
                "rec.locked.demo",
                resource_type="login",
                title="Locked demo record",
            )
        ]

    monkeypatch.setattr(cli_main, "compute_vault_diff", _fake_compute_vault_diff)

    from click.testing import CliRunner

    runner = CliRunner()
    result = runner.invoke(
        cli_main.main,
        ["--provider", "mock", "apply", "--auto-approve", str(manifest_path)],
        catch_exceptions=False,
    )

    assert result.exit_code != 0, f"expected non-zero exit; got {result.exit_code}\n{result.output}"
    combined = result.output or ""
    assert "rec.locked.demo" in combined
    assert "lock" in combined.lower()
