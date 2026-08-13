"""Vault capability audit: record_types plan path, keeper_fill CapabilityError, UnsupportedFamilyError taxonomy."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import EXIT_CHANGES, EXIT_SCHEMA
from keeper_manifest.cli.main import main as cli
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import (
    CapabilityError,
    ManifestError,
    UnsupportedFamilyError,
)
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers import commander_cli as commander_cli_mod
from keeper_manifest.providers.commander_cli import (
    CommanderCliProvider,
    _is_keeper_fill_change,
)

# Mirrors tests/test_vault_diff_record_types.py::_record_type with uid_ref rt.svc-login.
VAULT_WITH_RECORD_TYPE_YAML = """\
schema: keeper-vault.v1
records: []
record_types:
  - uid_ref: rt.svc-login
    scope: enterprise
    record_type_id: 3000001
    content:
      $id: serviceLogin
      categories: [login]
      description: w3ab
      fields:
        - $ref: login
          required: true
        - $ref: password
          required: true
"""

UNSUPPORTED_PLAN_YAML = """\
schema: keeper-fictional.v99
name: fictional-test
"""


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def test_plan_vault_with_record_types_emits_add_row(tmp_path: Path) -> None:
    path = _write(tmp_path, "vault.yaml", VAULT_WITH_RECORD_TYPE_YAML)
    runner = CliRunner()
    result = runner.invoke(cli, ["--provider", "mock", "plan", str(path)], catch_exceptions=False)
    assert result.exit_code == EXIT_CHANGES
    out = f"{result.output}{result.stderr or ''}"
    assert "record_type" in out
    assert "serviceLogin" in out or "rt.svc-login" in out


def test_plan_vault_record_types_no_drift_clean(tmp_path: Path) -> None:
    """Mock discover yields no live_record_type_defs - desired record_types[] stay create rows."""
    path = _write(tmp_path, "vault.yaml", VAULT_WITH_RECORD_TYPE_YAML)
    runner = CliRunner()
    result = runner.invoke(cli, ["--provider", "mock", "plan", str(path)], catch_exceptions=False)
    assert result.exit_code == EXIT_CHANGES
    assert "create" in (result.output or "").lower()


def test_keeper_fill_create_raises_capability_error() -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    with pytest.raises(CapabilityError) as excinfo:
        provider._vault_apply_keeper_fill_create({"settings": []})
    text = str(excinfo.value)
    assert "keeper_fill" in text
    assert "Commander writer" in text


def test_keeper_fill_update_raises_capability_error() -> None:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    with pytest.raises(CapabilityError) as excinfo:
        provider._vault_apply_keeper_fill_update("uid-fake", {"settings": []})
    assert "keeper_fill" in str(excinfo.value)


def test_record_type_apply_raises_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Commander apply must not fall through to login path for record_types rows."""
    monkeypatch.setattr(
        commander_cli_mod,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    plan = build_plan(
        "vault.yaml",
        [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="rt.svc-login",
                resource_type="record_type",
                title="t",
                after={},
            )
        ],
        ["rt.svc-login"],
    )
    p = CommanderCliProvider.__new__(CommanderCliProvider)
    p._folder_uid = "FOLDER"
    p._manifest_source = {"schema": "keeper-vault.v1"}
    with pytest.raises(CapabilityError, match="record_type"):
        p._apply_vault_plan(plan, dry_run=False)  # noqa: SLF001


def test_is_keeper_fill_change_detection() -> None:
    def row(*, uid_ref: str = "r1", resource_type: str = "login", title: str = "t") -> Change:
        return Change(
            kind=ChangeKind.ADD,
            uid_ref=uid_ref,
            resource_type=resource_type,
            title=title,
        )

    assert _is_keeper_fill_change(row(resource_type="keeper_fill")) is True
    assert _is_keeper_fill_change(row(resource_type="keeper_fill_setting")) is True
    assert _is_keeper_fill_change(row(resource_type="login", uid_ref="keeper_fill:tenant")) is True
    assert (
        _is_keeper_fill_change(row(resource_type="login", uid_ref="keeper_fill:tenant:k")) is True
    )
    assert _is_keeper_fill_change(row(resource_type="login", uid_ref="r1")) is False


def test_plan_unknown_family_schema_exits_schema_validation(tmp_path: Path) -> None:
    """Unknown ``schema`` is rejected during manifest validation (exit 2), before planning."""
    path = _write(tmp_path, "enterprise.yaml", UNSUPPORTED_PLAN_YAML)
    runner = CliRunner()
    result = runner.invoke(cli, ["--provider", "mock", "plan", str(path)], catch_exceptions=False)
    assert result.exit_code == EXIT_SCHEMA, (
        f"expected EXIT_SCHEMA (2) for unknown manifest family, got {result.exit_code}: "
        f"{result.output}{result.stderr or ''}"
    )
    out = f"{result.output}{result.stderr or ''}"
    assert "validation failed" in out


def test_unsupported_family_error_class_is_manifest_error_subclass() -> None:
    assert issubclass(UnsupportedFamilyError, ManifestError)


# ---------------------------------------------------------------------------
# BUG-01: keeper-vault.v1 shared_folders Phase 7 scaffold
# ---------------------------------------------------------------------------

VAULT_WITH_SHARED_FOLDERS_YAML = """\
schema: keeper-vault.v1
records: []
shared_folders:
  - uid_ref: "sf.engineering"
    title: "Engineering Secrets"
    manager: "admin@example.com"
"""


def test_vault_schema_accepts_shared_folders(tmp_path: Path) -> None:
    """Schema validation must not reject shared_folders (additionalProperties guard removed)."""
    path = _write(tmp_path, "vault.yaml", VAULT_WITH_SHARED_FOLDERS_YAML)
    runner = CliRunner()
    result = runner.invoke(
        cli, ["--provider", "mock", "validate", str(path)], catch_exceptions=False
    )
    assert result.exit_code == 0, (
        f"expected clean validate, got exit {result.exit_code}: "
        f"{result.output}{result.stderr or ''}"
    )


def test_vault_apply_shared_folders_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """apply must raise CapabilityError with Phase 7 guidance when shared_folders is present."""
    monkeypatch.setattr(
        commander_cli_mod,
        "_ensure_keepercommander_version_for_apply",
        lambda: None,
    )
    plan = build_plan("vault.yaml", [], [])
    p = CommanderCliProvider.__new__(CommanderCliProvider)
    p._folder_uid = "FOLDER"
    p._manifest_source = {
        "schema": "keeper-vault.v1",
        "shared_folders": [{"name": "Engineering Secrets", "uid_ref": "sf.engineering"}],
    }
    with pytest.raises(CapabilityError) as excinfo:
        p._apply_vault_plan(plan, dry_run=False)  # noqa: SLF001
    msg = str(excinfo.value)
    assert "Phase 7" in msg
    assert "Commander CLI" in msg


# ---------------------------------------------------------------------------
# BUG-12: _run_pam_list_in_process calls query_enterprise before gateway lookup
# ---------------------------------------------------------------------------


def test_pam_list_in_process_calls_query_enterprise(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: _run_pam_list_in_process must call api.query_enterprise so gateway
    records are hydrated in params.enterprise before PAMGatewayListCommand.execute."""
    import types

    import keeper_manifest.providers._commander_mixins.transport as transport_mod

    calls: list[str] = []

    fake_api = types.SimpleNamespace(
        sync_down=lambda params: calls.append("sync_down"),
        query_enterprise=lambda params: calls.append("query_enterprise"),
    )

    class FakeGatewayCmd:
        def execute(self, params, **kw):
            return '[{"uid":"gw1"}]'

    class FakePAMConfigCmd:
        def execute(self, params, **kw):
            return "[]"

    monkeypatch.setattr(transport_mod, "io", __import__("io"))

    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    provider._service_mode = False

    def fake_get_keeper_params():
        return object()

    provider._get_keeper_params = fake_get_keeper_params  # type: ignore[method-assign]

    def fake_with_refresh(fn, *a, **kw):
        return fn()

    provider._with_keeper_session_refresh = fake_with_refresh  # type: ignore[method-assign]

    import sys

    fake_keepercommander = types.ModuleType("keepercommander")
    fake_keepercommander.api = fake_api  # type: ignore[attr-defined]
    fake_api_module = types.ModuleType("keepercommander.api")
    fake_api_module.sync_down = fake_api.sync_down  # type: ignore[attr-defined]
    fake_api_module.query_enterprise = fake_api.query_enterprise  # type: ignore[attr-defined]
    fake_cmd_module = types.ModuleType("keepercommander.commands.discoveryrotation")
    fake_cmd_module.PAMGatewayListCommand = FakeGatewayCmd  # type: ignore[attr-defined]
    fake_cmd_module.PAMConfigurationListCommand = FakePAMConfigCmd  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "keepercommander", fake_keepercommander)
    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api_module)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.discoveryrotation", fake_cmd_module)

    provider._run_pam_list_in_process(  # noqa: SLF001
        ["pam", "gateway", "list", "--format", "json"]
    )
    assert "query_enterprise" in calls, (
        "BUG-12 regression: query_enterprise was not called before gateway list lookup"
    )
    assert "sync_down" in calls
    assert calls.index("query_enterprise") > calls.index("sync_down"), (
        "query_enterprise must be called after sync_down"
    )
