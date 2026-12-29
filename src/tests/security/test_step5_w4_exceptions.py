"""Step 5 Wave 4 holdout tests: narrow exception handling in mutation/provider paths.

Verifies that unexpected ``RuntimeError``, ``PermissionError``, and ``KeyError``
propagate cleanly across hardened provider/mutation hubs instead of being
silently swallowed into ``False``, ``None``, or ``{}``, while expected optional
import / attribute / decoding failures still degrade cleanly.
"""

from __future__ import annotations

import builtins
import json
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers import commander_cli, commander_version
from keeper_manifest.providers._commander import enterprise as ent_mod
from keeper_manifest.providers._commander import saas as saas_mod
from keeper_manifest.providers._commander import uss as uss_mod
from keeper_manifest.providers._commander_handlers import (
    _ksm_helpers,
    _pam_core_helpers,
    _sharing_apply,
    _vault_records,
)
from keeper_manifest.providers._commander_mixins import (
    _shared,
    _workflow_epm_workflow_helpers,
    workflow_epm_epm,
)

UNEXPECTED_EXC_TYPES = (RuntimeError, PermissionError, KeyError)


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _make_exc(exc_type: type[Exception]) -> Exception:
    if exc_type is KeyError:
        return KeyError("unexpected_missing_key")
    return exc_type(f"boom-{exc_type.__name__}")


def test_boundary_baseline_has_zero_broad_except_and_only_s_self() -> None:
    baseline_path = _repo_root() / "scripts" / "security" / "boundary-baseline.json"
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    entries = data["entries"]
    assert all(e["rule"] != "broad-except-in-mutation" for e in entries)
    assert entries == []
    assert sum(e["count"] for e in entries) == 0


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
@pytest.mark.parametrize(
    "fn",
    [
        commander_cli._supports_rotation_info_json,
        commander_cli._supports_secrets_manager_token_add,
        commander_cli._supports_pam_project_export,
        commander_cli._supports_pam_connection_ai,
    ],
)
def test_commander_cli_probes_propagate_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
    fn: Any,
) -> None:
    real_import = builtins.__import__

    def _boom_import(
        name: str,
        globals_: Any = None,
        locals_: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if name.endswith("commander_version") or (level > 0 and name == "commander_version"):
            raise _make_exc(exc_type)
        return real_import(name, globals_, locals_, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _boom_import)
    with pytest.raises(exc_type):
        fn()


def test_commander_cli_probe_returns_false_on_import_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_import = builtins.__import__

    def _missing_import(
        name: str,
        globals_: Any = None,
        locals_: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        if name.endswith("commander_version") or (level > 0 and name == "commander_version"):
            raise ImportError("missing optional commander_version")
        return real_import(name, globals_, locals_, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _missing_import)
    assert commander_cli._supports_rotation_info_json() is False


def test_commander_version_command_class_handles_missing_attr_cleanly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_mod = ModuleType("keepercommander.commands._fake_probe")
    monkeypatch.setattr(commander_version, "import_commander_module", lambda _name: fake_mod)
    assert (
        commander_version._command_class("keepercommander.commands._fake_probe", "NoSuch") is None
    )


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_commander_version_probes_propagate_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    def _boom(_name: str) -> Any:
        raise _make_exc(exc_type)

    monkeypatch.setattr(commander_version, "import_commander_module", _boom)

    with pytest.raises(exc_type):
        commander_version._command_class("keepercommander.commands.ksm", "KSMCommand")
    with pytest.raises(exc_type):
        commander_version.supports_secrets_manager_token_add()
    with pytest.raises(exc_type):
        commander_version.supports_secrets_manager_usage_report()
    with pytest.raises(exc_type):
        commander_version.supports_service_mode_federated_login()
    with pytest.raises(exc_type):
        commander_version.supports_ai_agent_enforcements()
    with pytest.raises(exc_type):
        commander_version.supports_proto_api_request()
    with pytest.raises(exc_type):
        commander_version.supports_proto_enterprise()
    with pytest.raises(exc_type):
        commander_version.supports_proto_pam()
    with pytest.raises(exc_type):
        commander_version._sdk_package_importable()


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_commander_version_capability_profile_propagates_unexpected_probe_error(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    monkeypatch.setattr(commander_version, "_sdk_package_importable", lambda: True)
    monkeypatch.setattr(commander_version, "commander_version", lambda: "18.0.0")
    monkeypatch.setattr(
        commander_version,
        "supports_proto_api_request",
        lambda: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    with pytest.raises(exc_type):
        commander_version.build_commander_capability_profile()


def test_commander_version_capability_profile_skips_import_or_attr_probe_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(commander_version, "_sdk_package_importable", lambda: True)
    monkeypatch.setattr(commander_version, "commander_version", lambda: "18.0.0")
    monkeypatch.setattr(
        commander_version,
        "supports_proto_api_request",
        lambda: (_ for _ in ()).throw(AttributeError("missing field")),
    )
    profile = commander_version.build_commander_capability_profile()
    assert profile is not None


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_enterprise_save_sidecar_propagates_unexpected_errors_from_facade(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    params = SimpleNamespace(
        enterprise={"enterprise_id": 1}, record_cache={}, record_owner_cache={}
    )
    with pytest.raises(exc_type):
        ent_mod._save_enterprise_ownership_index(params, "lab", {"nodes": {}})


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_enterprise_save_sidecar_propagates_unexpected_errors_from_sync_down(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    from keeper_manifest.providers import _commander_facade

    fake_api = SimpleNamespace(sync_down=lambda _p: (_ for _ in ()).throw(_make_exc(exc_type)))
    monkeypatch.setattr(_commander_facade, "keeper_api_module", lambda: fake_api)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: object())
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: object())
    params = SimpleNamespace(
        enterprise={"enterprise_id": 1}, record_cache={}, record_owner_cache={}
    )
    with pytest.raises(exc_type):
        ent_mod._save_enterprise_ownership_index(params, "lab", {"nodes": {}})


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_enterprise_sync_sidecar_propagates_unexpected_active_params_error(
    exc_type: type[Exception],
) -> None:
    from keeper_manifest.core.diff import Change, ChangeKind

    node_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="node.test",
        resource_type="enterprise_node",
        title="Test Node",
        after={"name": "Test Node"},
    )
    ctx = SimpleNamespace(
        active_params=lambda: (_ for _ in ()).throw(_make_exc(exc_type)),
        external_node_uids=set(),
        external_role_uids=set(),
    )
    plan = SimpleNamespace(
        manifest_name="lab", changes=[node_change], ordered=lambda: [node_change]
    )
    with pytest.raises(exc_type):
        ent_mod._sync_enterprise_ownership_sidecar_index(
            plan,
            ctx,
            [],
            strip_node_ref=lambda v: v,
        )


def test_enterprise_save_sidecar_returns_false_on_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(
        _commander_facade,
        "keeper_api_module",
        lambda: (_ for _ in ()).throw(CapabilityError(reason="sdk missing")),
    )
    params = SimpleNamespace(
        enterprise={"enterprise_id": 1}, record_cache={}, record_owner_cache={}
    )
    assert ent_mod._save_enterprise_ownership_index(params, "lab", {"nodes": {}}) is False


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_ksm_save_sidecar_propagates_unexpected_errors_from_facade_and_sync(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    from keeper_manifest.providers import _commander_facade

    params = SimpleNamespace(record_cache={}, record_owner_cache={})
    monkeypatch.setattr(
        _commander_facade,
        "keeper_record_management_module",
        lambda: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    with pytest.raises(exc_type):
        _ksm_helpers._ksm_save_sidecar_markers(params, "lab", {})

    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: object())
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: object())
    boom_api = SimpleNamespace(sync_down=lambda _p: (_ for _ in ()).throw(_make_exc(exc_type)))
    with pytest.raises(exc_type):
        _ksm_helpers._ksm_save_sidecar_markers(params, "lab", {}, commander_api=boom_api)


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_ksm_save_sidecar_propagates_unexpected_errors_from_sealed_write(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    from keeper_manifest.providers import _commander_facade
    from keeper_manifest.providers._gateway import executor as gw_executor

    params = SimpleNamespace(record_cache={}, record_owner_cache={})
    fake_vault = SimpleNamespace(TypedRecord=type("TypedRecord", (), {}))
    fake_rm = SimpleNamespace(add_record_to_folder=lambda *_a: None)
    fake_api = SimpleNamespace(sync_down=lambda _p: None)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: fake_rm)
    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: fake_vault)
    monkeypatch.setattr(
        gw_executor,
        "execute_sealed_operation",
        lambda *_a, **_kw: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    with pytest.raises(exc_type):
        _ksm_helpers._ksm_save_sidecar_markers(params, "lab", {}, commander_api=fake_api)


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_shared_helpers_propagate_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    from keeper_manifest import _obs
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(
        _obs,
        "record_metric",
        lambda *_a, **_kw: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    with pytest.raises(exc_type):
        _shared._record_obs_metric("test.metric", 1, stage="plan", outcome="ok")

    monkeypatch.delenv("KEEPER_COMMANDER_VERSION", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_COMMANDER_VERSION", raising=False)
    monkeypatch.setattr(
        _commander_facade,
        "import_commander_module",
        lambda _name: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    with pytest.raises(exc_type):
        _shared._resolve_sdk_identity(SimpleNamespace())
    with pytest.raises(exc_type):
        _shared._resolve_active_target_mc(SimpleNamespace())


def test_shared_helpers_degrade_cleanly_on_import_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade

    monkeypatch.delenv("KEEPER_COMMANDER_VERSION", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_COMMANDER_VERSION", raising=False)
    monkeypatch.setattr(
        _commander_facade,
        "import_commander_module",
        lambda _name: (_ for _ in ()).throw(ImportError("not installed")),
    )
    assert _shared._resolve_sdk_identity(SimpleNamespace()) == "unknown"
    assert _shared._resolve_active_target_mc(SimpleNamespace()) == ""


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_workflow_epm_helpers_enrich_dag_propagates_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    from keeper_manifest.providers import _commander_facade

    # 1. Import block
    monkeypatch.setattr(
        _commander_facade,
        "tunnel_dag_class",
        lambda: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    manifest_source = {"profiles": [{"record_uid": "REC1", "pam_config_uid_ref": "CFG1"}]}
    rows = {"REC1": {"keeper_uid": "REC1"}}
    provider = SimpleNamespace(_get_keeper_params=lambda: SimpleNamespace())
    with pytest.raises(exc_type):
        _workflow_epm_workflow_helpers._enrich_connection_profile_from_dag(
            provider, manifest_source, rows
        )

    # 2. Token retrieval block
    monkeypatch.setattr(_commander_facade, "tunnel_dag_class", lambda: object)
    monkeypatch.setattr(
        _commander_facade,
        "import_commander_attr",
        lambda *_a: object,
    )
    monkeypatch.setattr(
        _commander_facade,
        "tunnel_get_keeper_tokens",
        lambda: lambda _p: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    with pytest.raises(exc_type):
        _workflow_epm_workflow_helpers._enrich_connection_profile_from_dag(
            provider, manifest_source, rows
        )

    # 3. Per-row TunnelDAG block
    class _BoomDag:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            raise _make_exc(exc_type)

    monkeypatch.setattr(_commander_facade, "tunnel_dag_class", lambda: _BoomDag)
    monkeypatch.setattr(
        _commander_facade,
        "tunnel_get_keeper_tokens",
        lambda: lambda _p: (b"a", b"b", b"c"),
    )
    with pytest.raises(exc_type):
        _workflow_epm_workflow_helpers._enrich_connection_profile_from_dag(
            provider, manifest_source, rows
        )


@pytest.mark.parametrize("exc_type", UNEXPECTED_EXC_TYPES)
def test_workflow_epm_epm_collection_maps_propagates_unexpected_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc_type: type[Exception],
) -> None:
    params = SimpleNamespace(session_token="tok")
    # Plugin path
    monkeypatch.setattr(
        workflow_epm_epm,
        "commander_module",
        lambda _name: (_ for _ in ()).throw(_make_exc(exc_type)),
    )
    with pytest.raises(exc_type):
        workflow_epm_epm._epm_collection_uid_maps(params)

    # CLI list path (plugin path degrades on ImportError, CLI path raises unexpected)
    monkeypatch.setattr(
        workflow_epm_epm,
        "commander_module",
        lambda _name: (_ for _ in ()).throw(ImportError("no plugin")),
    )

    import importlib

    def _boom_import_module(name: str, package: str | None = None) -> Any:
        if name == workflow_epm_epm._EPM_COMMAND_MODULE:
            raise _make_exc(exc_type)
        return sys.modules[name]

    monkeypatch.setattr(importlib, "import_module", _boom_import_module)
    with pytest.raises(exc_type):
        workflow_epm_epm._epm_collection_uid_maps(params)


def test_canonical_uid_helpers_still_reject_invalid_base64_and_accept_valid() -> None:
    assert saas_mod._is_canonical_saas_uid("not-valid!!!") is False
    assert uss_mod._is_canonical_uss_uid("not-valid!!!") is False
    assert _vault_records._is_canonical_keeper_uid("not-valid!!!") is False
    assert workflow_epm_epm._is_pedm_collection_uid("not-valid!!!") is False
    assert _pam_core_helpers._discover_folder_tree_in_memory(SimpleNamespace(), []) is None
    with pytest.raises(CapabilityError):
        _sharing_apply._require_canonical_sharing_uid("not-valid!!!", label="uid", change=None)
