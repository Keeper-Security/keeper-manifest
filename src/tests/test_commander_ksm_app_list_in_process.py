"""Route ``secrets-manager app list --format json`` through in-process Commander.

KSM-helper-driven sessions (KEEPER_MANIFEST_LOGIN_HELPER=ksm) have no env
email/password to hand to the subprocess ``keeper`` binary. Subprocess
execution then hits ``User(Email):`` at the prompt, EOFs (stdin=DEVNULL),
and exits rc=1 with the prompt in stdout - which the empty-state
bootstrap shortcut in ``_ksm_app_rows`` correctly does NOT mask (stdout
is non-empty). The fix is to route the call in-process so it shares the
apply-time / KSM-helper auth context, just like ``ls``, ``get``, and
``pam {gateway,config} list`` already do.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _stub_ksm_module(monkeypatch: pytest.MonkeyPatch, fake_cls: type) -> None:
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.ksm",
        types.SimpleNamespace(KSMCommand=fake_cls),
    )


def _stub_api_module(monkeypatch: pytest.MonkeyPatch, fake_api: types.ModuleType) -> None:
    """Patch both sys.modules AND the keepercommander package attribute.

    In Python 3.14, ``from keepercommander import api`` resolves via the
    package's *attribute* (not sys.modules) once the real module has been
    loaded by any prior test.  Patching only sys.modules is therefore
    insufficient; we must also update ``keepercommander.api`` directly.
    monkeypatch.setattr restores the original value on teardown.
    """
    import keepercommander as _kc_pkg  # real package, always importable

    monkeypatch.setitem(sys.modules, "keepercommander.api", fake_api)
    monkeypatch.setattr(_kc_pkg, "api", fake_api, raising=False)


def test_run_cmd_routes_ksm_app_list_in_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``secrets-manager app list --format json`` runs in-process."""
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )

    seen: list[tuple[Any, str]] = []

    def fake_get_params(self: CommanderCliProvider) -> object:
        self._keeper_params = object()
        self._keeper_login_attempted = True
        return self._keeper_params

    class _FakeKsmCommand:
        @staticmethod
        def print_all_apps_records(params: Any, format_type: str) -> str:
            seen.append((params, format_type))
            return '[{"app_uid": "APPUID", "app_name": "alpha"}]'

    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", fake_get_params)
    import types as _types

    _fake_api = _types.ModuleType("keepercommander.api")
    _fake_api.sync_down = lambda _params: None  # type: ignore[attr-defined]
    _stub_api_module(monkeypatch, _fake_api)
    _stub_ksm_module(monkeypatch, _FakeKsmCommand)

    provider = CommanderCliProvider(folder_uid="folder-uid")

    result = provider._run_cmd(["secrets-manager", "app", "list", "--format", "json"])

    assert result == '[{"app_uid": "APPUID", "app_name": "alpha"}]'
    assert len(seen) == 1
    assert seen[0][1] == "json"


def test_in_process_ksm_app_list_empty_returns_empty_array(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KSMCommand returning ``None`` (no apps to list) yields ``"[]"``.

    Commander's ``print_all_apps_records`` writes "No apps to list" via the
    table renderer and returns ``None`` when the inventory is empty. The
    in-process wrapper normalises that to an empty JSON array so
    ``_ksm_app_rows`` sees ``[]`` instead of attempting to decode a None.
    """
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )

    def fake_get_params(self: CommanderCliProvider) -> object:
        self._keeper_params = object()
        self._keeper_login_attempted = True
        return self._keeper_params

    class _FakeKsmCommand:
        @staticmethod
        def print_all_apps_records(params: Any, format_type: str) -> Any:
            return None

    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", fake_get_params)
    import types as _types

    _fake_api = _types.ModuleType("keepercommander.api")
    _fake_api.sync_down = lambda _params: None  # type: ignore[attr-defined]
    _stub_api_module(monkeypatch, _fake_api)
    _stub_ksm_module(monkeypatch, _FakeKsmCommand)

    provider = CommanderCliProvider(folder_uid="folder-uid")

    result = provider._run_cmd(["secrets-manager", "app", "list", "--format", "json"])

    assert result == "[]"


def test_in_process_ksm_app_list_propagates_real_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A real KSMCommand failure surfaces as CapabilityError."""
    monkeypatch.setattr(
        "keeper_manifest.providers.commander_cli.resolve_safe_keeper_executable",
        lambda _bin: "/usr/bin/keeper",
    )

    def fake_get_params(self: CommanderCliProvider) -> object:
        self._keeper_params = object()
        self._keeper_login_attempted = True
        return self._keeper_params

    class _FakeKsmCommand:
        @staticmethod
        def print_all_apps_records(params: Any, format_type: str) -> Any:
            raise RuntimeError("permission denied")

    monkeypatch.setattr(CommanderCliProvider, "_get_keeper_params", fake_get_params)
    import types as _types

    _fake_api = _types.ModuleType("keepercommander.api")
    _fake_api.sync_down = lambda _params: None  # type: ignore[attr-defined]
    _stub_api_module(monkeypatch, _fake_api)
    _stub_ksm_module(monkeypatch, _FakeKsmCommand)

    provider = CommanderCliProvider(folder_uid="folder-uid")

    with pytest.raises(CapabilityError, match="in-process keeper"):
        provider._run_cmd(["secrets-manager", "app", "list", "--format", "json"])
