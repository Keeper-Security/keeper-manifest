"""Focused edge coverage for Commander transport helpers."""

from __future__ import annotations

import subprocess
import sys
import types

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.providers._commander_mixins import transport as transport_mixin
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider(monkeypatch: pytest.MonkeyPatch, **kwargs: object) -> CommanderCliProvider:
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    for name in (
        "KEEPER_MANIFEST_LOGIN_HELPER",
        "KEEPER_EMAIL",
        "KEEPER_PASSWORD",
        "KEEPER_TOTP_SECRET",
    ):
        monkeypatch.delenv(name, raising=False)
    return CommanderCliProvider(folder_uid="folder-uid", **kwargs)


def test_run_cmd_subprocess_timeout_raises_capability(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)
    provider._service_timeout = 7

    def timeout_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd, timeout=7)

    monkeypatch.setattr(commander_cli.subprocess, "run", timeout_run)

    with pytest.raises(CapabilityError) as exc_info:
        provider._run_cmd(["record-update", "--record", "UID"])

    assert exc_info.value.reason == "keeper record-update --record UID timed out after 7s"
    assert exc_info.value.next_action == "inspect Commander session health and retry"


def test_run_cmd_subprocess_silent_failure_raises_capability(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)

    def silent_fail_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="",
            stderr="No such folder or record: UID",
        )

    monkeypatch.setattr(commander_cli.subprocess, "run", silent_fail_run)

    with pytest.raises(CapabilityError) as exc_info:
        provider._run_cmd(["record-update", "--record", "UID"])

    assert "silent-fail" in exc_info.value.reason
    assert exc_info.value.context == {
        "stdout": "",
        "stderr": "No such folder or record: UID",
    }


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (
            [
                "secrets-manager",
                "share",
                "add",
                "--app",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "--secret",
                "REC",
                "--editable",
            ],
            ("add", ["REC"], "AAAAAAAAAAAAAAAAAAAAAA", True),
        ),
        (
            [
                "secrets-manager",
                "share",
                "update",
                "--app=AAAAAAAAAAAAAAAAAAAAAA",
                "--secret=REC",
            ],
            ("update", ["REC"], "AAAAAAAAAAAAAAAAAAAAAA", False),
        ),
        (
            [
                "secrets-manager",
                "share",
                "remove",
                "--app",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "--secret",
                "REC",
            ],
            ("remove", ["REC"], "AAAAAAAAAAAAAAAAAAAAAA", False),
        ),
    ],
)
def test_run_cmd_routes_secrets_manager_share_in_process(
    monkeypatch: pytest.MonkeyPatch,
    argv: list[str],
    expected: tuple[str, list[str], str, bool],
) -> None:
    app_uid = "AAAAAAAAAAAAAAAAAAAAAA"
    provider = _provider(monkeypatch)
    monkeypatch.setenv("KEEPER_MANIFEST_LOGIN_HELPER", "ksm")
    params = types.SimpleNamespace(
        record_owner_cache={app_uid: types.SimpleNamespace(owner=True)},
        record_cache={app_uid: {"record_uid": app_uid, "version": 5}},
    )
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    calls: list[tuple[str, object, list[str], str, bool]] = []

    keeper_pkg = types.ModuleType("keepercommander")
    keeper_pkg.__path__ = []  # type: ignore[attr-defined]
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.sync_down = lambda _params: None  # type: ignore[attr-defined]
    commands_pkg = types.ModuleType("keepercommander.commands")
    commands_pkg.__path__ = []  # type: ignore[attr-defined]

    class FakeKSMCommand:
        @staticmethod
        def get_app_record(p: object, uid: str) -> object:
            return getattr(p, "record_cache", {}).get(uid)

        @staticmethod
        def add_app_share(
            p: object,
            secret_uids: list[str],
            target_app_uid: str,
            is_editable: bool,
        ) -> None:
            calls.append(("add", p, secret_uids, target_app_uid, is_editable))

        @staticmethod
        def update_app_share(
            p: object,
            secret_uids: list[str],
            target_app_uid: str,
            is_editable: bool,
        ) -> None:
            calls.append(("update", p, secret_uids, target_app_uid, is_editable))

        @staticmethod
        def remove_share(p: object, target_app_uid: str, secret_uids: list[str]) -> None:
            calls.append(("remove", p, secret_uids, target_app_uid, False))

    ksm_mod = types.ModuleType("keepercommander.commands.ksm")
    ksm_mod.KSMCommand = FakeKSMCommand  # type: ignore[attr-defined]
    keeper_pkg.api = api_mod  # type: ignore[attr-defined]
    keeper_pkg.commands = commands_pkg  # type: ignore[attr-defined]
    commands_pkg.ksm = ksm_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keeper_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", ksm_mod)

    assert provider._run_cmd(argv) == ""
    exp_action, exp_secrets, exp_app, exp_edit = expected
    assert calls == [(exp_action, params, exp_secrets, exp_app, exp_edit)]


@pytest.mark.parametrize("case", ["unowned", "missing_owner", "non_v5", "identity_mismatch"])
def test_run_secrets_manager_share_in_process_refuses_unowned_or_non_v5_app(
    monkeypatch: pytest.MonkeyPatch,
    case: str,
) -> None:
    app_uid = "AAAAAAAAAAAAAAAAAAAAAA"
    provider = _provider(monkeypatch)
    owner_cache = (
        {app_uid: types.SimpleNamespace(owner=False)}
        if case == "unowned"
        else ({} if case == "missing_owner" else {app_uid: types.SimpleNamespace(owner=True)})
    )
    record_cache = {app_uid: {"record_uid": app_uid, "version": 3 if case == "non_v5" else 5}}
    params = types.SimpleNamespace(record_owner_cache=owner_cache, record_cache=record_cache)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    mutated: list[str] = []

    keeper_pkg = types.ModuleType("keepercommander")
    keeper_pkg.__path__ = []  # type: ignore[attr-defined]
    api_mod = types.ModuleType("keepercommander.api")
    api_mod.sync_down = lambda _params: None  # type: ignore[attr-defined]
    commands_pkg = types.ModuleType("keepercommander.commands")
    commands_pkg.__path__ = []  # type: ignore[attr-defined]

    class FakeKSMCommand:
        @staticmethod
        def get_app_record(p: object, uid: str) -> object:
            if case == "identity_mismatch":
                return {"record_uid": uid, "version": 5}
            return getattr(p, "record_cache", {}).get(uid)

        @staticmethod
        def add_app_share(*_a: object) -> None:
            mutated.append("add")

    ksm_mod = types.ModuleType("keepercommander.commands.ksm")
    ksm_mod.KSMCommand = FakeKSMCommand  # type: ignore[attr-defined]
    keeper_pkg.api = api_mod  # type: ignore[attr-defined]
    keeper_pkg.commands = commands_pkg  # type: ignore[attr-defined]
    commands_pkg.ksm = ksm_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander", keeper_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_pkg)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", ksm_mod)

    with pytest.raises(OwnershipError):
        provider._run_secrets_manager_share_in_process(
            ["secrets-manager", "share", "add", "--app", app_uid, "--secret", "REC", "--editable"]
        )
    assert mutated == []


def test_secrets_manager_share_requires_app_and_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    provider = _provider(monkeypatch)

    with pytest.raises(CapabilityError, match="--app and --secret are required"):
        provider._run_secrets_manager_share_in_process(
            ["secrets-manager", "share", "add", "--app", "APP"]
        )


def test_with_keeper_session_refresh_retries_retryable_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _provider(monkeypatch)
    provider._keeper_params = object()
    provider._keeper_login_attempted = True
    calls = 0

    def operation() -> str:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("session expired")
        return "ok"

    monkeypatch.setattr(
        transport_mixin,
        "_is_retryable_keeper_session_error",
        lambda _exc: True,
    )

    assert provider._with_keeper_session_refresh(operation) == "ok"
    assert calls == 2
    assert provider._keeper_params is None
    assert provider._keeper_login_attempted is False
