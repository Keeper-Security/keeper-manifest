"""Apply-adjacent tests for the auth-as-user Commander helper."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins import auth_as_user


def test_apply_auth_as_user_dry_run_not_applicable_uses_stubbed_flow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def _create_user_keeper_params(**kwargs: Any) -> SimpleNamespace:
        calls.append("params")
        return SimpleNamespace(user=kwargs["email"])

    monkeypatch.setattr(
        auth_as_user,
        "_pre_approve_devices_for_user",
        lambda _params, _email: calls.append("approve"),
    )
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(auth_as_user, "_create_user_keeper_params", _create_user_keeper_params)
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda _params, *, new_password_if_reset_required: calls.append("login"),
    )
    monkeypatch.setattr(auth_as_user, "_run_sync_down", lambda _params: calls.append("sync"))

    params, password = auth_as_user.authenticate_as_bootstrapped_user(
        SimpleNamespace(config={}, server="keepersecurity.com"),
        email="admin@example.com",
        one_time_password="one-time",
        target_mc="329108",
    )

    assert params.user == "admin@example.com"
    assert password == "Perm1!"
    assert calls == ["approve", "params", "login", "sync"]


def test_apply_auth_as_user_login_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auth_as_user, "_pre_approve_devices_for_user", lambda _params, _email: None)
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **_kwargs: SimpleNamespace(user="admin@example.com"),
    )
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda _params, *, new_password_if_reset_required: (_ for _ in ()).throw(
            RuntimeError("unexpected")
        ),
    )

    with pytest.raises(CapabilityError, match="unexpected login failure"):
        auth_as_user.authenticate_as_bootstrapped_user(
            SimpleNamespace(config={}),
            email="admin@example.com",
            one_time_password="one-time",
            target_mc="329108",
        )


def test_apply_auth_as_user_import_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "keepercommander.params", None)

    with pytest.raises(CapabilityError, match="keepercommander.params unavailable"):
        auth_as_user._create_user_keeper_params(
            msp_params=SimpleNamespace(config={}),
            email="admin@example.com",
            one_time_password="one-time",
            target_mc="329108",
        )
