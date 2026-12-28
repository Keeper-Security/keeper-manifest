"""Apply-adjacent tests for the auth-as-user Commander helper."""

from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins import auth_as_user, device_approval


def test_apply_auth_as_user_dry_run_not_applicable_uses_stubbed_flow(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    seen_device_ids: list[Any] = []

    def _create_user_keeper_params(**kwargs: Any) -> SimpleNamespace:
        calls.append("params")
        return SimpleNamespace(
            user=kwargs["email"],
            device_token="ZXhwZWN0ZWQtdG9rZW4",
            config={"device_token": "ZXhwZWN0ZWQtdG9rZW4"},
        )

    def _fake_pre_approve(_params: Any, _email: str, *, device_id: Any = None) -> None:
        calls.append("approve")
        seen_device_ids.append(device_id)

    monkeypatch.setattr(auth_as_user, "_pre_approve_devices_for_user", _fake_pre_approve)
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(auth_as_user, "_create_user_keeper_params", _create_user_keeper_params)
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda _params, *, new_password_if_reset_required: calls.append("login"),
    )
    monkeypatch.setattr(auth_as_user, "_run_sync_down", lambda _params: calls.append("sync"))

    params, password = auth_as_user.authenticate_as_bootstrapped_user(
        SimpleNamespace(
            device_token="ZXhwZWN0ZWQtdG9rZW4",
            config={"device_token": "ZXhwZWN0ZWQtdG9rZW4"},
            server="keepersecurity.com",
        ),
        email="admin@example.com",
        one_time_password="one-time",
        target_mc="329108",
    )

    assert params.user == "admin@example.com"
    assert password == "Perm1!"
    assert calls == ["params", "approve", "login", "sync"]
    assert seen_device_ids == ["ZXhwZWN0ZWQtdG9rZW4"]


def test_apply_auth_as_user_missing_device_token_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: dispatched.append(list(rows)),
    )
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **kwargs: SimpleNamespace(user=kwargs["email"], config={}),
    )
    login_called = {"called": False}
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda _params, **kwargs: login_called.__setitem__("called", True),
    )

    with pytest.raises(CapabilityError, match="without an exact provisioned device_token"):
        auth_as_user.authenticate_as_bootstrapped_user(
            SimpleNamespace(
                config={},
                enterprise={
                    "users": [{"username": "admin@example.com", "enterprise_user_id": 11}],
                    "devices_request_for_admin_approval": [
                        {"enterprise_user_id": 11, "encrypted_device_token": "attacker-tok"},
                    ],
                },
            ),
            email="admin@example.com",
            one_time_password="one-time",
            target_mc="329108",
        )

    assert dispatched == []
    assert login_called["called"] is False


def test_apply_auth_as_user_mismatched_device_token_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **kwargs: SimpleNamespace(
            user=kwargs["email"],
            device_token="other-token",
            config={"device_token": "other-token"},
        ),
    )
    with pytest.raises(CapabilityError, match="does not match the provisioning MSP session"):
        auth_as_user.authenticate_as_bootstrapped_user(
            SimpleNamespace(
                device_token="expected-token",
                config={"device_token": "expected-token"},
            ),
            email="admin@example.com",
            one_time_password="one-time",
            target_mc="329108",
        )


def test_apply_auth_as_user_two_pending_devices_approves_only_exact_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_tok = "ZXhwZWN0ZWQtZGV2aWNlLXRva2Vu"
    unrelated_tok = "dW5yZWxhdGVkLWF0dGFja2VyLXRva2Vu"
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: (
            dispatched.append(list(rows)) or SimpleNamespace(deviceResponses=rows)
        ),
    )
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **kwargs: SimpleNamespace(
            user=kwargs["email"],
            device_token=expected_tok,
            config={"device_token": expected_tok},
        ),
    )
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda params, *, new_password_if_reset_required: setattr(params, "session_token", "ok"),
    )
    monkeypatch.setattr(auth_as_user, "_run_sync_down", lambda _params: None)

    mc_params = SimpleNamespace(
        device_token=expected_tok,
        config={"device_token": expected_tok},
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 11}],
            "devices_request_for_admin_approval": [
                {"enterprise_user_id": 11, "encrypted_device_token": expected_tok},
                {"enterprise_user_id": 11, "encrypted_device_token": unrelated_tok},
            ],
        },
    )
    auth_as_user.authenticate_as_bootstrapped_user(
        SimpleNamespace(device_token=expected_tok, config={"device_token": expected_tok}),
        email="admin@example.com",
        one_time_password="one-time",
        target_mc="329108",
        target_mc_params=mc_params,
    )

    assert len(dispatched) == 1
    assert [r["encrypted_device_token"] for r in dispatched[0]] == [expected_tok]


def test_apply_auth_as_user_unmatched_pending_device_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_tok = "ZXhwZWN0ZWQtZGV2aWNlLXRva2Vu"
    unrelated_tok = "dW5yZWxhdGVkLWF0dGFja2VyLXRva2Vu"
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: dispatched.append(list(rows)),
    )
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **kwargs: SimpleNamespace(
            user=kwargs["email"],
            device_token=expected_tok,
            config={"device_token": expected_tok},
        ),
    )
    login_called = {"called": False}
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda _params, **kwargs: login_called.__setitem__("called", True),
    )

    mc_params = SimpleNamespace(
        device_token=expected_tok,
        config={"device_token": expected_tok},
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 11}],
            "devices_request_for_admin_approval": [
                {"enterprise_user_id": 11, "encrypted_device_token": unrelated_tok},
            ],
        },
    )
    with pytest.raises(CapabilityError, match="did not match exactly one"):
        auth_as_user.authenticate_as_bootstrapped_user(
            SimpleNamespace(device_token=expected_tok, config={"device_token": expected_tok}),
            email="admin@example.com",
            one_time_password="one-time",
            target_mc="329108",
            target_mc_params=mc_params,
        )

    assert dispatched == []
    assert login_called["called"] is False


def test_apply_auth_as_user_zero_pending_with_valid_token_proceeds_to_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_tok = "ZXhwZWN0ZWQtZGV2aWNlLXRva2Vu"
    dispatched: list[list[dict[str, Any]]] = []
    login_called = {"called": False}
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: dispatched.append(list(rows)),
    )
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **kwargs: SimpleNamespace(
            user=kwargs["email"],
            device_token=expected_tok,
            config={"device_token": expected_tok},
        ),
    )

    def _login(params: Any, *, new_password_if_reset_required: str) -> None:
        login_called["called"] = True
        params.session_token = "ok"

    monkeypatch.setattr(auth_as_user, "_run_login_flow", _login)
    monkeypatch.setattr(auth_as_user, "_run_sync_down", lambda _params: None)

    mc_params = SimpleNamespace(
        device_token=expected_tok,
        config={"device_token": expected_tok},
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 11}],
            "devices_request_for_admin_approval": [],
        },
    )
    params, password = auth_as_user.authenticate_as_bootstrapped_user(
        SimpleNamespace(device_token=expected_tok, config={"device_token": expected_tok}),
        email="admin@example.com",
        one_time_password="one-time",
        target_mc="329108",
        target_mc_params=mc_params,
    )

    assert dispatched == []
    assert login_called["called"] is True
    assert params.session_token == "ok"
    assert password == "Perm1!"


def test_apply_auth_as_user_zero_pending_with_missing_token_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dispatched: list[list[dict[str, Any]]] = []
    login_called = {"called": False}
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: dispatched.append(list(rows)),
    )
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **kwargs: SimpleNamespace(user=kwargs["email"], config={}),
    )
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda _params, **kwargs: login_called.__setitem__("called", True),
    )

    mc_params = SimpleNamespace(
        config={},
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 11}],
            "devices_request_for_admin_approval": [],
        },
    )
    with pytest.raises(CapabilityError, match="without an exact provisioned device_token"):
        auth_as_user.authenticate_as_bootstrapped_user(
            SimpleNamespace(config={}),
            email="admin@example.com",
            one_time_password="one-time",
            target_mc="329108",
            target_mc_params=mc_params,
        )

    assert dispatched == []
    assert login_called["called"] is False


def test_apply_auth_as_user_zero_pending_on_retry_still_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_tok = "ZXhwZWN0ZWQtZGV2aWNlLXRva2Vu"
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: dispatched.append(list(rows)),
    )
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **kwargs: SimpleNamespace(
            user=kwargs["email"],
            device_token=expected_tok,
            config={"device_token": expected_tok},
        ),
    )
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda _params, *, new_password_if_reset_required: (_ for _ in ()).throw(
            RuntimeError("device_needs_approval")
        ),
    )

    mc_params = SimpleNamespace(
        device_token=expected_tok,
        config={"device_token": expected_tok},
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 11}],
            "devices_request_for_admin_approval": [],
        },
    )
    with pytest.raises(CapabilityError, match="did not match exactly one"):
        auth_as_user.authenticate_as_bootstrapped_user(
            SimpleNamespace(device_token=expected_tok, config={"device_token": expected_tok}),
            email="admin@example.com",
            one_time_password="one-time",
            target_mc="329108",
            target_mc_params=mc_params,
        )

    assert dispatched == []


def test_apply_auth_as_user_login_error_raises_capability_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        auth_as_user, "_pre_approve_devices_for_user", lambda _params, _email, **kw: None
    )
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **_kwargs: SimpleNamespace(user="admin@example.com", device_token="tok-1"),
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
            SimpleNamespace(device_token="tok-1", config={"device_token": "tok-1"}),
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


def test_call_pre_approve_rejects_callable_without_device_id_selector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[Any, str]] = []

    def _legacy_shim(params: Any, email: str) -> None:
        calls.append((params, email))

    monkeypatch.setattr(auth_as_user, "_pre_approve_devices_for_user", _legacy_shim)

    with pytest.raises(
        CapabilityError,
        match="unsupported capability: device approval requires single-device selector",
    ):
        auth_as_user._call_pre_approve(
            SimpleNamespace(enterprise={}),
            "admin@example.com",
            "ZXhwZWN0ZWQtdG9rZW4",
        )

    assert calls == []


def test_authenticate_as_bootstrapped_user_rejects_legacy_pre_approve_shim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[Any, str]] = []

    def _legacy_shim(params: Any, email: str) -> None:
        calls.append((params, email))

    monkeypatch.setattr(auth_as_user, "_pre_approve_devices_for_user", _legacy_shim)
    monkeypatch.setattr(auth_as_user, "_generate_permanent_password", lambda _params: "Perm1!")
    monkeypatch.setattr(
        auth_as_user,
        "_create_user_keeper_params",
        lambda **kwargs: SimpleNamespace(
            user=kwargs["email"],
            device_token="ZXhwZWN0ZWQtdG9rZW4",
            config={"device_token": "ZXhwZWN0ZWQtdG9rZW4"},
        ),
    )
    login_called = {"called": False}
    monkeypatch.setattr(
        auth_as_user,
        "_run_login_flow",
        lambda _params, **_kwargs: login_called.__setitem__("called", True),
    )

    with pytest.raises(
        CapabilityError,
        match="unsupported capability: device approval requires single-device selector",
    ):
        auth_as_user.authenticate_as_bootstrapped_user(
            SimpleNamespace(
                device_token="ZXhwZWN0ZWQtdG9rZW4",
                config={"device_token": "ZXhwZWN0ZWQtdG9rZW4"},
                server="keepersecurity.com",
            ),
            email="admin@example.com",
            one_time_password="one-time",
            target_mc="329108",
        )

    assert calls == []
    assert login_called["called"] is False


@pytest.mark.parametrize("bad_device_id", [None, "", "   ", b"", b"   "])
def test_pre_approve_empty_device_id_fails_closed_with_two_pending_devices(
    monkeypatch: pytest.MonkeyPatch,
    bad_device_id: bytes | str | None,
) -> None:
    dispatched: list[list[dict[str, Any]]] = []
    monkeypatch.setattr(
        device_approval,
        "_perform_device_approval",
        lambda _p, _uid, rows: dispatched.append(list(rows)),
    )
    params = SimpleNamespace(
        enterprise={
            "users": [{"username": "admin@example.com", "enterprise_user_id": 42}],
            "devices_request_for_admin_approval": [
                {"enterprise_user_id": 42, "encrypted_device_token": "dG9rZW4x"},
                {"enterprise_user_id": 42, "encrypted_device_token": "dG9rZW4y"},
            ],
        }
    )

    with pytest.raises(CapabilityError, match="without an exact provisioned device_token"):
        auth_as_user._pre_approve_devices_for_user(
            params,
            "admin@example.com",
            device_id=bad_device_id,
            allow_empty_pending=True,
        )

    assert dispatched == []
