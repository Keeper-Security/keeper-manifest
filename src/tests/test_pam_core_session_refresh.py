"""Unit tests for session-refresh context advancement and PAM discovery folder retry."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander.provider_helpers import (
    _is_retryable_keeper_session_error,
)
from keeper_manifest.providers._commander_handlers._pam_core_gateway import (
    _PamCoreGatewayMixin,
)
from keeper_manifest.providers._commander_mixins.transport import _TransportMixin


class _FakeSession:
    def __init__(
        self, initial_ctx: str, resolver: Any, *, identity_error: Exception | None = None
    ) -> None:
        self.runtime_context = initial_ctx
        self._runtime_resolver = resolver
        self._identity_error = identity_error
        self.asserted = 0
        self.journal = SimpleNamespace(_runtime_contexts={"op-1": initial_ctx, "op-other": "keep"})

    def _assert_identity(self) -> None:
        self.asserted += 1
        if self._identity_error is not None:
            raise self._identity_error


class _FakeTransport(_TransportMixin):
    def __init__(self, session: _FakeSession) -> None:
        self._apply_run_session = session
        self.gen = 1
        self.invalidated = 0
        self.params_calls = 0

    def _invalidate_keeper_params(self) -> None:
        self.invalidated += 1
        self.gen += 1

    def _get_keeper_params(self) -> Any:
        self.params_calls += 1
        return SimpleNamespace(session_token=f"tok-{self.gen}")


def test_session_refresh_advances_verified_runtime_context() -> None:
    holder: dict[str, _FakeTransport] = {}
    session = _FakeSession("ctx-1", lambda: f"ctx-{holder['t'].gen}")
    transport = _FakeTransport(session)
    holder["t"] = transport

    attempts = 0

    def flaky() -> str:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            err = RuntimeError("expired")
            err.result_code = "session_token_expired"  # type: ignore[attr-defined]
            raise err
        return "ok"

    assert transport._with_keeper_session_refresh(flaky) == "ok"
    assert attempts == 2
    assert transport.invalidated == 1
    assert transport.params_calls == 1
    assert session.asserted == 1
    assert session.runtime_context == "ctx-2"
    assert session.journal._runtime_contexts == {"op-1": "ctx-2", "op-other": "keep"}


def test_session_refresh_fails_closed_when_identity_changes() -> None:
    session = _FakeSession(
        "ctx-1",
        lambda: "ctx-2",
        identity_error=CapabilityError(
            reason="authenticated account/context identity changed during apply"
        ),
    )
    transport = _FakeTransport(session)

    def expired() -> str:
        raise RuntimeError("bad_session_token")

    with pytest.raises(CapabilityError, match="identity changed"):
        transport._with_keeper_session_refresh(expired)


@pytest.mark.parametrize(
    ("code", "msg"),
    [
        ("session_token_expired", "expired"),
        ("bad_session_token", "bad token"),
        ("session_token", "invalid token"),
        (None, "Error: bad_session_token received"),
        (None, "Not logged in to Keeper"),
    ],
)
def test_is_retryable_keeper_session_error_matches_extended_codes(
    code: str | None, msg: str
) -> None:
    err = RuntimeError(msg)
    if code is not None:
        err.result_code = code  # type: ignore[attr-defined]
    assert _is_retryable_keeper_session_error(err) is True


class _FakeGateway(_PamCoreGatewayMixin):
    def __init__(self, params: Any) -> None:
        self._params = params
        self.invalidated = 0

    def _get_keeper_params(self) -> Any:
        return self._params

    def _invalidate_keeper_params(self) -> None:
        self.invalidated += 1

    def _with_keeper_session_refresh(self, fn: Any) -> Any:
        return fn()


def test_validate_pam_discovery_folders_retries_transient_sync_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest.providers._commander_handlers.pam_core as pam_core_mod

    folder = SimpleNamespace(
        uid="fld1", name="Root", type="user_folder", parent_uid=None, subfolders=()
    )
    params = SimpleNamespace(folder_cache={"fld1": folder}, shared_folder_cache={})
    calls = 0

    def fake_sync_down(_params: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("transient connection reset")

    monkeypatch.setattr(
        pam_core_mod, "keeper_api_module", lambda: SimpleNamespace(sync_down=fake_sync_down)
    )
    gw = _FakeGateway(params)
    got_params, seen = gw.validate_pam_discovery_folders(["fld1"])
    assert got_params is params
    assert seen == frozenset({"fld1"})
    assert calls == 2
    assert gw.invalidated == 1


def test_validate_pam_discovery_folders_redacts_cause_on_persistent_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest.providers._commander_handlers.pam_core as pam_core_mod

    secret = "SUPER_SECRET_TOKEN_XYZ_9876"  # pragma: allowlist secret
    params = SimpleNamespace(folder_cache={}, shared_folder_cache={})

    def fail_sync_down(_params: Any) -> None:
        raise RuntimeError(f"gateway failed apiKey={secret}")

    monkeypatch.setattr(
        pam_core_mod, "keeper_api_module", lambda: SimpleNamespace(sync_down=fail_sync_down)
    )
    gw = _FakeGateway(params)
    with pytest.raises(
        CapabilityError, match="PAM discovery native folder authority unavailable"
    ) as exc_info:
        gw.validate_pam_discovery_folders(["fld1"])

    assert gw.invalidated == 1
    cause = str(exc_info.value.context.get("cause", ""))
    assert cause
    assert secret not in cause


def test_configuration_controller_retries_on_session_token_expired(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import keeper_manifest.providers._commander_handlers._pam_core_gateway as gw_mod
    import keeper_manifest.providers._commander_handlers.pam_core as pam_core_mod

    stale = SimpleNamespace(label="stale")
    fresh = SimpleNamespace(label="fresh")
    seen_syncs: list[str] = []
    seen_loads: list[str] = []

    def fake_sync_down(params: Any) -> None:
        seen_syncs.append(params.label)
        if params is stale:
            err = RuntimeError("session_token_expired: refresh required")
            err.result_code = "session_token_expired"  # type: ignore[attr-defined]
            raise err

    class _FakeRecord:
        record_uid = "cfg123"

    class _FakeVault:
        TypedRecord = _FakeRecord

        class KeeperRecord:
            @staticmethod
            def load(params: Any, _uid: str) -> Any:
                seen_loads.append(params.label)
                return _FakeRecord()

    class _FakeFacade:
        record: Any = None
        controller_uid = "ctrl-uid-1234"

    class _GatewayWithRefresh(_PamCoreGatewayMixin):
        def _get_keeper_params(self) -> Any:
            return fresh

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            try:
                return fn()
            except Exception as exc:
                if _is_retryable_keeper_session_error(exc):
                    return fn()
                raise

        def _relation_uid(self, raw: Any) -> str:
            return str(raw)

    monkeypatch.setattr(
        pam_core_mod, "keeper_api_module", lambda: SimpleNamespace(sync_down=fake_sync_down)
    )
    monkeypatch.setattr(
        gw_mod,
        "commander_module",
        lambda name: (
            _FakeVault
            if name == "keepercommander.vault"
            else SimpleNamespace(PamConfigurationRecordFacade=_FakeFacade)
        ),
    )

    got = _GatewayWithRefresh()._configuration_controller(stale, "cfg123")
    assert got == "ctrl-uid-1234"
    assert seen_syncs == ["stale", "fresh"]
    assert seen_loads == ["fresh"]


def test_field_drift_ignores_missing_rotation_settings_until_post_batch_apply() -> None:
    from keeper_manifest.providers._commander_cli_helpers import _field_drift

    expected = {"login": "admin", "rotation_settings": {"enabled": "on"}}
    assert _field_drift(expected, {"login": "admin"}) == {}
    drift = _field_drift(expected, {"login": "admin", "rotation_settings": {"enabled": "off"}})
    assert "rotation_settings" in drift
