"""BUG-37 guard: in-process Commander login must fail loudly if the
authenticated identity does not match the requested credentials.

Commander device tokens are bound to a specific account.  When a config
file carries a device token that was registered under a *different* user,
Commander silently authenticates as the token's owner rather than the
intended user.  Without the guard this causes hard-to-diagnose privilege
mismatches (e.g. MSP-admin config authenticates as a lab user because
their device token is stale in the local config store).

The guard lives in
``keeper_manifest.providers._commander_mixins.transport._get_keeper_params``
immediately after ``helper.keeper_login()`` returns.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

import keeper_manifest.providers.commander_cli as commander_cli
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.setattr(commander_cli.shutil, "which", lambda _bin: "/usr/bin/keeper")
    return CommanderCliProvider(folder_uid="MARKERS")


def _patch_login(
    monkeypatch: pytest.MonkeyPatch,
    provider: CommanderCliProvider,
    *,
    requested_email: str,
    authenticated_as: str,
) -> None:
    """Patch the provider so _get_keeper_params uses a fake helper that
    returns params.user == authenticated_as regardless of what email was
    requested."""
    from keeper_manifest.auth import EnvLoginHelper

    fake_params = SimpleNamespace(user=authenticated_as)

    class _FakeHelper(EnvLoginHelper):
        def load_keeper_creds(self) -> dict[str, Any]:
            return {
                "email": requested_email,
                "password": "pw",
                "totp_secret": "TOTP",
            }

        def keeper_login(self, email: str, password: str, totp_secret: str, **_: Any) -> object:
            return fake_params

    import keeper_manifest.providers._commander_mixins.transport as transport_mod

    monkeypatch.setenv("KEEPER_MANIFEST_LOGIN_HELPER", "")
    original_env_login_helper = transport_mod.EnvLoginHelper if hasattr(transport_mod, "EnvLoginHelper") else None

    # Patch at import site inside _get_keeper_params
    monkeypatch.setattr(
        "keeper_manifest.auth.EnvLoginHelper",
        _FakeHelper,
        raising=False,
    )
    # Also patch the name resolved inside the transport module's closure
    import keeper_manifest.auth as auth_mod
    monkeypatch.setattr(auth_mod, "EnvLoginHelper", _FakeHelper)


def test_user_mismatch_raises_capability_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """If params.user after login differs from the requested email, raise CapabilityError."""
    provider = _provider(monkeypatch)
    _patch_login(
        monkeypatch,
        provider,
        requested_email="msawczyn+msplab@acme-demo.com",
        authenticated_as="msawczyn+lab@acme-demo.com",
    )
    monkeypatch.delenv("KEEPER_MANIFEST_LOGIN_HELPER", raising=False)

    with pytest.raises(CapabilityError, match="authenticated as.*lab.*but credentials.*msplab"):
        provider._get_keeper_params()


def test_user_match_does_not_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    """When params.user matches the requested email, login completes normally."""
    provider = _provider(monkeypatch)
    email = "msawczyn+msplab@acme-demo.com"
    _patch_login(
        monkeypatch,
        provider,
        requested_email=email,
        authenticated_as=email,
    )
    monkeypatch.delenv("KEEPER_MANIFEST_LOGIN_HELPER", raising=False)

    params = provider._get_keeper_params()
    assert getattr(params, "user", None) == email


def test_case_insensitive_match_does_not_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    """Email comparison is case-insensitive — uppercase variants must not trigger the guard."""
    provider = _provider(monkeypatch)
    _patch_login(
        monkeypatch,
        provider,
        requested_email="msawczyn+msplab@acme-demo.com",
        authenticated_as="MSAWCZYN+MSPLAB@ACME-DEMO.COM",
    )
    monkeypatch.delenv("KEEPER_MANIFEST_LOGIN_HELPER", raising=False)

    params = provider._get_keeper_params()
    assert params is not None


def test_missing_params_user_attribute_does_not_raise(monkeypatch: pytest.MonkeyPatch) -> None:
    """If params has no .user attribute (older Commander version), the guard is skipped safely."""
    provider = _provider(monkeypatch)
    from keeper_manifest.auth import EnvLoginHelper
    import keeper_manifest.auth as auth_mod

    # params with no .user attribute at all
    fake_params = SimpleNamespace()  # no .user key

    class _NoUserHelper(EnvLoginHelper):
        def load_keeper_creds(self) -> dict[str, Any]:
            return {"email": "a@b.com", "password": "pw", "totp_secret": "TOTP"}

        def keeper_login(self, email: str, password: str, totp_secret: str, **_: Any) -> object:
            return fake_params

    monkeypatch.setattr(auth_mod, "EnvLoginHelper", _NoUserHelper)
    monkeypatch.delenv("KEEPER_MANIFEST_LOGIN_HELPER", raising=False)

    # Should not raise
    result = provider._get_keeper_params()
    assert result is fake_params
