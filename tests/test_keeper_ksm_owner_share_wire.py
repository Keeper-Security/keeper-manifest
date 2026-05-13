"""Y₃.3 TDD: post-create KSM app owner share wire (gap-D partial-live).

Tests verify that _apply_ksm_app_owner_share:
1. Is called (via apply_ksm_plan) after CREATE when owner_user_uid_ref contains @.
2. Is NOT called when owner_user_uid_ref is absent.
3. Returns action="noop" on dry_run=True without a Commander call.
4. Returns action="skipped" gracefully when KSMCommand.share_app is unavailable.
5. Returns action="skipped" when the ref string is a uid_ref (no @ sign).
6. Calls share_app with the email string when @ is present.
"""
from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.models_ksm import KSM_FAMILY, KsmManifestV1
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_mixins.ksm import _KsmMixin


# ---------------------------------------------------------------------------
# Provider stub
# ---------------------------------------------------------------------------

class _Provider(_KsmMixin):
    """Minimal _KsmMixin stand-in; cross-mixin deps replaced with stubs."""

    def __init__(self) -> None:
        self._ksm_app_rows_cache: list[dict[str, str]] | None = None
        self.get_params_calls: int = 0
        self.run_cmd_calls: list[list[str]] = []
        self._params: Any = object()

    def _get_keeper_params(self) -> Any:
        self.get_params_calls += 1
        return self._params

    def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any:
        return fn()

    def _with_mc_context(self, mc: Any, fn: Any) -> Any:
        return fn(self._params)

    def _run_cmd(self, args: list[str]) -> str:
        self.run_cmd_calls.append(args)
        if args == ["secrets-manager", "app", "list", "--format", "json"]:
            return '{"applications": []}'
        return ""

    def _write_marker(self, uid: str, marker: Any) -> None:
        pass

    def _vault_record_ref_for_uid(self, uid: str) -> Any:
        return None


# ---------------------------------------------------------------------------
# FakeKsmCommand factory
# ---------------------------------------------------------------------------

def _make_ksm_command(
    fake_app_uid: str = "APP-UID-789",
    has_share_app: bool = True,
) -> type:
    """Return a fresh FakeKsmCommand class (new per call, so lists start empty)."""

    class FakeKsmCommand:
        add_calls: list[dict[str, Any]] = []
        share_calls: list[dict[str, Any]] = []

        @classmethod
        def reset(cls) -> None:
            cls.add_calls = []
            cls.share_calls = []

        @classmethod
        def add_new_v5_app(cls, params: Any, name: str) -> dict[str, Any]:
            cls.add_calls.append({"params_id": id(params), "name": name})
            return {"app_uid": fake_app_uid}

        @classmethod
        def share_app(
            cls,
            params: Any,
            app_uid: str,
            email: str,
            is_admin: bool = False,
            unshare: bool = False,
        ) -> None:
            cls.share_calls.append(
                {"app_uid": app_uid, "email": email, "is_admin": is_admin, "unshare": unshare}
            )

    if not has_share_app:
        del FakeKsmCommand.share_app

    return FakeKsmCommand


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _install_fake_ksm(monkeypatch: Any, ksm_command: type) -> None:
    keepercommander_mod = types.ModuleType("keepercommander")
    api_mod = types.ModuleType("keepercommander.api")
    commands_mod = types.ModuleType("keepercommander.commands")
    ksm_mod = types.ModuleType("keepercommander.commands.ksm")
    setattr(keepercommander_mod, "__path__", [])
    setattr(commands_mod, "__path__", [])
    api_mod.sync_down = lambda params: None
    setattr(keepercommander_mod, "api", api_mod)
    setattr(keepercommander_mod, "commands", commands_mod)
    setattr(commands_mod, "ksm", ksm_mod)
    ksm_mod.KSMCommand = ksm_command
    monkeypatch.setitem(sys.modules, "keepercommander", keepercommander_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.api", api_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands", commands_mod)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.ksm", ksm_mod)


def _ensure_version(monkeypatch: Any) -> None:
    monkeypatch.setattr(
        commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None
    )


def _ksm_app_change(
    name: str = "Owned App",
    owner_ref: str | None = "admin@example.com",
) -> Change:
    uid_ref = f"keeper-ksm:apps:{name.lower().replace(' ', '-')}"
    after: dict[str, Any] = {
        "name": name,
        "uid_ref": uid_ref,
        "scopes": [],
        "allowed_ips": [],
    }
    if owner_ref is not None:
        after["owner_user_uid_ref"] = owner_ref
    return Change(
        uid_ref=uid_ref,
        resource_type="ksm_app",
        kind=ChangeKind.CREATE,
        title=name,
        after=after,
    )


def _manifest() -> KsmManifestV1:
    return KsmManifestV1.model_validate({"schema": KSM_FAMILY})


# ---------------------------------------------------------------------------
# Test 1: share_app called after CREATE when owner contains @
# ---------------------------------------------------------------------------

def test_owner_share_called_after_app_create_when_owner_set(monkeypatch: Any) -> None:
    """share_app is called after app CREATE when owner_user_uid_ref is an email."""
    FakeKsm = _make_ksm_command(fake_app_uid="APP-UID-789")
    FakeKsm.reset()
    _install_fake_ksm(monkeypatch, FakeKsm)
    _ensure_version(monkeypatch)

    provider = _Provider()
    change = _ksm_app_change(owner_ref="admin@example.com")
    plan = Plan("ksm-test", [change], [])

    outcomes = provider.apply_ksm_plan(plan, manifest=_manifest())

    assert len(FakeKsm.share_calls) == 1, "share_app must be called exactly once"
    assert FakeKsm.share_calls[0]["email"] == "admin@example.com"
    assert FakeKsm.share_calls[0]["app_uid"] == "APP-UID-789"
    assert FakeKsm.share_calls[0]["is_admin"] is False
    assert FakeKsm.share_calls[0]["unshare"] is False
    # Two outcomes: the CREATE + the owner-share
    assert len(outcomes) == 2
    create_outcome = outcomes[0]
    assert create_outcome.action == "create"
    assert create_outcome.keeper_uid == "APP-UID-789"
    share_outcome = outcomes[1]
    assert share_outcome.action == "create"
    assert share_outcome.details.get("owner_share") is True


# ---------------------------------------------------------------------------
# Test 2: no share_app call when owner_user_uid_ref is absent (None)
# ---------------------------------------------------------------------------

def test_owner_share_skipped_when_owner_uid_ref_is_none(monkeypatch: Any) -> None:
    """share_app is NOT called when owner_user_uid_ref is absent from the change."""
    FakeKsm = _make_ksm_command()
    FakeKsm.reset()
    _install_fake_ksm(monkeypatch, FakeKsm)
    _ensure_version(monkeypatch)

    provider = _Provider()
    change = _ksm_app_change(owner_ref=None)
    plan = Plan("ksm-test", [change], [])

    outcomes = provider.apply_ksm_plan(plan, manifest=_manifest())

    assert len(FakeKsm.share_calls) == 0, "share_app must NOT be called when owner absent"
    assert len(outcomes) == 1  # only the CREATE outcome


# ---------------------------------------------------------------------------
# Test 3: dry_run=True returns noop, no Commander call
# ---------------------------------------------------------------------------

def test_owner_share_skipped_on_dry_run(monkeypatch: Any) -> None:
    """_apply_ksm_app_owner_share with dry_run=True returns noop without calling share_app."""
    FakeKsm = _make_ksm_command()
    FakeKsm.reset()
    _install_fake_ksm(monkeypatch, FakeKsm)

    provider = _Provider()
    outcome = provider._apply_ksm_app_owner_share(
        "APP-UID-DRY", "admin@example.com", dry_run=True
    )

    assert outcome.status == "noop"
    assert "dry-run" in outcome.details.get("message", "")
    assert len(FakeKsm.share_calls) == 0


# ---------------------------------------------------------------------------
# Test 4: graceful skip when share_app attribute missing from KSMCommand
# ---------------------------------------------------------------------------

def test_owner_share_graceful_when_share_app_unavailable(monkeypatch: Any) -> None:
    """Missing share_app on KSMCommand → graceful skipped outcome, no exception."""
    FakeKsm = _make_ksm_command(has_share_app=False)
    FakeKsm.reset()
    _install_fake_ksm(monkeypatch, FakeKsm)

    provider = _Provider()
    outcome = provider._apply_ksm_app_owner_share("APP-UID-NO-SHARE", "admin@example.com")

    assert outcome.status == "skipped"
    assert "share_app" in outcome.details.get("message", "")


# ---------------------------------------------------------------------------
# Test 5: uid_ref without @ → skipped (cross-manifest resolution not yet impl.)
# ---------------------------------------------------------------------------

def test_owner_share_skips_uid_ref_not_email(monkeypatch: Any) -> None:
    """A uid_ref string (no @ sign) → status skipped, share_app never called."""
    FakeKsm = _make_ksm_command()
    FakeKsm.reset()
    _install_fake_ksm(monkeypatch, FakeKsm)

    provider = _Provider()
    outcome = provider._apply_ksm_app_owner_share(
        "APP-UID-UIDREF",
        "msp-target-admin-bootstrap:admin_bootstraps:corp-power-user",
    )

    assert outcome.status == "skipped"
    assert len(FakeKsm.share_calls) == 0
    msg = outcome.details.get("message", "")
    assert "uid_ref" in msg or "not email" in msg


# ---------------------------------------------------------------------------
# Test 6: ref containing @ → share_app called with that email directly
# ---------------------------------------------------------------------------

def test_owner_share_uses_email_directly_when_at_sign_present(monkeypatch: Any) -> None:
    """A ref string with @ → share_app called with that string as email."""
    FakeKsm = _make_ksm_command(fake_app_uid="APP-UID-EMAIL")
    FakeKsm.reset()
    _install_fake_ksm(monkeypatch, FakeKsm)

    provider = _Provider()
    outcome = provider._apply_ksm_app_owner_share(
        "APP-UID-EMAIL", "power-user@corp.example"
    )

    assert len(FakeKsm.share_calls) == 1
    assert FakeKsm.share_calls[0]["email"] == "power-user@corp.example"
    assert FakeKsm.share_calls[0]["app_uid"] == "APP-UID-EMAIL"
    assert outcome.status in ("create",)
    assert outcome.details.get("owner_share") is True
