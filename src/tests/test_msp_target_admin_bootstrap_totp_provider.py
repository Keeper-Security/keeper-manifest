"""Provider tests for the TOTP-at-creation wire in msp-target-admin-bootstrap.v1.

Drives the apply mixin without a live Commander session by monkeypatching the
lazy-import hooks (``_import_create_enterprise_user_command``,
``_import_commander_api``, ``_import_commander_vault``,
``_import_commander_record_management``, ``_import_pyotp``) plus stubbing the
cross-mixin contracts (``_get_keeper_params``, ``_with_mc_context``).

The contract these tests pin:

1. Default-on: ``enrol_totp`` omitted on a row → provider generates a TOTP
   secret and attempts to enrol it.
2. Opt-out: ``enrol_totp: false`` → provider never calls pyotp / never touches
   the stash record / outcome carries ``totp_requested=False``.
3. Otpauth URI shape: ``otpauth://totp/{issuer}:{email}?secret={base32}&issuer={issuer}``
   (URL-encoded). The ``oneTimeCode`` typed field on the stash record carries
   that exact URI.
4. Custom issuer: ``totp_issuer: 'Acme Corp Keeper'`` flows into the URI.
5. Admin-on-behalf probe: ``_try_enrol_totp_admin_on_behalf`` is called once
   per create with the row's email + base32 secret. Today it returns False;
   the test pins the fallback wiring.
6. Apply outcome: ``totp_enrolled_server_side`` bool is exposed in
   ``details``; together with ``totp_enrolment_required`` it forms the
   operator-visible state surface.
7. Idempotent re-apply: NOOP rows (existing user) never trigger the TOTP
   wire (no double-enrol, no record mutation).
8. Stash-record remediation: the ``_write_totp_to_stash_record`` helper, when
   called directly against an existing stash record without a oneTimeCode
   field, appends one.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
)
from keeper_manifest.core.msp_target_admin_bootstrap_diff import RESOURCE_TYPE
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers._commander_mixins import msp_target_admin_bootstrap as mixin_mod
from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap import (
    _build_otpauth_uri,
    _MspTargetAdminBootstrapMixin,
)

# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------


class _FakeMcParams:
    def __init__(
        self,
        *,
        enterprise_users: list[dict[str, Any]] | None = None,
        record_cache: dict[str, dict[str, Any]] | None = None,
        record_owner_cache: dict[str, Any] | None = None,
    ) -> None:
        self.device_token: str | None = None
        self.device_private_key: str | None = None
        self.config: dict[str, str] = {}
        self.enterprise = {"users": list(enterprise_users or [])}
        self.record_cache: dict[str, dict[str, Any]] = dict(record_cache or {})
        self.record_owner_cache: dict[str, Any] = dict(record_owner_cache or {})


class _FakeMspParams:
    device_token = "msp-device-token-xxx"
    device_private_key = "MSP-PRIVATE-KEY-BYTES"

    def __init__(self) -> None:
        self.config = {
            "device_token": self.device_token,
            "private_key": self.device_private_key,
        }


class _FakeTypedField:
    """Tiny stand-in for ``vault.TypedField`` - type + value list."""

    def __init__(self, type_name: str, value: Any) -> None:
        self.type = type_name
        self.value = value if isinstance(value, list) else [value]

    @classmethod
    def new_field(cls, type_name: str, value: Any, label: str | None = None) -> _FakeTypedField:
        field = cls(type_name, value)
        field.label = label
        return field


class _FakeRecord:
    """Stand-in for ``vault.TypedRecord`` - minimal field surface for our wire."""

    def __init__(self, record_uid: str, fields: list[_FakeTypedField] | None = None) -> None:
        self.record_uid = record_uid
        self.fields: list[_FakeTypedField] = list(fields or [])
        self.custom: list[_FakeTypedField] = []


class _Provider(_MspTargetAdminBootstrapMixin):
    def __init__(self, *, mc_params: _FakeMcParams | None = None) -> None:
        self._captured_mc_calls: list[tuple[Any, Any]] = []
        self._mc_params = mc_params or _FakeMcParams()
        self._msp_params = _FakeMspParams()

    def _get_keeper_params(self) -> Any:
        return self._msp_params

    def _with_mc_context(self, mc: str | int, fn: Any) -> Any:
        self._captured_mc_calls.append((mc, fn))
        return fn(self._mc_params)


def _manifest(
    *rows: dict[str, Any], target_mc: str | int = 329108
) -> MspTargetAdminBootstrapManifestV1:
    return MspTargetAdminBootstrapManifestV1.model_validate(
        {
            "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
            "target_mc": target_mc,
            "admin_bootstraps": [{"admin": False, **row} for row in rows],
        }
    )


def _create_change(uid_ref: str, email: str, **kwargs: Any) -> Change:
    after = {"uid_ref": uid_ref, "email": email, **kwargs}
    return Change(
        kind=ChangeKind.CREATE,
        uid_ref=uid_ref,
        resource_type=RESOURCE_TYPE,
        title=email,
        before={},
        after=after,
    )


def _noop_change(uid_ref: str, email: str, *, keeper_uid: str) -> Change:
    return Change(
        kind=ChangeKind.NOOP,
        uid_ref=uid_ref,
        resource_type=RESOURCE_TYPE,
        title=email,
        keeper_uid=keeper_uid,
        before={"email": email, "keeper_uid": keeper_uid},
        after={"uid_ref": uid_ref, "email": email},
    )


def _patch_commander(
    monkeypatch: pytest.MonkeyPatch,
    *,
    record_uid: str = "rec-totp-1",
    enterprise_after_sync: list[dict[str, Any]] | None = None,
    fake_record: _FakeRecord | None = None,
    pyotp_secret: str = "ABCD1234EFGH5678",
) -> dict[str, MagicMock]:
    """Install fakes for every Commander lazy-import hook the TOTP wire uses."""
    command_instance = MagicMock(name="CreateEnterpriseUserCommand")
    command_instance.execute = MagicMock(return_value=record_uid)
    command_cls = MagicMock(return_value=command_instance)
    monkeypatch.setattr(mixin_mod, "_import_create_enterprise_user_command", lambda: command_cls)

    api_mock = MagicMock(name="keepercommander.api")
    enterprise_rows = list(enterprise_after_sync or [])

    def _sync_down(params: Any) -> None:
        params.enterprise = {"users": enterprise_rows}
        # Hydrate the new record into record_cache so the TOTP wire can find it.
        if record_uid and not getattr(params, "record_cache", None):
            params.record_cache = {}
        if record_uid and not getattr(params, "record_owner_cache", None):
            params.record_owner_cache = {}
        if record_uid:
            params.record_cache[record_uid] = {"record_uid": record_uid}
            params.record_owner_cache[record_uid] = type("_Owner", (), {"owner": True})()

    api_mock.sync_down.side_effect = _sync_down
    api_mock.query_enterprise = MagicMock()
    monkeypatch.setattr(mixin_mod, "_import_commander_api", lambda: api_mock)

    # vault fake
    vault_mock = MagicMock(name="keepercommander.vault")
    vault_mock.TypedField = _FakeTypedField
    record_holder = {"record": fake_record or _FakeRecord(record_uid)}
    vault_mock.KeeperRecord.load = MagicMock(
        side_effect=lambda params, uid: record_holder["record"]
    )
    monkeypatch.setattr(mixin_mod, "_import_commander_vault", lambda: vault_mock)

    # record_management fake
    rm_mock = MagicMock(name="keepercommander.record_management")
    monkeypatch.setattr(mixin_mod, "_import_commander_record_management", lambda: rm_mock)

    # Also route sealed gateway facade imports to the same fakes.
    from keeper_manifest.providers import _commander_facade

    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: vault_mock)
    monkeypatch.setattr(_commander_facade, "keeper_record_management_module", lambda: rm_mock)

    # pyotp fake
    pyotp_mock = MagicMock(name="pyotp")
    pyotp_mock.random_base32 = MagicMock(return_value=pyotp_secret)
    monkeypatch.setattr(mixin_mod, "_import_pyotp", lambda: pyotp_mock)

    return {
        "command_instance": command_instance,
        "command_cls": command_cls,
        "api": api_mock,
        "vault": vault_mock,
        "record_management": rm_mock,
        "pyotp": pyotp_mock,
        "record_holder": record_holder,
    }


# ---------------------------------------------------------------------------
# Test 1 - Default-on
# ---------------------------------------------------------------------------


def test_provider_generates_totp_secret_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bootstrap row with no enrol_totp field → TOTP wire runs and succeeds when
    server-side enrolment verifies."""
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-default-1",
        enterprise_after_sync=[{"username": "luna@acme.com", "enterprise_user_id": 1}],
    )
    provider = _Provider()
    provider._try_enrol_totp_via_auth_as_user = (  # type: ignore[method-assign]
        lambda **_kw: ("JBSWY3DPEHPK3PXP", "RotatedPass!123")
    )
    manifest = _manifest({"uid_ref": "luna", "email": "luna@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("luna", "luna@acme.com")],
        order=["luna"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert len(outcomes) == 1
    details = outcomes[0].details
    assert details["totp_requested"] is True
    assert details["totp_enrolled_server_side"] is True
    assert details["totp_enrolment_required"] is False
    assert details["totp_issuer"] == "Keeper Manifest"
    fakes["pyotp"].random_base32.assert_called_once()


# ---------------------------------------------------------------------------
# Test 2 - Opt-out
# ---------------------------------------------------------------------------


def test_provider_skips_totp_when_enrol_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """enrol_totp: false → no pyotp call, no record write, totp_requested=False."""
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-optout-1",
        enterprise_after_sync=[{"username": "olive@acme.com", "enterprise_user_id": 2}],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "olive", "email": "olive@acme.com", "enrol_totp": False})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("olive", "olive@acme.com")],
        order=["olive"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert len(outcomes) == 1
    details = outcomes[0].details
    assert details["totp_requested"] is False
    assert details["totp_enrolled_server_side"] is False
    assert details["totp_enrolment_required"] is False
    fakes["pyotp"].random_base32.assert_not_called()
    fakes["record_management"].update_record.assert_not_called()


# ---------------------------------------------------------------------------
# Test 3 - Stash record carries otpauth URI
# ---------------------------------------------------------------------------


def test_provider_stash_record_includes_otpauth_uri(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The stash record's oneTimeCode field carries the server-enrolled otpauth URI."""
    fake_record = _FakeRecord("rec-otp-1")
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-otp-1",
        enterprise_after_sync=[{"username": "owen@acme.com", "enterprise_user_id": 3}],
        fake_record=fake_record,
        pyotp_secret="LOCALXXX",  # pragma: allowlist secret
    )
    provider = _Provider()
    provider._try_enrol_totp_via_auth_as_user = (  # type: ignore[method-assign]
        lambda **_kw: ("SECRETXX", "RotatedPass!123")
    )
    manifest = _manifest({"uid_ref": "owen", "email": "owen@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("owen", "owen@acme.com")],
        order=["owen"],
    )
    provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    # Exactly one oneTimeCode field, value is the otpauth URI for the secret.
    otp_fields = [f for f in fake_record.fields if f.type == "oneTimeCode"]
    assert len(otp_fields) == 1
    uri = otp_fields[0].value[0]
    assert uri.startswith("otpauth://totp/")
    assert "secret=SECRETXX" in uri
    # Issuer + email both URL-encoded into the label and the issuer param.
    assert "owen%40acme.com" in uri
    assert "issuer=Keeper%20Manifest" in uri
    # And record_management.update_record was called to push the change.
    fakes["record_management"].update_record.assert_called_once()


# ---------------------------------------------------------------------------
# Test 4 - Custom issuer
# ---------------------------------------------------------------------------


def test_provider_uses_custom_issuer_when_supplied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """totp_issuer: 'Acme Corp Keeper' flows into the otpauth URI."""
    fake_record = _FakeRecord("rec-issuer-1")
    _patch_commander(
        monkeypatch,
        record_uid="rec-issuer-1",
        enterprise_after_sync=[{"username": "iris@acme.com", "enterprise_user_id": 4}],
        fake_record=fake_record,
        pyotp_secret="AAA",
    )
    provider = _Provider()
    provider._try_enrol_totp_via_auth_as_user = (  # type: ignore[method-assign]
        lambda **_kw: ("AAA", "RotatedPass!123")
    )
    manifest = _manifest(
        {
            "uid_ref": "iris",
            "email": "iris@acme.com",
            "totp_issuer": "Acme Corp Keeper",
        }
    )
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("iris", "iris@acme.com")],
        order=["iris"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert outcomes[0].details["totp_issuer"] == "Acme Corp Keeper"

    uri = next(f for f in fake_record.fields if f.type == "oneTimeCode").value[0]
    assert "issuer=Acme%20Corp%20Keeper" in uri
    assert "Acme%20Corp%20Keeper%3Airis%40acme.com" in uri


# ---------------------------------------------------------------------------
# Test 5 - Admin-on-behalf probe path
# ---------------------------------------------------------------------------


def test_provider_attempts_admin_on_behalf_enrolment_then_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The provider attempts server-side TOTP enrolment exactly once per CREATE.

    When server-side enrolment cannot complete (no OTP in the stash record on
    this fake), apply MUST fail closed with CapabilityError even for
    ``admin: false``, exposing ``totp_enrolled_server_side=False`` +
    ``totp_enrolment_required=True`` in error context.
    """
    from keeper_manifest.core.errors import CapabilityError

    fake_record = _FakeRecord("rec-probe-1")
    _patch_commander(
        monkeypatch,
        record_uid="rec-probe-1",
        enterprise_after_sync=[{"username": "rita@acme.com", "enterprise_user_id": 5}],
        fake_record=fake_record,
    )
    provider = _Provider()
    probe_calls: list[dict[str, Any]] = []

    original = provider._try_enrol_totp_via_auth_as_user

    def _recording_probe(*, mc_params, row, stashed_record_uid):  # type: ignore[no-untyped-def]
        probe_calls.append({"email": row.email, "stash_uid": stashed_record_uid})
        return original(mc_params=mc_params, row=row, stashed_record_uid=stashed_record_uid)

    provider._try_enrol_totp_via_auth_as_user = _recording_probe  # type: ignore[assignment]
    manifest = _manifest({"uid_ref": "rita", "email": "rita@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("rita", "rita@acme.com")],
        order=["rita"],
    )
    with pytest.raises(CapabilityError) as exc_info:
        provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)

    assert len(probe_calls) == 1
    assert probe_calls[0]["email"] == "rita@acme.com"
    assert probe_calls[0]["stash_uid"] == "rec-probe-1"
    mfa_status = exc_info.value.context["mfa_status"]
    assert mfa_status["enrolled_server_side"] is False
    assert mfa_status["enrolment_required"] is True
    assert mfa_status["seed_source"] == "operator-vault"
    assert exc_info.value.context["login_ready"] is False


# ---------------------------------------------------------------------------
# Test 6 - Outcome carries TOTP status flags
# ---------------------------------------------------------------------------


def test_provider_records_totp_enrolment_status_in_stash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Apply outcome details expose totp_requested + totp_enrolled_server_side + totp_enrolment_required."""
    fake_record = _FakeRecord("rec-status-1")
    _patch_commander(
        monkeypatch,
        record_uid="rec-status-1",
        enterprise_after_sync=[{"username": "sam@acme.com", "enterprise_user_id": 6}],
        fake_record=fake_record,
    )
    provider = _Provider()
    provider._try_enrol_totp_via_auth_as_user = (  # type: ignore[method-assign]
        lambda **_kw: ("JBSWY3DPEHPK3PXP", "RotatedPass!123")
    )
    manifest = _manifest({"uid_ref": "sam", "email": "sam@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_create_change("sam", "sam@acme.com")],
        order=["sam"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    details = outcomes[0].details
    assert set(["totp_requested", "totp_enrolled_server_side", "totp_enrolment_required"]).issubset(
        details.keys()
    )
    assert isinstance(details["totp_requested"], bool)
    assert isinstance(details["totp_enrolled_server_side"], bool)
    assert isinstance(details["totp_enrolment_required"], bool)


# ---------------------------------------------------------------------------
# Test 7 - NOOP plan rows never trigger the TOTP wire (idempotent re-plan)
# ---------------------------------------------------------------------------


def test_provider_idempotent_replan_on_existing_user_with_totp_already_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NOOP plan row (existing user) → no pyotp call, no record_management call.

    The diff engine emits NOOP for an email match; the provider must NOT
    re-generate or re-stash a TOTP seed on top of an existing user. The
    remediation path for an existing-user-without-TOTP is the separate
    one-shot maintenance flow,
    not a side effect of the bootstrap apply.
    """
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-noop-1",
        enterprise_after_sync=[{"username": "demo@acme.com", "enterprise_user_id": 7}],
    )
    provider = _Provider()
    manifest = _manifest({"uid_ref": "demo", "email": "demo@acme.com"})
    plan = build_plan(
        manifest_name=MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        changes=[_noop_change("demo", "demo@acme.com", keeper_uid="7")],
        order=["demo"],
    )
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    assert outcomes[0].action == "noop"
    fakes["pyotp"].random_base32.assert_not_called()
    fakes["record_management"].update_record.assert_not_called()
    fakes["command_instance"].execute.assert_not_called()


# ---------------------------------------------------------------------------
# Test 8 - Remediation helper appends oneTimeCode to an existing record
# ---------------------------------------------------------------------------


def test_provider_remediation_appends_one_time_code_to_existing_stash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``_write_totp_to_stash_record`` adds a fresh oneTimeCode field on an existing record.

    Demoview-style remediation path: the user exists, the stash record
    exists (with login + password), but the oneTimeCode field is missing.
    The remediation script (and any future re-apply path) calls
    ``_write_totp_to_stash_record`` directly to bring the record into the
    KsmLoginHelper-compatible shape.
    """
    fake_record = _FakeRecord(
        "rec-remed-1",
        fields=[
            _FakeTypedField("login", "demoview@example.com"),
            _FakeTypedField("password", "<server-generated>"),
            _FakeTypedField("url", "https://keepersecurity.com/vault"),
        ],
    )
    mc_params = _FakeMcParams(
        record_cache={"rec-remed-1": {"record_uid": "rec-remed-1"}},
        record_owner_cache={"rec-remed-1": type("_Owner", (), {"owner": True})()},
    )
    fakes = _patch_commander(
        monkeypatch,
        record_uid="rec-remed-1",
        fake_record=fake_record,
    )
    provider = _Provider(mc_params=mc_params)

    otpauth_uri = _build_otpauth_uri(
        issuer="Keeper Manifest",
        email="demoview@example.com",
        secret_base32="JBSWY3DPEHPK3PXP",
    )

    provider._write_totp_to_stash_record(
        mc_params=mc_params,
        stashed_record_uid="rec-remed-1",
        otpauth_uri=otpauth_uri,
    )

    otp_fields = [f for f in fake_record.fields if f.type == "oneTimeCode"]
    assert len(otp_fields) == 1
    assert otp_fields[0].value[0] == otpauth_uri
    # Pre-existing fields preserved.
    assert any(f.type == "login" for f in fake_record.fields)
    assert any(f.type == "password" for f in fake_record.fields)
    fakes["record_management"].update_record.assert_called_once()


# ---------------------------------------------------------------------------
# Test 9 - Remediation replaces an existing oneTimeCode rather than duplicating
# ---------------------------------------------------------------------------


def test_provider_remediation_replaces_existing_one_time_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A pre-existing oneTimeCode field is removed before the new one is appended.

    Guards against double-apply leaving two fields on the record (which would
    confuse KsmLoginHelper's get_default_value lookups).
    """
    fake_record = _FakeRecord(
        "rec-remed-2",
        fields=[
            _FakeTypedField("login", "demoview@example.com"),
            _FakeTypedField("oneTimeCode", "otpauth://totp/old?secret=OLD"),
        ],
    )
    mc_params = _FakeMcParams(
        record_cache={"rec-remed-2": {"record_uid": "rec-remed-2"}},
        record_owner_cache={"rec-remed-2": type("_Owner", (), {"owner": True})()},
    )
    _patch_commander(monkeypatch, record_uid="rec-remed-2", fake_record=fake_record)
    provider = _Provider(mc_params=mc_params)

    new_uri = _build_otpauth_uri(
        issuer="Keeper Manifest", email="d@example.com", secret_base32="NEW1234"
    )
    provider._write_totp_to_stash_record(
        mc_params=mc_params,
        stashed_record_uid="rec-remed-2",
        otpauth_uri=new_uri,
    )

    otp_fields = [f for f in fake_record.fields if f.type == "oneTimeCode"]
    assert len(otp_fields) == 1, "duplicate oneTimeCode fields are forbidden"
    assert otp_fields[0].value[0] == new_uri


# ---------------------------------------------------------------------------
# Test 10 - otpauth URI builder shape
# ---------------------------------------------------------------------------


def test_build_otpauth_uri_shape() -> None:
    """The URI shape matches RFC 6238 + Google Authenticator convention."""
    uri = _build_otpauth_uri(
        issuer="Keeper Manifest",
        email="craig@example.com",
        secret_base32="JBSWY3DPEHPK3PXP",
    )
    assert uri.startswith("otpauth://totp/")
    assert "secret=JBSWY3DPEHPK3PXP" in uri
    assert "issuer=Keeper%20Manifest" in uri
    # The label is "issuer:email" URL-encoded.
    assert "Keeper%20Manifest%3Acraig%40example.com" in uri
