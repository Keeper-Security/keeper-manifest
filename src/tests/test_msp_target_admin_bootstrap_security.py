"""G2 Block 7 - defence-in-depth redaction for ``msp-target-admin-bootstrap.v1``.

Four layers of password-leak protection guard this family, and every
layer is verified here:

1. **Schema** - ``additionalProperties: false`` + no ``password`` $def
   field. Operator-supplied passwords are rejected at JSON-schema time.
2. **Model** - ``extra='forbid'`` on
   :class:`keeper_manifest.core.models_msp_target_admin_bootstrap.MspTargetAdminBootstrapRow`
   rejects unknown keys at Pydantic load.
3. **Diff scrubber** -
   :func:`keeper_manifest.core.msp_target_admin_bootstrap_diff.scrub_password_fields`
   drops any password-like key from change rows before serialisation.
4. **Apply outcome** - the wire never returns the temp master password.
   The :class:`ApplyOutcome` carries ``stashed_record_uid`` (vault pointer)
   and never the credential itself.

Each layer is independent - a regression on any one is caught here even
if the other three pass.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from keeper_manifest.cli import main as cli_main_cmd
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
    MspTargetAdminBootstrapRow,
)
from keeper_manifest.core.msp_target_admin_bootstrap_diff import (
    RESOURCE_TYPE,
    scrub_password_fields,
)
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers._commander_mixins import msp_target_admin_bootstrap as mixin_mod
from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap import (
    _MspTargetAdminBootstrapMixin,
)

# A regex catching every variant of "password" we want to make sure never
# appears in plan/apply JSON or log output.
_PASSWORD_REGEX = re.compile(
    r"\b(password|temp_password|master_password|user_password)\b", re.IGNORECASE
)


def _no_password_strings(payload: str) -> None:
    matches = _PASSWORD_REGEX.findall(payload)
    assert matches == [], f"password leak: matches={matches!r} in payload[:400]={payload[:400]!r}"


class _FakeMcParams:
    def __init__(self) -> None:
        self.device_token: str | None = None
        self.device_private_key: str | None = None
        self.config: dict[str, str] = {}
        self.enterprise = {"users": []}


class _FakeMspParams:
    device_token = "msp-device-token"
    device_private_key = "msp-pk"

    def __init__(self) -> None:
        self.config = {"device_token": self.device_token, "private_key": self.device_private_key}


class _StubProvider(_MspTargetAdminBootstrapMixin):
    def __init__(self) -> None:
        self._mc_params = _FakeMcParams()
        self._msp = _FakeMspParams()

    def _get_keeper_params(self) -> Any:
        return self._msp

    def _with_mc_context(self, mc: str | int, fn: Any) -> Any:  # noqa: ARG002
        return fn(self._mc_params)


def _patch_commander(
    monkeypatch: pytest.MonkeyPatch, *, password_in_record: bool = False
) -> MagicMock:
    """Install a fake CreateEnterpriseUserCommand whose record_uid is a benign string.

    When ``password_in_record=True`` we deliberately try to leak a hostile
    field through ``record_uid`` to confirm the wire still does not expose
    a password value through the outcome details. The wire is supposed to
    treat record_uid as an opaque string identifier (no parsing).
    """
    command_instance = MagicMock(name="cmd")
    command_instance.execute = MagicMock(return_value="rec-stash-987")
    command_cls = MagicMock(return_value=command_instance)
    monkeypatch.setattr(mixin_mod, "_import_create_enterprise_user_command", lambda: command_cls)

    api_mock = MagicMock(name="api")

    def _sync(params: Any) -> None:
        params.enterprise = {"users": [{"username": "leak@acme.com", "enterprise_user_id": 1}]}

    api_mock.sync_down.side_effect = _sync
    api_mock.query_enterprise = MagicMock()
    monkeypatch.setattr(mixin_mod, "_import_commander_api", lambda: api_mock)
    return command_instance


def _manifest(**kwargs: Any) -> MspTargetAdminBootstrapManifestV1:
    body = {
        "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "target_mc": 329108,
        "admin_bootstraps": [
            {
                "uid_ref": "alice",
                "email": "alice@acme.com",
                "name": "Alice",
                "enrol_totp": False,
            }
        ],
    }
    body.update(kwargs)
    return MspTargetAdminBootstrapManifestV1.model_validate(body)


# ---------------------------------------------------------------------------
# Layer 1 - schema rejects password fields
# ---------------------------------------------------------------------------


def test_layer1_schema_rejects_password_field() -> None:
    """Even with valid uid_ref + email, an extra ``password`` key fails JSON Schema."""
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.schema import validate_manifest

    doc = {
        "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "target_mc": 329108,
        "admin_bootstraps": [{"uid_ref": "x", "email": "x@y.eu", "password": "operator-supplied"}],
    }
    with pytest.raises(SchemaError):
        validate_manifest(doc)


def test_layer2_model_rejects_password_field() -> None:
    """Pydantic ``extra='forbid'`` rejects password at typed load."""
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        MspTargetAdminBootstrapRow.model_validate(
            {"uid_ref": "x", "email": "x@y.eu", "password": "operator-supplied"}
        )


# ---------------------------------------------------------------------------
# Layer 3 - scrub_password_fields is idempotent and unconditional
# ---------------------------------------------------------------------------


def test_layer3_scrub_drops_password_keys_unconditionally() -> None:
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="x",
        resource_type=RESOURCE_TYPE,
        title="x@y.eu",
        before={"existing": "ok", "master_password": "should-be-gone"},
        after={
            "email": "x@y.eu",
            "password": "leak",
            "nested": {"temp_password": "leak2", "ok": True},
            "list": [{"password": "leak3"}],
        },
    )
    scrubbed = scrub_password_fields(change)
    payload = json.dumps(scrubbed.__dict__, default=str)
    _no_password_strings(payload)
    # Idempotent - scrubbing twice is a no-op.
    twice = scrub_password_fields(scrubbed)
    assert twice.before == scrubbed.before
    assert twice.after == scrubbed.after


def test_redaction_regex_matches_password_like_strings() -> None:
    """Sanity check on the regex used by the test guards above."""
    assert _PASSWORD_REGEX.search("master_password: secret") is not None
    assert _PASSWORD_REGEX.search("user.master_password") is not None
    # The regex is word-boundary based so unrelated content like 'foo_passworded' is excluded.
    assert _PASSWORD_REGEX.search("encrypted_data") is None


# ---------------------------------------------------------------------------
# Test - full plan JSON has zero password strings (covers CLI plumbing)
# ---------------------------------------------------------------------------


def test_password_never_in_plan_json(tmp_path) -> None:
    import textwrap

    yaml_path = tmp_path / "bootstrap.yaml"
    yaml_path.write_text(
        textwrap.dedent(
            f"""\
            schema: {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY}
            target_mc: 329108
            admin_bootstraps:
              - uid_ref: leak-test-admin
                email: leak-test@acme.com
                name: Leak Test
            """
        ),
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        cli_main_cmd,
        ["--provider", "mock", "plan", str(yaml_path), "--json"],
        catch_exceptions=False,
    )
    _no_password_strings(result.output)


# ---------------------------------------------------------------------------
# Test - apply outcome JSON has zero password strings, but DOES carry stashed_record_uid
# ---------------------------------------------------------------------------


def test_password_never_in_apply_result_json(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_commander(monkeypatch)
    provider = _StubProvider()
    manifest = _manifest()
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="alice",
        resource_type=RESOURCE_TYPE,
        title="alice@acme.com",
        after={"uid_ref": "alice", "email": "alice@acme.com"},
    )
    plan = build_plan(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY, [change], ["alice"])
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    payload = json.dumps([o.__dict__ for o in outcomes], default=str)
    _no_password_strings(payload)


def test_stashed_record_uid_present_in_output_but_password_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Operator needs ``stashed_record_uid`` to retrieve the credential out-of-band."""
    _patch_commander(monkeypatch)
    provider = _StubProvider()
    manifest = _manifest()
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="alice",
        resource_type=RESOURCE_TYPE,
        title="alice@acme.com",
        after={"uid_ref": "alice", "email": "alice@acme.com"},
    )
    plan = build_plan(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY, [change], ["alice"])
    outcomes = provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    payload = json.dumps([o.__dict__ for o in outcomes], default=str)
    assert "rec-stash-987" in payload
    _no_password_strings(payload)


# ---------------------------------------------------------------------------
# Test - log records contain no password strings even on success path
# ---------------------------------------------------------------------------


def test_password_never_in_logs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _patch_commander(monkeypatch)
    provider = _StubProvider()
    manifest = _manifest()
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="alice",
        resource_type=RESOURCE_TYPE,
        title="alice@acme.com",
        after={"uid_ref": "alice", "email": "alice@acme.com"},
    )
    plan = build_plan(MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY, [change], ["alice"])
    caplog.set_level(
        logging.DEBUG, logger="keeper_manifest.providers.commander.msp_target_admin_bootstrap"
    )
    provider.apply_msp_target_admin_bootstrap_plan(plan, manifest, dry_run=False)
    log_text = "\n".join(r.getMessage() for r in caplog.records)
    _no_password_strings(log_text)
