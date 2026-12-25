"""Tests for the ``--ksm-creds-record-uid`` top-level CLI option.

History: ``msp-target-admin-bootstrap.v1`` ships ``KsmLoginHelper`` which
pulls Commander admin creds (``login`` / ``password`` / ``oneTimeCode``) from
a KSM record at apply time. The plumbing has been there since the
credential-handling work landed (commit e992d33-era), but the operator-facing
contract was "export ``KEEPER_MANIFEST_LOGIN_HELPER=ksm`` AND
``KEEPER_MANIFEST_KSM_CREDS_RECORD_UID=<uid>`` before invoking the CLI".

That two-env-var dance is brittle in CI / subagent contexts where the
Cursor IDE Commander session backed by the OS keychain is unreachable.
``--ksm-creds-record-uid <uid>`` makes the headless path a single CLI flag.

These tests lock the contract: passing the flag sets both env vars so the
existing transport-layer helper resolution
(``keeper_manifest/providers/_commander_mixins/transport.py::_get_keeper_params``)
picks up the KSM helper without an env-var shim.
"""

from __future__ import annotations

import importlib
import os
from pathlib import Path

import click
import pytest
from click.testing import CliRunner

cli_main = importlib.import_module("keeper_manifest.cli.main")


@pytest.fixture(autouse=True)
def _isolate_ksm_env(monkeypatch: pytest.MonkeyPatch):
    """Snapshot + restore the KSM env vars around every test in this module.

    ``_activate_ksm_login_helper`` mutates ``os.environ`` directly (via
    ``setdefault``), which falls outside ``monkeypatch.delenv``'s tracking.
    Without an autouse cleanup fixture the env-var leak would pollute the
    rest of the suite (notably ``test_commander_cli_coverage_a.py`` which
    asserts the in-process login path is NOT reachable without env creds).
    """
    saved = {
        "KEEPER_MANIFEST_LOGIN_HELPER": os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER"),
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID": os.environ.get(
            "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"
        ),
    }
    os.environ.pop("KEEPER_MANIFEST_LOGIN_HELPER", None)
    os.environ.pop("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", None)
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _clear_ksm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """No-op kept for readability - autouse fixture already cleared env."""
    monkeypatch.delenv("KEEPER_MANIFEST_LOGIN_HELPER", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", raising=False)


def test_activate_ksm_login_helper_sets_both_env_vars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The helper function sets both env vars when neither is already set."""
    _clear_ksm_env(monkeypatch)

    cli_main._activate_ksm_login_helper("UID_FOR_MSP_ADMIN")

    assert os.environ["KEEPER_MANIFEST_LOGIN_HELPER"] == "ksm"
    assert os.environ["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] == "UID_FOR_MSP_ADMIN"


def test_activate_ksm_login_helper_preserves_operator_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When the operator has already exported either env var, the CLI flag
    must NOT silently override their value. ``setdefault`` semantics - if
    you trust your shell more than the CLI flag, your shell wins. This is
    the same posture as ``KEEPER_DECLARATIVE_FOLDER`` (CLI flag deferred to
    operator-side env)."""
    monkeypatch.setenv("KEEPER_MANIFEST_LOGIN_HELPER", "/path/to/custom-helper.py")
    monkeypatch.setenv("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", "OPERATOR_UID")

    cli_main._activate_ksm_login_helper("FLAG_UID")

    assert os.environ["KEEPER_MANIFEST_LOGIN_HELPER"] == "/path/to/custom-helper.py"
    assert os.environ["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] == "OPERATOR_UID"


def test_cli_doctor_accepts_ksm_creds_record_uid_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Smoke test - top-level CLI parses ``--ksm-creds-record-uid`` and the
    main group's flag-handling sets env vars before any subcommand runs.

    Uses ``doctor`` because it requires no manifest and is the simplest
    surface to confirm the option threads through Click correctly.
    """
    _clear_ksm_env(monkeypatch)
    seen: dict[str, str | None] = {}
    orig_activate = cli_main._activate_ksm_login_helper

    def _spy_activate(record_uid: str, *, ctx: click.Context | None = None) -> None:
        orig_activate(record_uid, ctx=ctx)
        seen["helper"] = os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER")
        seen["uid"] = os.environ.get("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID")

    monkeypatch.setattr(cli_main, "_activate_ksm_login_helper", _spy_activate)

    runner = CliRunner()
    result = runner.invoke(
        cli_main.main,
        [
            "--ksm-creds-record-uid",
            "UID_FROM_CLI_FLAG",
            "doctor",
        ],
    )

    if result.exit_code != 0:
        raise AssertionError(f"doctor exited with {result.exit_code}\nstdout:\n{result.output}\n")
    assert seen == {"helper": "ksm", "uid": "UID_FROM_CLI_FLAG"}
    assert "KEEPER_MANIFEST_LOGIN_HELPER" not in os.environ
    assert "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" not in os.environ


def test_cli_apply_accepts_ksm_creds_record_uid_flag(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Smoke test - apply parses the flag end-to-end against a real manifest.

    The mock provider is used so no Commander session is required. The flag
    must be accepted by the top-level group regardless of subcommand.
    """
    _clear_ksm_env(monkeypatch)
    seen: dict[str, str | None] = {}
    orig_activate = cli_main._activate_ksm_login_helper

    def _spy_activate(record_uid: str, *, ctx: click.Context | None = None) -> None:
        orig_activate(record_uid, ctx=ctx)
        seen["helper"] = os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER")
        seen["uid"] = os.environ.get("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID")

    monkeypatch.setattr(cli_main, "_activate_ksm_login_helper", _spy_activate)
    manifest_path = tmp_path / "noop.yaml"
    manifest_path.write_text(
        "schema: keeper-vault.v1\nname: noop\nrecords: []\n",
        encoding="utf-8",
    )

    runner = CliRunner()
    runner.invoke(
        cli_main.main,
        [
            "--provider",
            "mock",
            "--ksm-creds-record-uid",
            "UID_FROM_CLI_FLAG",
            "apply",
            "--auto-approve",
            str(manifest_path),
        ],
    )

    # Env vars are active during the invocation and restored when the CLI context closes.
    assert seen == {"helper": "ksm", "uid": "UID_FROM_CLI_FLAG"}
    assert "KEEPER_MANIFEST_LOGIN_HELPER" not in os.environ
    assert "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" not in os.environ


def test_dispatch_main_accepts_ksm_creds_record_uid_kwarg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In-process dispatch_main(...) must also accept the new kwarg
    (public-API surface - used by ``shim/_runtime.py``).
    """
    _clear_ksm_env(monkeypatch)
    monkeypatch.setattr(cli_main, "configure_json_logging", lambda: None)
    monkeypatch.setattr(cli_main, "set_correlation_id", lambda: "cid-test")
    monkeypatch.setattr(cli_main, "log_event", lambda *a, **kw: None)

    with click.Context(cli_main.main) as ctx:
        ctx.invoked_subcommand = "doctor"
        cli_main.dispatch_main(
            ctx,
            "commander",
            "FOLDER_UID",
            ksm_creds_record_uid="UID_FROM_DISPATCH",
        )
        assert ctx.obj["ksm_creds_record_uid"] == "UID_FROM_DISPATCH"
        assert os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER") == "ksm"
        assert os.environ.get("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID") == "UID_FROM_DISPATCH"

    assert "KEEPER_MANIFEST_LOGIN_HELPER" not in os.environ
    assert "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" not in os.environ


def test_dispatch_main_without_flag_does_not_touch_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No flag → no env mutation. The legacy export-then-invoke pattern still
    works unchanged."""
    _clear_ksm_env(monkeypatch)
    monkeypatch.setattr(cli_main, "configure_json_logging", lambda: None)
    monkeypatch.setattr(cli_main, "set_correlation_id", lambda: "cid-test")
    monkeypatch.setattr(cli_main, "log_event", lambda *a, **kw: None)

    with click.Context(cli_main.main) as ctx:
        ctx.invoked_subcommand = "doctor"
        cli_main.dispatch_main(ctx, "commander", "FOLDER_UID")

    assert ctx.obj["ksm_creds_record_uid"] is None
    assert "KEEPER_MANIFEST_LOGIN_HELPER" not in os.environ
    assert "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID" not in os.environ
