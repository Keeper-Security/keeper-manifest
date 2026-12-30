"""Regression tests for security hardening fixes across provider, resolver, bridge, URL, and redaction paths."""

from __future__ import annotations

import json
import os
import socket
import sys
import types
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from keeper_manifest.core.boundaries.net import require_safe_url, validate_outbound_url
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import redact
from keeper_manifest.core.sealed import find_credential_values
from keeper_manifest.integrations import cspm_bridge, eso_bridge, langchain, ticket_gate
from keeper_manifest.integrations.secret_scanner_bridge import (
    ScannerBridgeError,
    find_mapping,
)
from keeper_manifest.security.keeper_pubkey import (
    KeeperPubkeyAmbiguous,
    fetch_minisign_pubkey_from_keeper,
)
from keeper_manifest.shim._types import _REDACTION_PLACEHOLDER, _redact_sensitive_args

# ---------------------------------------------------------------------------
# 1. client_secret_env allow/block enforcement in cloud CNAPP workflow bridge
# ---------------------------------------------------------------------------


def _run_cnapp_apply(
    monkeypatch: pytest.MonkeyPatch,
    *,
    client_secret_env: Any,
) -> dict[str, Any]:
    from keeper_manifest.providers._commander_mixins import _workflow_epm_bridges_cloud as mod

    captured: dict[str, Any] = {}

    class _FakeSetCmd:
        def execute(self, _params: Any, **kwargs: Any) -> dict[str, Any]:
            captured.update(kwargs)
            return {"ok": True}

    fake_mod = types.ModuleType("keepercommander.commands.pam.cnapp_commands")
    fake_mod.PAMCnappConfigSetCommand = _FakeSetCmd  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keepercommander.commands.pam.cnapp_commands", fake_mod)

    class _FakeProvider:
        def _get_keeper_params(self) -> object:
            return object()

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

    payload: dict[str, Any] = {
        "network_uid": "NetUid1234567890abcdef",
        "provider": "wiz",
        "client_id": "cid",
        "api_endpoint_url": "https://api.example.invalid",
    }
    if client_secret_env is not None:
        payload["client_secret_env"] = client_secret_env

    change = Change(
        kind=ChangeKind.CREATE,
        resource_type="cspm_cnapp_config",
        uid_ref="cspm.test",
        title="cspm.test",
        after=payload,
    )
    from keeper_manifest.core.planner import Plan

    mod.apply_cspm_plan(
        _FakeProvider(), Plan(manifest_name="test-cspm", changes=[change]), dry_run=False
    )
    return captured


@pytest.mark.parametrize(
    "bad_env",
    [
        "KEEPER_PASSWORD",
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "CI_JOB_TOKEN",
        "CUSTOM_CNAPP_CREDS",
        "NPM_TOKEN",
        "   ",
        "INVALID-NAME",
        "123BAD",
        123,
    ],
)
def test_cnapp_client_secret_env_rejects_blocked_or_invalid_names(
    monkeypatch: pytest.MonkeyPatch,
    bad_env: Any,
) -> None:
    monkeypatch.setenv("KEEPER_PASSWORD", "SYNTHETIC_DO_NOT_LEAK")  # pragma: allowlist secret
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "SYNTHETIC_AWS_SECRET")  # pragma: allowlist secret
    monkeypatch.setenv("GITHUB_TOKEN", "SYNTHETIC_GH_TOKEN")  # pragma: allowlist secret
    monkeypatch.setenv("CI_JOB_TOKEN", "SYNTHETIC_CI_TOKEN")  # pragma: allowlist secret
    monkeypatch.setenv("CUSTOM_CNAPP_CREDS", "SYNTHETIC_CUSTOM")  # pragma: allowlist secret
    monkeypatch.setenv("NPM_TOKEN", "SYNTHETIC_NPM_TOKEN")  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_MANIFEST_ALLOWED_ENV_PREFIXES", "CI_,CUSTOM_,NPM_")

    with pytest.raises(CapabilityError, match="client_secret_env"):
        _run_cnapp_apply(monkeypatch, client_secret_env=bad_env)


def test_cnapp_client_secret_env_allows_default_and_scoped_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "KEEPER_CNAPP_CLIENT_SECRET", "SYNTHETIC_DEFAULT"
    )  # pragma: allowlist secret
    monkeypatch.setenv("KEEPER_CNAPP_WIZ_EU_SECRET", "SYNTHETIC_SCOPED")  # pragma: allowlist secret

    captured_default = _run_cnapp_apply(monkeypatch, client_secret_env=None)
    assert captured_default["client_secret"] == "SYNTHETIC_DEFAULT"  # pragma: allowlist secret

    captured_explicit_default = _run_cnapp_apply(
        monkeypatch,
        client_secret_env="KEEPER_CNAPP_CLIENT_SECRET",  # pragma: allowlist secret
    )
    assert (
        captured_explicit_default["client_secret"]
        == "SYNTHETIC_DEFAULT"  # pragma: allowlist secret
    )  # pragma: allowlist secret

    captured_scoped = _run_cnapp_apply(monkeypatch, client_secret_env="KEEPER_CNAPP_WIZ_EU_SECRET")
    assert captured_scoped["client_secret"] == "SYNTHETIC_SCOPED"  # pragma: allowlist secret


def test_cnapp_config_set_real_commander_execute_kwargs_and_encrypter_url_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercise pinned Commander PAMCnappConfigSetCommand.execute boundary (helper mocked)."""
    from keepercommander.commands.pam import cnapp_commands, cnapp_helper

    from keeper_manifest.core.planner import Plan
    from keeper_manifest.providers._commander_mixins import _workflow_epm_bridges_cloud as mod

    seen: dict[str, Any] = {}

    def _fake_set_cnapp_config(params: Any, **kwargs: Any) -> None:  # noqa: ARG001
        seen.update(kwargs)

    monkeypatch.setattr(cnapp_helper, "set_cnapp_configuration", _fake_set_cnapp_config)
    monkeypatch.setattr(
        cnapp_commands,
        "_print_configuration",
        lambda _resp: None,
    )
    monkeypatch.setenv(
        "KEEPER_CNAPP_CLIENT_SECRET", "SYNTHETIC_DEFAULT"
    )  # pragma: allowlist secret

    class _FakeProvider:
        def _get_keeper_params(self) -> object:
            return object()

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

    change = Change(
        kind=ChangeKind.CREATE,
        resource_type="cspm_cnapp_config",
        uid_ref="cspm.real",
        title="cspm.real",
        after={
            "network_uid": "NetUid1234567890abcdef",
            "provider": "wiz",
            "client_id": "cid",
            "api_endpoint_url": "https://api.example.invalid",
            "auth_endpoint_url": "https://auth.example.invalid",
            "cnapp_config_record_uid": "CfgUid1234567890abcdef",
        },
    )
    mod.apply_cspm_plan(
        _FakeProvider(), Plan(manifest_name="test-cspm", changes=[change]), dry_run=False
    )
    assert seen["cnapp_config_record_uid"] == "CfgUid1234567890abcdef"
    assert seen["auth_endpoint_url"] == "https://auth.example.invalid"

    change_with_encrypter = Change(
        kind=ChangeKind.CREATE,
        resource_type="cspm_cnapp_config",
        uid_ref="cspm.enc",
        title="cspm.enc",
        after={
            "network_uid": "NetUid1234567890abcdef",
            "provider": "wiz",
            "client_id": "cid",
            "api_endpoint_url": "https://api.example.invalid",
            "encrypter_url": "https://enc.example.invalid",
        },
    )
    with pytest.raises(CapabilityError, match="encrypter_url"):
        mod.apply_cspm_plan(
            _FakeProvider(),
            Plan(manifest_name="test-cspm", changes=[change_with_encrypter]),
            dry_run=False,
        )


def test_pam_post_import_tuning_refuses_foreign_unowned_duplicate_and_skipped_create() -> None:
    """Verify ownership/UID before building or running post-import tuning."""
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.planner import Plan
    from keeper_manifest.providers._commander_cli_builders import (
        _resolve_post_import_tuning_argvs,
    )

    manifest = {
        "name": "proj-a",
        "pam_configurations": [{"uid_ref": "cfg.1", "title": "Cfg"}],
        "resources": [
            {
                "uid_ref": "res.victim",
                "type": "pamMachine",
                "title": "victim-title",
                "pam_configuration_uid_ref": "cfg.1",
                "pam_settings": {"options": {"connections": True}},
            }
        ],
    }
    change = Change(ChangeKind.CREATE, "res.victim", "pamMachine", "victim-title")
    plan = Plan("proj-a", [change], ["res.victim"])
    cfg_live = LiveRecord("A" * 22, "Cfg", "pam_configuration", "F", {}, owned=True)

    # 1. Explicit owned=False record must fail closed.
    with pytest.raises(CapabilityError, match="ownership"):
        _resolve_post_import_tuning_argvs(
            manifest,
            plan=plan,
            live_records=[
                cfg_live,
                LiveRecord("D" * 22, "victim-title", "pamMachine", "F", {}, owned=False),
            ],
            changes=[change],
        )

    # 1b. Unknown ownership (owned=None) with no marker and schema-valid scrollback must fail closed.
    scrollback_manifest = {
        **manifest,
        "resources": [
            {
                **manifest["resources"][0],
                "pam_settings": {"connection": {"scrollback": 5000}},
            }
        ],
    }
    with pytest.raises(CapabilityError, match="ownership"):
        _resolve_post_import_tuning_argvs(
            scrollback_manifest,
            plan=plan,
            live_records=[
                cfg_live,
                LiveRecord("D" * 22, "victim-title", "pamMachine", "F", {}, owned=None),
            ],
            changes=[change],
        )

    # 2. Foreign ownership marker (different uid_ref or manifest) must fail closed.
    with pytest.raises(CapabilityError, match="foreign-marker"):
        _resolve_post_import_tuning_argvs(
            manifest,
            plan=plan,
            live_records=[
                cfg_live,
                LiveRecord(
                    "OTHER_UID",
                    "victim-title",
                    "pamMachine",
                    "F",
                    {},
                    marker={"uid_ref": "other.ref", "manifest": "proj-a"},
                    owned=True,
                ),
            ],
            changes=[change],
        )
    with pytest.raises(CapabilityError, match="foreign-manifest"):
        _resolve_post_import_tuning_argvs(
            manifest,
            plan=plan,
            live_records=[
                cfg_live,
                LiveRecord(
                    "OTHER_MANIFEST_UID",
                    "victim-title",
                    "pamMachine",
                    "F",
                    {},
                    marker={"uid_ref": "res.victim", "manifest": "other-proj"},
                    owned=True,
                ),
            ],
            changes=[change],
        )

    # 3. Duplicate-title collision must fail closed.
    with pytest.raises(CapabilityError, match="duplicate"):
        _resolve_post_import_tuning_argvs(
            manifest,
            plan=plan,
            live_records=[
                cfg_live,
                LiveRecord("UID_1", "victim-title", "pamMachine", "F", {}, owned=True),
                LiveRecord("UID_2", "victim-title", "pamMachine", "F", {}, owned=True),
            ],
            changes=[change],
        )

    # 4. Commander-skipped CREATE matching a pre-existing unmarked UID must fail closed.
    with pytest.raises(CapabilityError, match="skipped creation"):
        _resolve_post_import_tuning_argvs(
            manifest,
            plan=plan,
            live_records=[
                cfg_live,
                LiveRecord("PRE_UID", "victim-title", "pamMachine", "F", {}, owned=True),
            ],
            changes=[change],
            manifest_name="proj-a",
            pre_existing_uids=frozenset({"PRE_UID"}),
        )

    # 5. Normal newly created record still tunes cleanly.
    argvs = _resolve_post_import_tuning_argvs(
        manifest,
        plan=plan,
        live_records=[
            cfg_live,
            LiveRecord("NEW_UID", "victim-title", "pamMachine", "F", {}, owned=True),
        ],
        changes=[change],
        manifest_name="proj-a",
        pre_existing_uids=frozenset({"PRE_UID"}),
    )
    assert argvs["res.victim"] == [
        [
            "pam",
            "connection",
            "edit",
            "--configuration",
            "A" * 22,
            "--connections",
            "True",
            "NEW_UID",
        ]
    ]


# ---------------------------------------------------------------------------
# 2. Temp-root executable rejection across remaining lookup sites
# ---------------------------------------------------------------------------


def _make_temp_bin(tmp_path: Path, name: str, marker: Path) -> Path:
    bin_dir = tmp_path / "temp-bin"
    bin_dir.mkdir(exist_ok=True)
    if os.name == "nt":
        exe = bin_dir / f"{name}.cmd"
        exe.write_text(f'@echo off\r\necho ran > "{marker}"\r\n', encoding="utf-8")
    else:
        exe = bin_dir / name
        exe.write_text(f'#!/bin/sh\necho ran > "{marker}"\n', encoding="utf-8")
        exe.chmod(0o755)
    return bin_dir


def test_remaining_executable_lookups_reject_temp_root_binaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "exec-marker.txt"
    for tool_name in ("keeper", "keeper-manifest", "git", "gh"):
        bin_dir = _make_temp_bin(tmp_path, tool_name, marker)

    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("TEMP", str(tmp_path))
    monkeypatch.setenv("TMP", str(tmp_path))
    monkeypatch.setenv("PATH", str(bin_dir))

    # eso_bridge
    assert eso_bridge._resolve_via_commander("AAAAAAAAAAAAAAAAAAAAAA") is None
    assert not marker.exists()

    # langchain
    with pytest.raises(
        FileNotFoundError,
        match=r"(?:temp directory|group/world-writable directory|untrusted Windows (?:owner|principal))",
    ):
        langchain._resolve_km_bin()
    assert not marker.exists()

    # cmd_drift_watch
    from keeper_manifest.cli import cmd_drift_watch

    assert cmd_drift_watch._git_working_tree_is_clean(cwd=str(tmp_path)) is False
    assert not marker.exists()

    # _precommit/scan
    from keeper_manifest.cli._precommit import scan as precommit_scan

    with pytest.raises(SystemExit):
        precommit_scan._get_staged_diff(None, None)
    assert not marker.exists()

    # drift_watch
    drift_pkg_dir = Path(__file__).resolve().parents[2] / "keeper-manifest-drift-watch"
    if str(drift_pkg_dir) not in sys.path:
        sys.path.insert(0, str(drift_pkg_dir))
    from keeper_manifest_drift_watch import drift_watch as dw

    with pytest.raises(
        FileNotFoundError,
        match=r"(?:temp directory|group/world-writable directory|untrusted Windows (?:owner|principal))",
    ):
        dw._run_safe_git(["status"], cwd=None, empty_hooks_dir=str(tmp_path))
    assert not marker.exists()

    manifest = tmp_path / "m.yaml"
    manifest.write_text("schema: pam-environment.v1\n", encoding="utf-8")
    res = dw._run_keeper_manifest_plan(str(manifest), repo_dir=None)
    assert res.error is not None and (
        "temp directory" in res.error
        or "group/world-writable directory" in res.error
        or "untrusted Windows" in res.error
    )
    assert not marker.exists()

    # operator
    operator_dir = Path(__file__).resolve().parents[3] / "integrations" / "kubernetes" / "operator"
    if str(operator_dir) not in sys.path:
        sys.path.insert(0, str(operator_dir))
    import importlib.util
    import operator as _stdlib_op  # noqa: F401

    spec = importlib.util.spec_from_file_location(
        "km_k8s_operator_bcm", operator_dir / "operator.py"
    )
    assert spec is not None and spec.loader is not None
    op_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(op_mod)
    out = op_mod._run_keeper_manifest_apply(
        "schema: pam-environment.v1\n",
        {"KEEPER_EMAIL": "a@example.invalid"},
        True,
    )
    assert out["ok"] is False
    assert (
        "temp directory" in out["error"]
        or "group/world-writable directory" in out["error"]
        or "untrusted Windows" in out["error"]
    )
    assert not marker.exists()


# ---------------------------------------------------------------------------
# 3. Jira ticket_id validation in ticket_gate
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_id",
    ["..", ".", "../etc/passwd", "INFRA-1/../../x", "INFRA-1?foo=bar", "INFRA-1#frag", "A B", ""],
)
def test_jira_ticket_gate_rejects_traversal_and_invalid_ids(
    monkeypatch: pytest.MonkeyPatch,
    bad_id: str,
) -> None:
    monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
    monkeypatch.setenv("JIRA_TOKEN", "tok")

    def _must_not_call(*_a: Any, **_kw: Any) -> None:
        raise AssertionError("safe_urlopen must not be called for invalid ticket_id")

    monkeypatch.setattr(ticket_gate, "safe_urlopen", _must_not_call)
    with pytest.raises(ticket_gate.TicketGateError, match="invalid ticket_id"):
        ticket_gate._jira_check(bad_id, "Approved")


def test_jira_ticket_gate_accepts_valid_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("JIRA_BASE_URL", "https://acme.atlassian.net")
    monkeypatch.setenv("JIRA_TOKEN", "tok")
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    mock_resp = MagicMock()
    mock_resp.read.return_value = json.dumps({"fields": {"status": {"name": "Approved"}}}).encode()
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)

    with patch.object(ticket_gate, "safe_urlopen", return_value=mock_resp):
        assert ticket_gate._jira_check("INFRA-789", "Approved") is True
        assert ticket_gate._jira_check("INFRA_2-42", "Approved") is True
        with pytest.raises(ticket_gate.TicketGateError, match="invalid ticket_id"):
            ticket_gate._jira_check("INFRA-REB", "Approved")


# ---------------------------------------------------------------------------
# 4. Field/mapping identity collisions & ambiguity
# ---------------------------------------------------------------------------


def test_eso_custom_field_cannot_overwrite_typed_field() -> None:
    data = {
        "fields": [{"type": "password", "value": ["real-secret"]}],  # pragma: allowlist secret
        "custom": [
            {"type": "text", "label": "password", "value": ["spoofed-value"]},
            {"type": "text", "label": "env_key", "value": ["prod-east"]},
        ],
    }
    parsed = eso_bridge._extract_record_fields(data)
    assert parsed["password"] == "real-secret"  # pragma: allowlist secret
    assert parsed["env_key"] == "prod-east"


def test_cspm_resource_uid_suffix_avoids_collisions() -> None:
    s1 = cspm_bridge._resource_uid_suffix("a/b")
    s2 = cspm_bridge._resource_uid_suffix("a-b")
    assert s1 != s2

    prefix = "arn:aws:iam::123456789012:role/very-long-shared-prefix-"
    l1 = cspm_bridge._resource_uid_suffix(prefix + "alpha")
    l2 = cspm_bridge._resource_uid_suffix(prefix + "beta")
    assert l1 != l2
    assert len(l1) <= 32
    assert len(l2) <= 32


def test_secret_scanner_find_mapping_fails_closed_on_ambiguity() -> None:
    mappings = [
        {"secret_type": "github_token", "uid_ref": "a"},  # pragma: allowlist secret
        {"secret_type": "GITHUB_TOKEN", "uid_ref": "b"},  # pragma: allowlist secret
    ]
    with pytest.raises(ScannerBridgeError, match="Ambiguous"):
        find_mapping("github_token", mappings)

    assert find_mapping("github_token", [mappings[0]]) == mappings[0]
    assert find_mapping("missing", [mappings[0]]) is None


def test_keeper_pubkey_rejects_conflicting_duplicates_and_allows_identical() -> None:
    @dataclass
    class _Rec:
        dict: dict[str, Any]

    class _Sess:
        def __init__(self, rec: Any) -> None:
            self._rec = rec

        def get_record(self, _uid: str) -> Any:
            return self._rec

    key_a = "untrusted comment: a\nRWRrZXlhMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=\n"
    key_b = "untrusted comment: b\nRWRrZXliMTIzNDU2Nzg5MDEyMzQ1Njc4OTA=\n"

    dup_same = _Rec(
        {
            "minisign_pubkey": key_a,
            "custom": [{"type": "text", "label": "minisign_pubkey", "value": [key_a]}],
        }
    )
    assert fetch_minisign_pubkey_from_keeper("REC1", _Sess(dup_same)) == key_a.strip()

    dup_conflict = _Rec(
        {
            "minisign_pubkey": key_a,
            "custom": [{"type": "text", "label": "minisignPubkey", "value": [key_b]}],
        }
    )
    with pytest.raises(KeeperPubkeyAmbiguous, match="Ambiguous"):
        fetch_minisign_pubkey_from_keeper("REC1", _Sess(dup_conflict))


# ---------------------------------------------------------------------------
# 5. URL guard: fragments, userinfo, and fail-closed DNS
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://allowed.example#@169.254.169.254/",
        "https://allowed.example/path#frag",
        "https://user:pass@example.com/",  # pragma: allowlist secret
        "https://@example.com/",
    ],
)
def test_url_guard_rejects_fragment_and_userinfo(
    monkeypatch: pytest.MonkeyPatch,
    bad_url: str,
) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))],
    )
    with pytest.raises(ValueError, match="SSRF guard"):
        validate_outbound_url(bad_url, allow_http=True)


def test_url_guard_fails_closed_on_dns_error_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise socket.gaierror(8, "lookup failed")

    monkeypatch.setattr("socket.getaddrinfo", _boom)
    with pytest.raises(ValueError, match="could not be resolved"):
        validate_outbound_url("https://unresolvable.example/")

    parsed = require_safe_url("https://unresolvable.example/", fail_closed_dns=False)
    assert parsed == "https://unresolvable.example/"


# ---------------------------------------------------------------------------
# 6. Core redactor, sealed label token sync, and shim argv delegation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "leaked"),
    [
        (
            'password="first_line\nSECOND_SECRET_TAIL"',  # pragma: allowlist secret
            "SECOND_SECRET_TAIL",
        ),  # pragma: allowlist secret
        (
            "password='first_line\nSECOND_SECRET_TAIL'",  # pragma: allowlist secret
            "SECOND_SECRET_TAIL",
        ),
        ('password="abc\\"DEF_LEAK"', "DEF_LEAK"),  # pragma: allowlist secret
        ('{"password":"a\\"b\\\\c\\nSECRET_TAIL"}', "SECRET_TAIL"),  # pragma: allowlist secret
        ('"{\\"password\\":\\"a\\\\\\"b\\\\\\\\c\\\\nESC_SECRET_TAIL\\"}"', "ESC_SECRET_TAIL"),
        ("password=firstword SECOND_WORD_SECRET", "SECOND_WORD_SECRET"),
        ("secret=ab12", "ab12"),
        ('KSM_CONFIG="part1 PART2_SECRET"', "PART2_SECRET"),
        ("KSM_CONFIG=abc;DEF_SECRET", "DEF_SECRET"),
        ("postgres://user:p@ss@db.example/prod", "@ss"),
        ("pässword=TOPSECRET_VALUE", "TOPSECRET_VALUE"),
        ("password\uff1dTOPSECRET_VALUE", "TOPSECRET_VALUE"),
        ("über_password\uff1aTOPSECRET_VALUE", "TOPSECRET_VALUE"),
    ],
)
def test_core_redactor_blocks_bypasses(raw: str, leaked: str) -> None:
    out = redact(raw)
    assert leaked not in out, f"leaked {leaked!r} in {out!r}"


def test_core_redactor_preserves_diagnostic_context() -> None:
    out = redact("error applying manifest: password=SYNTH_PW at line 42")
    assert "SYNTH_PW" not in out
    assert "line 42" in out


@pytest.mark.parametrize(
    "label",
    [
        "pw",
        "db_pw",
        "pin",
        "cardPin",
        "cvv",
        "ssn",
        "bearer",
        "signing_key",
        "encryption_key",
        "recovery_code",
        "backup_code",
    ],
)
def test_sealed_flags_synced_secret_labels(label: str) -> None:
    raw = {"fields": [{"type": "text", "label": label, "value": ["SYNTHETIC_VAL"]}]}
    assert find_credential_values(raw), f"expected finding for label={label!r}"


@pytest.mark.parametrize("label", ["mapping", "upward", "shipping_id", "opinion"])
def test_sealed_does_not_false_positive_short_tokens(label: str) -> None:
    raw = {"fields": [{"type": "text", "label": label, "value": ["non-secret"]}]}
    assert find_credential_values(raw) == []


@pytest.mark.parametrize(
    ("argv", "leaked"),
    [
        (["--ssh-passphrase=MYSECRET"], "MYSECRET"),
        (["--slack-webhook-url=https://hooks.example/SECRET"], "SECRET"),
        (["-pMYSECRET"], "MYSECRET"),
        (["-p", "MYSECRET"], "MYSECRET"),
        (["--ksm-config=MYSECRET_B64"], "MYSECRET_B64"),
        (["\xa0--password=MYSECRET"], "MYSECRET"),
        ([" --password=MYSECRET"], "MYSECRET"),
        (["--auth-header=Bearer MYSECRET"], "MYSECRET"),
        (["--client-pin=123456"], "123456"),
    ],
)
def test_shim_redact_sensitive_args_covers_all_forms(argv: list[str], leaked: str) -> None:
    out = _redact_sensitive_args(argv)
    assert all(leaked not in item for item in out), f"leaked {leaked!r} in {out!r}"
    assert any(_REDACTION_PLACEHOLDER in item for item in out)
