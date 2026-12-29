"""Tests for Commander 18.2.2 USS skipped_records readback diagnostics (1.2.0)."""

from __future__ import annotations

import json
import sys
import types
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm_uss as uss_mixin
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.pam.models_secrets_sync import load_secrets_sync_manifest
from keeper_manifest.core.domains.pam.secrets_sync_diff import (
    _USS_ALLOWED_REASON_CODES,
    compute_secrets_sync_diff,
    extract_skipped_records,
    format_skipped_reason_summary,
    format_skipped_record,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _make_provider(monkeypatch: pytest.MonkeyPatch, params: Any) -> CommanderCliProvider:
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(uss_mixin, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda op: op())
    return provider


def _install_uss_module(monkeypatch: pytest.MonkeyPatch, **commands: type[Any]) -> None:
    uss_mod = types.ModuleType("keepercommander.commands.universalsecretsync")
    for name, cls in commands.items():
        setattr(uss_mod, name, cls)
    monkeypatch.setitem(sys.modules, "keepercommander.commands.universalsecretsync", uss_mod)


def test_extract_uss_skipped_records_direct_list() -> None:
    payload = {
        "skipped_records": [
            {
                "record_uid": "PROP_UID_1",
                "record_title": "App Env",
                "reason": "invalid JSON value",
                "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
            }
        ]
    }
    res = uss_mixin.extract_uss_skipped_records(payload)
    assert res == [
        {
            "record_uid": "PROP_UID_1",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        }
    ]
    assert extract_skipped_records(payload) == res


def test_extract_uss_skipped_records_json_data_string_and_bytes() -> None:
    secret_marker = "SYNTHETIC_KVP_SECRET_123"  # pragma: allowlist secret
    inner = json.dumps(
        {
            "skipped_records": [
                {
                    "record_uid": "PROP_UID_2",
                    "record_title": f"Service Config {secret_marker}",
                    "reason": f"malformed JSON near {secret_marker}",
                    "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
                }
            ]
        }
    )
    from_str = uss_mixin.extract_uss_skipped_records({"data": inner})
    from_bytes = uss_mixin.extract_uss_skipped_records({"data": inner.encode("utf-8")})
    assert from_str == from_bytes
    assert from_str == [
        {
            "record_uid": "PROP_UID_2",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        }
    ]
    assert "reason" not in from_str[0]
    assert "record_title" not in from_str[0]
    assert secret_marker not in json.dumps(from_str)


@pytest.mark.parametrize(
    "bad_input",
    [
        None,
        "",
        "not-a-dict",
        ["skipped_records"],
        42,
        {},
        {"skipped_records": []},
        {"skipped_records": "not-a-list"},
        {"skipped_records": ["bad-item", None, 123]},
        {"data": "{malformed-json"},
        {"data": "[]"},
    ],
)
def test_extract_uss_skipped_records_empty_and_non_dict_resilience(bad_input: Any) -> None:
    assert uss_mixin.extract_uss_skipped_records(bad_input) == []
    assert extract_skipped_records(bad_input) == []


def test_discover_secrets_sync_surfaces_folder_skipped_records_without_breaking_diff(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary = "z" * 32  # pragma: allowlist secret
    params = types.SimpleNamespace(
        record_cache={
            "pam.aws.prod": {"record_uid": "pam.aws.prod"},
            "REC_SKIP_1": {"record_uid": "REC_SKIP_1"},
        }
    )
    provider = _make_provider(monkeypatch, params)

    class FakeList:
        def execute(self, _params: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            return [
                {
                    "record_uid": "pam.aws.prod",
                    "enabled": True,
                    "dry_run_enabled": False,
                    "vault_name": "acme-prod",
                    "folders": [
                        {
                            "folder_uid": "F1",
                            "data": json.dumps(
                                {
                                    "skipped_records": [
                                        {
                                            "record_uid": "REC_SKIP_1",
                                            "record_title": "Bad Env",
                                            "reason": f"password={canary} bad json",
                                            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
                                        }
                                    ]
                                }
                            ),
                        }
                    ],
                }
            ]

    _install_uss_module(monkeypatch, PAMUniversalSyncConfigListCommand=FakeList)
    manifest = load_secrets_sync_manifest(
        {
            "schema": "keeper-secrets-sync.v1",
            "sync_configs": [
                {
                    "uid_ref": "aws-prod",
                    "network_uid_ref": "pam.aws.prod",
                    "enabled": True,
                    "dry_run": False,
                    "vault_name": "acme-prod",
                }
            ],
        }
    )

    with caplog.at_level("WARNING"):
        live = provider.discover_secrets_sync(manifest)

    row = live["pam.aws.prod"]
    assert row["vault_name"] == "acme-prod"
    assert row["skipped_count"] == 1
    assert row["skipped_records"] == [
        {
            "record_uid": "REC_SKIP_1",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        }
    ]
    assert "reason" not in row["skipped_records"][0]
    assert "record_title" not in row["skipped_records"][0]
    assert canary not in json.dumps(row)
    assert canary not in caplog.text
    assert "REC_SKIP_1" not in caplog.text
    assert "pam.aws.prod" not in caplog.text
    assert "skipped record(s)" in caplog.text
    assert "gateway_kdnrm_uss_invalid_property_file_json=1" in caplog.text
    # Skipped diagnostics must never trigger spurious drift.
    changes = compute_secrets_sync_diff(manifest, live)
    assert [c.kind for c in changes] == [ChangeKind.NOOP]


def test_apply_secrets_sync_run_surfaces_skipped_warnings(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    net_uid = "PAM_AWS_PROD_AAAAAAAAA"
    canary = "q" * 32  # pragma: allowlist secret
    params = types.SimpleNamespace(
        record_cache={
            net_uid: {"record_uid": net_uid},
            "REC_SKIP_2": {"record_uid": "REC_SKIP_2"},
        },
        record_owner_cache={net_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _make_provider(monkeypatch, params)

    class FakeAdd:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            return None

    class FakeRun:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            print("\x1b[93mSKIPPED: 1\x1b[0m")
            print(
                f"\x1b[93m  App Env (REC_SKIP_2): password={canary} bad prop "
                "[gateway_kdnrm_uss_invalid_property_file_json]\x1b[0m"
            )

    _install_uss_module(
        monkeypatch,
        PAMUniversalSyncConfigAddCommand=FakeAdd,
        PAMUniversalSyncRunCommand=FakeRun,
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="aws-prod",
        resource_type="secrets_sync_config",
        title="pam.aws.prod",
        after={"network_uid_ref": net_uid, "enabled": True, "run_after_apply": True},
    )
    plan = Plan(manifest_name="uss-test", changes=[change], order=["aws-prod"])

    with caplog.at_level("WARNING"):
        outcomes = provider.apply_secrets_sync_plan(plan)

    assert [o.action for o in outcomes] == ["create", "run"]
    run_details = outcomes[1].details
    assert run_details["skipped_count"] == 1
    assert run_details["skipped_records"] == [
        {
            "record_uid": "REC_SKIP_2",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        }
    ]
    assert run_details["warnings"] == ["REC_SKIP_2 [gateway_kdnrm_uss_invalid_property_file_json]"]
    assert canary not in json.dumps(run_details)
    assert canary not in caplog.text
    assert "REC_SKIP_2" not in caplog.text
    assert net_uid not in caplog.text
    assert "skipped 1 record(s)" in caplog.text
    assert "gateway_kdnrm_uss_invalid_property_file_json=1" in caplog.text


def test_skipped_records_omit_freeform_secrets_and_sanitize_ansi_bidi_newlines(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    secret_marker = "SYNTHETIC_KVP_SECRET_123"  # pragma: allowlist secret
    evil_title = (
        f"\x1b]8;;https://evil.example\x07App\x1b]8;;\x07 \u202eEnv {secret_marker}\r\nforged-title"
    )
    evil_reason = (
        f"\x1b[31m\x1bP1;2|dcs-payload\x1b\\malformed JSON near {secret_marker}"
        f"\u2066val\u2069\r\nnext-line"
    )
    payload = {
        "skipped_records": [
            {
                "record_uid": "REC_ESC_1",
                "record_title": evil_title,
                "reason": evil_reason,
                "reason_code": "code\x1b[0m\r\n\u202e",
            },
            {
                "record_uid": "bad uid with spaces \x1b[31m",
                "record_title": secret_marker,
                "reason": f"malformed JSON near {secret_marker}",
                "reason_code": "INVALID-CODE-WITH-CAPS",
            },
            {
                "record_uid": "A" * 65,
                "reason_code": "x" * 65,
            },
        ]
    }
    rows = extract_skipped_records(payload)
    assert uss_mixin.extract_uss_skipped_records(payload) == rows
    assert rows == [
        {"record_uid": "REC_ESC_1", "reason_code": "unknown"},
        {"record_uid": "invalid", "reason_code": "unknown"},
        {"record_uid": "invalid", "reason_code": "unknown"},
    ]

    forbidden_chars = ("\x1b", "\x07", "\x90", "\x9b", "\x9c", "\x9d", "\u202e", "\u2066", "\u2069")
    for row in rows:
        assert set(row.keys()) == {"record_uid", "reason_code"}
        for value in row.values():
            assert "\r" not in value
            assert "\n" not in value
            assert secret_marker not in value
            for ch in forbidden_chars:
                assert ch not in value

    formatted_from_row = format_skipped_record(rows[0])
    formatted_from_raw = uss_mixin.format_uss_skipped_record(payload["skipped_records"][0])
    assert formatted_from_row == formatted_from_raw == "REC_ESC_1 [unknown]"
    assert secret_marker not in formatted_from_raw
    assert "evil.example" not in formatted_from_raw
    assert "dcs-payload" not in formatted_from_raw
    for ch in forbidden_chars + ("\r", "\n"):
        assert ch not in formatted_from_raw

    # End-to-end apply run outcome & warning log omit free-form secret text and ANSI/BiDi/CRLF.
    net_uid = "PAM_AWS_PROD_BBBBBBBBB"
    params = types.SimpleNamespace(
        record_cache={
            net_uid: {"record_uid": net_uid},
            "REC_ESC_2": {"record_uid": "REC_ESC_2"},
        },
        record_owner_cache={net_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _make_provider(monkeypatch, params)

    class FakeAdd:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            return None

    class FakeRun:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            print("\x1b[93mSKIPPED: 2\x1b[0m")
            print(
                f"  \x1b]8;;https://evil.example:9999\x07App Env\x1b]8;;\x07 (REC_ESC_2): "
                f"\x1b[31mmalformed JSON near {secret_marker}\x1b[0m \u202ebad [err_code]"
            )
            print(
                f"  {secret_marker}: malformed JSON near {secret_marker} "
                "[gateway_kdnrm_uss_invalid_property_file_json]"
            )

    _install_uss_module(
        monkeypatch,
        PAMUniversalSyncConfigAddCommand=FakeAdd,
        PAMUniversalSyncRunCommand=FakeRun,
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="aws-prod",
        resource_type="secrets_sync_config",
        title="pam.aws.prod",
        after={"network_uid_ref": net_uid, "enabled": True, "run_after_apply": True},
    )
    plan = Plan(manifest_name="uss-test", changes=[change], order=["aws-prod"])

    with caplog.at_level("WARNING"):
        outcomes = provider.apply_secrets_sync_plan(plan)

    run_details = outcomes[1].details
    assert run_details["skipped_count"] == 2
    assert run_details["skipped_records"] == [
        {"record_uid": "REC_ESC_2", "reason_code": "unknown"},
        {
            "record_uid": "unverified",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        },
    ]
    serialized = json.dumps(run_details)
    for text in (serialized, caplog.text):
        assert secret_marker not in text
        assert "evil.example" not in text
        assert "\x1b" not in text
        assert "\u202e" not in text
        assert "malformed JSON" not in text
    assert "REC_ESC_2" not in caplog.text
    assert net_uid not in caplog.text
    assert "err_code" not in serialized
    assert "err_code" not in caplog.text
    assert "skipped 2 record(s)" in caplog.text
    assert "gateway_kdnrm_uss_invalid_property_file_json=1" in caplog.text
    assert "unknown=1" in caplog.text


def test_reason_code_allowlist_and_known_record_uid_filtering(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    canary = "syntheticsecretvalue123"  # pragma: allowlist secret
    assert set(_USS_ALLOWED_REASON_CODES.keys()) == {"gateway_kdnrm_uss_invalid_property_file_json"}

    payload = {
        "skipped_records": [
            {
                "record_uid": "KNOWN_UID_1",
                "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
            },
            {
                "record_uid": canary,
                "reason_code": canary,
            },
            {
                "record_uid": "UNVERIFIED_UID_2",
                "reason_code": canary,
            },
            {
                "record_uid": "bad uid with spaces",
                "reason_code": canary,
            },
        ]
    }
    rows = extract_skipped_records(payload, known_record_uids={"KNOWN_UID_1"})
    assert rows == [
        {
            "record_uid": "KNOWN_UID_1",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        },
        {"record_uid": "unverified", "reason_code": "unknown"},
        {"record_uid": "unverified", "reason_code": "unknown"},
        {"record_uid": "unverified", "reason_code": "unknown"},
    ]
    assert canary not in json.dumps(rows)
    assert format_skipped_record(
        payload["skipped_records"][1],
        known_record_uids={"KNOWN_UID_1"},
    ) == ("unverified [unknown]")
    assert (
        format_skipped_reason_summary(rows)
        == "gateway_kdnrm_uss_invalid_property_file_json=1, unknown=3"
    )

    # All-rejected entries still preserve accurate skipped_count on apply run.
    net_uid = "PAM_AWS_PROD_CCCCCCCCC"
    params = types.SimpleNamespace(
        record_cache={net_uid: {"record_uid": net_uid}},
        record_owner_cache={net_uid: types.SimpleNamespace(owner=True)},
    )
    provider = _make_provider(monkeypatch, params)

    class FakeAdd:
        def execute(self, _params: Any, **_kwargs: Any) -> None:
            return None

    class FakeRun:
        def execute(self, _params: Any, **_kwargs: Any) -> dict[str, Any]:
            return {
                "skipped_records": [
                    {"record_uid": canary, "reason_code": canary},
                    {"record_uid": "OTHER_UNVERIFIED_UID", "reason_code": canary},
                ]
            }

    _install_uss_module(
        monkeypatch,
        PAMUniversalSyncConfigAddCommand=FakeAdd,
        PAMUniversalSyncRunCommand=FakeRun,
    )
    change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="aws-prod",
        resource_type="secrets_sync_config",
        title="pam.aws.prod",
        after={"network_uid_ref": net_uid, "enabled": True, "run_after_apply": True},
    )
    plan = Plan(manifest_name="uss-test", changes=[change], order=["aws-prod"])

    with caplog.at_level("WARNING"):
        outcomes = provider.apply_secrets_sync_plan(plan)

    run_details = outcomes[1].details
    assert run_details["skipped_count"] == 2
    assert run_details["skipped_records"] == [
        {"record_uid": "unverified", "reason_code": "unknown"},
        {"record_uid": "unverified", "reason_code": "unknown"},
    ]
    assert run_details["warnings"] == ["unverified [unknown]", "unverified [unknown]"]
    assert canary not in json.dumps(run_details)
    assert canary not in caplog.text
    assert "OTHER_UNVERIFIED_UID" not in caplog.text
    assert net_uid not in caplog.text
    assert "skipped 2 record(s)" in caplog.text
    assert "unknown=2" in caplog.text

    # Same allowlist + count preservation in discover_secrets_sync.
    caplog.clear()

    class FakeList:
        def execute(self, _params: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            return [
                {
                    "record_uid": net_uid,
                    "enabled": True,
                    "folders": [
                        {
                            "folder_uid": "F1",
                            "data": json.dumps(
                                {
                                    "skipped_records": [
                                        {"record_uid": canary, "reason_code": canary},
                                        {
                                            "record_uid": "OTHER_UNVERIFIED_UID",
                                            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
                                        },
                                    ]
                                }
                            ),
                        }
                    ],
                }
            ]

    _install_uss_module(monkeypatch, PAMUniversalSyncConfigListCommand=FakeList)
    manifest = load_secrets_sync_manifest(
        {
            "schema": "keeper-secrets-sync.v1",
            "sync_configs": [
                {
                    "uid_ref": "aws-prod",
                    "network_uid_ref": net_uid,
                    "enabled": True,
                }
            ],
        }
    )
    with caplog.at_level("WARNING"):
        live = provider.discover_secrets_sync(manifest)

    discovered_row = live[net_uid]
    assert discovered_row["skipped_count"] == 2
    assert discovered_row["skipped_records"] == [
        {"record_uid": "unverified", "reason_code": "unknown"},
        {
            "record_uid": "unverified",
            "reason_code": "gateway_kdnrm_uss_invalid_property_file_json",
        },
    ]
    assert canary not in json.dumps(discovered_row)
    assert canary not in caplog.text
    assert "OTHER_UNVERIFIED_UID" not in caplog.text
    assert net_uid not in caplog.text
    assert "2 skipped record(s)" in caplog.text
    assert "gateway_kdnrm_uss_invalid_property_file_json=1, unknown=1" in caplog.text
