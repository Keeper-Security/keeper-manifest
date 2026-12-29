"""Offline holdout tests for canonical field identity and reserved system markers."""

from __future__ import annotations

import json
import types
from typing import Any

import pytest

from keeper_manifest.core import (
    compute_vault_diff,
    load_vault_manifest,
)
from keeper_manifest.core._diff_fields import _field_diff_vault_login
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.field_names import (
    canonical_collision_key,
    extract_field_label,
    field_name_matches,
    has_disallowed_field_label_char,
    norm_field_name,
)
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import (
    MARKER_FIELD_LABEL,
    OWNERSHIP_MARKER_LABELS,
    RESERVED_SYSTEM_FIELD_LABELS,
    encode_marker,
    is_ownership_marker_label,
    is_primary_marker_label,
    is_reserved_system_label,
    serialize_marker,
)
from keeper_manifest.providers._gateway._contract_base import _fields_match_expected
from keeper_manifest.providers._gateway._contracts_vault import (
    VaultRecordCreateIntent,
    VaultRecordUpdateIntent,
)
from keeper_manifest.providers.commander_cli import CommanderCliProvider

# Shared cross-language parity vector table:
# (raw_input, expected_collision_key, expected_is_reserved)
CROSS_LANGUAGE_PARITY_VECTORS: tuple[tuple[str, str, bool], ...] = (
    ("$secret:privatePEMKey", "secretprivatepemkey", False),
    ("API-Key", "apikey", False),
    ("api key", "apikey", False),
    ("Änderung", "änderung", False),
    ("änderung", "änderung", False),
    ("Пароль", "пароль", False),
    ("пароль", "пароль", False),
    ("秘密", "秘密", False),
    ("机密", "机密", False),
    ("---", "", False),
    ("   ", "", False),
    ("foo\u200bbar", "", False),
    ("keeper_declarative_manager", "keeperdeclarativemanager", True),
    ("$text:keeper_declarative_manager", "textkeeperdeclarativemanager", True),
    ("KEEPER_DECLARATIVE_MANAGER", "keeperdeclarativemanager", True),
    ("_keeper_manifest", "keepermanifest", True),
    ("__keeper_manifest", "keepermanifest", True),
    ("keeper_manifest", "keepermanifest", True),
    ("keeper_declarative_payload", "keeperdeclarativepayload", True),
    ("keeper_manifest_policy", "keepermanifestpolicy", True),
    ("keeper_manifest_email", "keepermanifestemail", True),
    ("__email_config__", "emailconfig", True),
    ("km_policy_payload", "kmpolicypayload", True),
    ("__km_mcp_agent_uid", "kmmcpagentuid", True),
    ("keeper_manifest_sha256", "keepermanifestsha256", True),
    ("user_label", "userlabel", False),
)


def _vault_doc(
    *,
    fields: list[dict[str, Any]] | None = None,
    custom: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "uid_ref": "vault.login.alpha",
        "type": "login",
        "title": "Alpha",
        "fields": fields if fields is not None else [],
    }
    if custom is not None:
        rec["custom"] = custom
    return {"schema": "keeper-vault.v1", "records": [rec]}


def _marker_entry(uid_ref: str = "vault.login.alpha", manifest: str = "demo") -> dict[str, Any]:
    marker = encode_marker(uid_ref=uid_ref, manifest=manifest, resource_type="login")
    return {"type": "text", "label": MARKER_FIELD_LABEL, "value": [serialize_marker(marker)]}


def test_reserved_system_label_union_exact_12() -> None:
    expected = frozenset(
        {
            "keeper_declarative_manager",
            "_keeper_manifest",
            "__keeper_manifest",
            "keeper_manifest",
            "_keeper_manifest_owner",
            "keeper_declarative_payload",
            "keeper_manifest_policy",
            "keeper_manifest_email",
            "__email_config__",
            "km_policy_payload",
            "__km_mcp_agent_uid",
            "keeper_manifest_sha256",
        }
    )
    assert RESERVED_SYSTEM_FIELD_LABELS == expected
    assert len(RESERVED_SYSTEM_FIELD_LABELS) == 12
    for non_str in (None, 42, [], {}):
        assert is_reserved_system_label(non_str) is False


@pytest.mark.parametrize(
    ("raw", "expected_key", "expected_reserved"),
    CROSS_LANGUAGE_PARITY_VECTORS,
)
def test_cross_language_parity_vectors(
    raw: str, expected_key: str, expected_reserved: bool
) -> None:
    assert canonical_collision_key(raw) == expected_key
    assert is_reserved_system_label(raw) is expected_reserved


def test_unicode_norm_field_name_and_matching_safety() -> None:
    assert norm_field_name("$secret:privatePEMKey") == "privatepemkey"
    assert norm_field_name("$oneTimeCode:") == "onetimecode"
    assert norm_field_name("API-Key") == "apikey"
    assert norm_field_name("api key") == "apikey"
    assert norm_field_name("秘密") == "秘密"
    assert norm_field_name("机密") == "机密"
    assert norm_field_name("Пароль") == "пароль"
    assert norm_field_name("---") == ""
    assert field_name_matches("秘密", "机密") is False
    assert field_name_matches("", "") is False
    assert field_name_matches("---", "...") is False
    assert has_disallowed_field_label_char("ok\u200blabel") is True
    assert has_disallowed_field_label_char("ok\nlabel") is True
    assert has_disallowed_field_label_char("秘密") is False
    assert extract_field_label({"key": "fallback-key"}) == "fallback-key"
    assert extract_field_label({"name": "mid-name", "key": "low-key"}) == "mid-name"
    assert extract_field_label({"label": "top-label", "name": "mid", "key": "low"}) == "top-label"
    assert extract_field_label({"label": "   ", "value": ["x"]}) is None


@pytest.mark.parametrize(
    "label",
    sorted(RESERVED_SYSTEM_FIELD_LABELS)
    + [f"$text:{MARKER_FIELD_LABEL}", "  $secret:_keeper_manifest"],
)
def test_reserved_markers_rejected_at_schema_intent_and_merge(label: str) -> None:
    with pytest.raises(SchemaError, match="reserved"):
        load_vault_manifest(_vault_doc(custom=[{"type": "text", "label": label, "value": ["x"]}]))

    with pytest.raises(SchemaError, match="reserved"):
        load_vault_manifest(_vault_doc(fields=[{"type": "text", "label": label, "value": ["x"]}]))

    with pytest.raises(ValueError, match="reserved"):
        VaultRecordCreateIntent(
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            record_type="login",
            title="T",
            custom_json=json.dumps([{"type": "text", "label": label, "value": ["x"]}]),
        )

    with pytest.raises(ValueError, match="reserved"):
        VaultRecordUpdateIntent(
            target_uid="BBBBBBBBBBBBBBBBBBBBBB",
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            expected_custom_json=json.dumps([{"type": "text", "label": label, "value": ["x"]}]),
        )

    with pytest.raises(ValueError, match="reserved"):
        CommanderCliProvider._vault_merge_custom_for_update(
            [_marker_entry()],
            [{"type": "text", "label": label, "value": ["spoof"]}],
        )


@pytest.mark.parametrize(
    ("label_a", "label_b"),
    [
        ("API Key", "API Key"),
        ("API-Key", "api key"),
        ("Пароль", "пароль"),
    ],
)
def test_duplicate_and_colliding_labels_rejected_pre_plan(label_a: str, label_b: str) -> None:
    with pytest.raises(SchemaError, match="duplicate"):
        load_vault_manifest(
            _vault_doc(
                custom=[
                    {"type": "secret", "label": label_a, "value": ["v1"]},
                    {"type": "secret", "label": label_b, "value": ["v2"]},
                ]
            )
        )

    with pytest.raises(SchemaError, match="duplicate"):
        load_vault_manifest(
            _vault_doc(
                fields=[
                    {"type": "text", "label": label_a, "value": ["v1"]},
                    {"type": "text", "label": label_b, "value": ["v2"]},
                ]
            )
        )

    with pytest.raises(ValueError, match="duplicate|colliding"):
        CommanderCliProvider._vault_merge_custom_for_update(
            [],
            [
                {"type": "secret", "label": label_a, "value": ["v1"]},
                {"type": "secret", "label": label_b, "value": ["v2"]},
            ],
        )

    with pytest.raises(ValueError, match="duplicate|colliding"):
        VaultRecordCreateIntent(
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            record_type="login",
            title="T",
            custom_json=json.dumps(
                [
                    {"type": "secret", "label": label_a, "value": ["v1"]},
                    {"type": "secret", "label": label_b, "value": ["v2"]},
                ]
            ),
        )


@pytest.mark.parametrize("bad_label", ["", "   ", "---", "bad\u200blabel", "bad\x00label"])
def test_empty_punctuation_and_invisible_labels_rejected_fail_closed(bad_label: str) -> None:
    with pytest.raises(SchemaError):
        load_vault_manifest(
            _vault_doc(custom=[{"type": "text", "label": bad_label, "value": ["x"]}])
        )

    with pytest.raises(ValueError):
        CommanderCliProvider._vault_merge_custom_for_update(
            [],
            [{"type": "text", "label": bad_label, "value": ["x"]}],
        )

    with pytest.raises(ValueError):
        VaultRecordCreateIntent(
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            record_type="login",
            title="T",
            custom_json=json.dumps([{"type": "text", "label": bad_label, "value": ["x"]}]),
        )


def test_non_latin_custom_labels_distinct_across_merge_diff_and_update() -> None:
    marker = _marker_entry()
    policy = {"type": "text", "label": "keeper_manifest_policy", "value": ["pol-1"]}
    email_flag = {"type": "text", "label": "__email_config__", "value": ["true"]}

    existing = [
        {"type": "secret", "label": "秘密", "value": ["old-1"]},
        {"type": "secret", "label": "机密", "value": ["keep-2"]},
        {"type": "text", "key": "Пароль", "value": ["old-3"]},
        marker,
        policy,
        email_flag,
    ]
    patch = [
        {"type": "secret", "label": "秘密", "value": ["new-1"]},
        {"type": "text", "key": "пароль", "value": ["new-3"]},
    ]
    merged = CommanderCliProvider._vault_merge_custom_for_update(existing, patch)

    assert {"type": "secret", "label": "秘密", "value": ["new-1"]} in merged
    assert {"type": "secret", "label": "机密", "value": ["keep-2"]} in merged
    assert {"type": "text", "key": "пароль", "value": ["new-3"]} in merged
    # All distinct reserved system markers remain intact and untouched.
    assert marker in merged
    assert policy in merged
    assert email_flag in merged
    assert len(merged) == 6

    # Diff must flag drift when only one of two CJK labels changes.
    manifest = load_vault_manifest(
        _vault_doc(
            custom=[
                {"type": "secret", "label": "秘密", "value": ["new-1"]},
                {"type": "secret", "label": "机密", "value": ["keep-2"]},
            ]
        )
    )
    decoded_marker = encode_marker(
        uid_ref="vault.login.alpha", manifest="demo", resource_type="login"
    )
    live = LiveRecord(
        keeper_uid="uid-cjk",
        title="Alpha",
        resource_type="login",
        payload={
            "type": "login",
            "title": "Alpha",
            "fields": [],
            "custom": [
                {"type": "secret", "label": "秘密", "value": ["old-1"]},
                {"type": "secret", "label": "机密", "value": ["keep-2"]},
                marker,
                policy,
            ],
        },
        marker=decoded_marker,
    )
    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    row = next(c for c in changes if c.uid_ref == "vault.login.alpha")
    assert row.kind is ChangeKind.UPDATE
    assert "custom" in (row.after or {})


def test_flattened_non_latin_login_field_drift_detected() -> None:
    manifest = load_vault_manifest(
        _vault_doc(
            fields=[
                {"type": "text", "label": "秘密", "value": ["new"]},
                {"type": "text", "label": "机密", "value": ["keep"]},
            ]
        )
    )
    marker = encode_marker(uid_ref="vault.login.alpha", manifest="demo", resource_type="login")
    # Commander `get` flattened shape without fields[]
    live = LiveRecord(
        keeper_uid="uid-flat",
        title="Alpha",
        resource_type="login",
        payload={
            "type": "login",
            "title": "Alpha",
            "秘密": "old",
            "机密": "keep",
        },
        marker=marker,
    )
    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    row = next(c for c in changes if c.uid_ref == "vault.login.alpha")
    assert row.kind is ChangeKind.UPDATE
    assert "fields" in (row.after or {})


def test_fields_match_expected_bijective_count_and_key_aware() -> None:
    # Desired field dropped
    assert (
        _fields_match_expected(
            [{"type": "text", "label": "a", "value": ["1"]}],
            [
                {"type": "text", "label": "a", "value": ["1"]},
                {"type": "text", "label": "b", "value": ["2"]},
            ],
            generated_password_allowed=False,
        )
        is False
    )
    # Extra field injected
    assert (
        _fields_match_expected(
            [
                {"type": "text", "label": "a", "value": ["1"]},
                {"type": "text", "label": "evil", "value": ["2"]},
            ],
            [{"type": "text", "label": "a", "value": ["1"]}],
            generated_password_allowed=False,
        )
        is False
    )
    # Duplicate expected matched against single actual must fail (one-to-one)
    assert (
        _fields_match_expected(
            [{"type": "text", "label": "dup", "value": ["1"]}],
            [
                {"type": "text", "label": "dup", "value": ["1"]},
                {"type": "text", "label": "dup", "value": ["1"]},
            ],
            generated_password_allowed=False,
        )
        is False
    )
    # {key, value} row label mismatch must fail
    assert (
        _fields_match_expected(
            [{"key": "other", "value": "same"}],
            [{"key": "expected", "value": "same"}],
            generated_password_allowed=False,
        )
        is False
    )
    assert (
        _fields_match_expected(
            [{"key": "expected", "value": "same"}],
            [{"key": "expected", "value": "same"}],
            generated_password_allowed=False,
        )
        is True
    )
    # Marker altered must fail
    orig = _marker_entry()
    altered = {"type": "text", "label": MARKER_FIELD_LABEL, "value": ["tampered"]}
    assert _fields_match_expected([altered], [orig], generated_password_allowed=False) is False


def test_partial_failure_between_body_update_and_marker_preserves_ownership() -> None:
    """When _write_marker fails after body update, live marker stays intact for rerun."""
    existing_marker = _marker_entry(uid_ref="vault.login.alpha", manifest="demo")
    existing_data = {
        "type": "login",
        "title": "Alpha",
        "fields": [{"type": "login", "label": "Login", "value": ["u1"]}],
        "custom": [
            {"type": "text", "label": "秘密", "value": ["old"]},
            existing_marker,
        ],
    }
    patch = {"custom": [{"type": "text", "label": "秘密", "value": ["new"]}]}

    merged = CommanderCliProvider._vault_patch_login_record_data(existing_data, patch)
    # Simulated partial failure: body write succeeded, subsequent _write_marker raised.
    # Ownership marker must remain preserved in merged record data.
    assert existing_marker in merged["custom"]
    assert {"type": "text", "label": "秘密", "value": ["new"]} in merged["custom"]

    # Rerun sees prior ownership marker intact and produces NOOP for matching desired state.
    manifest = load_vault_manifest(
        _vault_doc(
            fields=[{"type": "login", "label": "Login", "value": ["u1"]}],
            custom=[{"type": "text", "label": "秘密", "value": ["new"]}],
        )
    )
    decoded_marker = encode_marker(
        uid_ref="vault.login.alpha", manifest="demo", resource_type="login"
    )
    live = LiveRecord(
        keeper_uid="uid-pf",
        title="Alpha",
        resource_type="login",
        payload=merged,
        marker=decoded_marker,
    )
    changes = compute_vault_diff(manifest, [live], manifest_name="demo")
    assert [c.kind for c in changes if c.uid_ref == "vault.login.alpha"] == [ChangeKind.NOOP]


def test_merge_rejects_duplicate_live_ownership_markers() -> None:
    m1 = _marker_entry()
    m2 = {"type": "text", "label": f"$text:{MARKER_FIELD_LABEL}", "value": ["{}"]}
    with pytest.raises(ValueError, match="duplicate ownership markers"):
        CommanderCliProvider._vault_merge_custom_for_update([m1, m2], [])


def test_write_markers_batch_rejects_duplicate_live_markers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_handlers import _vault_folders

    uid_a = "AAAAAAAAAAAAAAAAAAAAAA"
    uid_b = "BBBBBBBBBBBBBBBBBBBBBB"

    class _FakeTypedRecord:
        def __init__(self, uid: str, custom: list[Any]) -> None:
            self.record_uid = uid
            self.custom = custom
            self.revision = 1

    class _FakeVault:
        TypedRecord = _FakeTypedRecord

        class KeeperRecord:
            @staticmethod
            def load(_params: Any, uid: str) -> _FakeTypedRecord:
                return _FakeTypedRecord(
                    uid,
                    [
                        types.SimpleNamespace(type="text", label=MARKER_FIELD_LABEL, value=["{}"]),
                        types.SimpleNamespace(
                            type="text", label=f"$text:{MARKER_FIELD_LABEL}", value=["{}"]
                        ),
                    ],
                )

    monkeypatch.setattr(_vault_folders, "commander_module", lambda _name: types.SimpleNamespace())
    monkeypatch.setattr(_vault_folders, "keeper_vault_module", lambda: _FakeVault())
    monkeypatch.setattr(
        _vault_folders,
        "keeper_api_module",
        lambda: types.SimpleNamespace(
            sync_down=lambda _params: None,
            communicate_rest=lambda *_a, **_kw: None,
        ),
    )
    monkeypatch.setattr(
        _vault_folders,
        "keeper_record_management_module",
        lambda: types.SimpleNamespace(get_records_update_request=lambda *_a, **_kw: None),
    )

    class _DummyHandler(_vault_folders._VaultFoldersMixin):
        def _get_keeper_params(self) -> Any:
            return types.SimpleNamespace(enterprise_ec_key=None)

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

        def _assert_vault_record_owner(self, _params: Any, _uid: str) -> None:
            return None

    handler = _DummyHandler()
    marker_a = encode_marker(uid_ref="vault.login.dup1", manifest="demo", resource_type="login")
    marker_b = encode_marker(uid_ref="vault.login.dup2", manifest="demo", resource_type="login")
    with pytest.raises(CapabilityError, match="duplicate ownership markers"):
        handler.write_markers_batch([(uid_a, marker_a), (uid_b, marker_b)])


def test_vault_apply_login_body_update_refuses_dropped_field_or_altered_marker(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_handlers import _vault_records

    marker = _marker_entry(uid_ref="vault.login.alpha", manifest="demo")
    existing = {
        "type": "login",
        "title": "Alpha",
        "fields": [],
        "custom": [{"type": "text", "label": "Env", "value": ["old"]}, marker],
    }
    raw_bytes = json.dumps(existing).encode("utf-8")
    params = types.SimpleNamespace(
        record_cache={
            "AAAAAAAAAAAAAAAAAAAAAA": {
                "data_unencrypted": raw_bytes,
                "revision": 1,
                "version": 3,
            }
        },
        record_owner_cache={"AAAAAAAAAAAAAAAAAAAAAA": types.SimpleNamespace(owner=True)},
    )
    monkeypatch.setattr(_vault_records, "commander_module", lambda _name: types.SimpleNamespace())
    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: types.SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        _vault_records,
        "record_edit_command_class",
        lambda: types.SimpleNamespace,
    )

    class _DummyRecords(_vault_records._VaultRecordsMixin):
        def __init__(self, merged_override: dict[str, Any]) -> None:
            self._merged_override = merged_override

        def _get_keeper_params(self) -> Any:
            return params

        def _get_folder_uid(self) -> str:
            return "FFFFFFFFFFFFFFFFFFFFFF"

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

        def _patch_login_record_data(
            self, _existing: dict[str, Any], _patch: dict[str, Any]
        ) -> dict[str, Any]:
            return self._merged_override

    patch = {"custom": [{"type": "text", "label": "Env", "value": ["new"]}]}

    # Buggy merge drops declared custom field -> refused before dispatch.
    dropped_handler = _DummyRecords(
        {"type": "login", "title": "Alpha", "fields": [], "custom": [marker]}
    )
    with pytest.raises(CapabilityError, match="dropped or altered a declared custom field"):
        dropped_handler.vault_apply_login_body_update("AAAAAAAAAAAAAAAAAAAAAA", patch)

    # Buggy merge alters live reserved marker -> refused before dispatch.
    altered_marker = {"type": "text", "label": MARKER_FIELD_LABEL, "value": ["tampered"]}
    altered_handler = _DummyRecords(
        {
            "type": "login",
            "title": "Alpha",
            "fields": [],
            "custom": [{"type": "text", "label": "Env", "value": ["new"]}, altered_marker],
        }
    )
    with pytest.raises(CapabilityError, match="altered or dropped preserved system markers"):
        altered_handler.vault_apply_login_body_update("AAAAAAAAAAAAAAAAAAAAAA", patch)


def test_vault_apply_login_body_update_preserves_empty_secret_custom_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers._commander_handlers import _vault_records
    from keeper_manifest.providers._commander_mixins.vault import _VaultMixin

    live_secret_val = "synthetic-live-custom-secret"  # pragma: allowlist secret
    marker = _marker_entry(uid_ref="vault.login.beta", manifest="demo")
    existing = {
        "type": "login",
        "title": "Beta",
        "fields": [],
        "custom": [
            {"type": "text", "label": "Env", "value": ["old"]},
            {"type": "text", "name": "api_token", "value": [live_secret_val]},
            {"label": "webhook_secret", "value": live_secret_val},
            marker,
        ],
    }
    raw_bytes = json.dumps(existing).encode("utf-8")
    params = types.SimpleNamespace(
        record_cache={
            "BBBBBBBBBBBBBBBBBBBBBB": {
                "data_unencrypted": raw_bytes,
                "revision": 2,
                "version": 3,
            }
        },
        record_owner_cache={"BBBBBBBBBBBBBBBBBBBBBB": types.SimpleNamespace(owner=True)},
        subfolder_record_cache={"FFFFFFFFFFFFFFFFFFFFFF": {"BBBBBBBBBBBBBBBBBBBBBB"}},
        shared_folder_cache={},
    )
    dispatched: dict[str, Any] = {}

    def _capture_execute(
        authority: Any,
        **_kwargs: Any,
    ) -> None:
        dispatched["intent"] = authority.intent

    monkeypatch.setattr(_vault_records, "commander_module", lambda _name: types.SimpleNamespace())
    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: types.SimpleNamespace(sync_down=lambda _p: None),
    )
    monkeypatch.setattr(
        _vault_records,
        "record_edit_command_class",
        lambda: types.SimpleNamespace,
    )
    monkeypatch.setattr(
        _vault_records,
        "execute_sealed_operation",
        _capture_execute,
    )

    class _DummyRecords(_vault_records._VaultRecordsMixin):
        def _get_keeper_params(self) -> Any:
            return params

        def _get_folder_uid(self) -> str:
            return "FFFFFFFFFFFFFFFFFFFFFF"

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

        def _patch_login_record_data(
            self, cur: dict[str, Any], cur_patch: dict[str, Any]
        ) -> dict[str, Any]:
            return _VaultMixin._vault_patch_login_record_data(cur, cur_patch)

    patch = {
        "custom": [
            {"type": "text", "label": "Env", "value": ["new"]},
            {"type": "text", "name": "api_token", "value": ""},
            {"label": "webhook_secret", "value": ""},
        ]
    }
    _DummyRecords().vault_apply_login_body_update("BBBBBBBBBBBBBBBBBBBBBB", patch)
    intent = dispatched.get("intent")
    assert intent is not None
    expected_custom = json.loads(intent.expected_custom_json)
    assert {"type": "text", "name": "api_token", "value": [live_secret_val]} in expected_custom
    assert {"label": "webhook_secret", "value": live_secret_val} in expected_custom
    assert {"type": "text", "label": "Env", "value": ["new"]} in expected_custom
    assert marker in expected_custom


UNICODE_COLLISION_PAIRS: tuple[tuple[str, str], ...] = (
    ("Maße", "Masse"),
    ("Straße", "STRASSE"),
    ("é", "e\u0301"),
    ("É", "E\u0301"),
    ("Café", "Cafe\u0301"),
    ("ﬁle", "file"),
    ("µs", "μs"),
    ("Όσος", "όσοσ"),
    ("Пароль", "пароль"),
    ("API-Key", "api key"),
    ("X\u1c89", "x\u1c8a"),
    ("X\ua7cb", "x\u0264"),
    ("X\U00010d50", "x\U00010d70"),
    ("\U000105c9", "\U000105d2\u0307"),
    ("\U000105e4", "\U000105da\u0307"),
    ("\U00016d6a", "\U00016d63\U00016d67\U00016d67"),
    ("a\u0323\u0897", "a\u0897\u0323"),
)

UNICODE_DISTINCT_PAIRS: tuple[tuple[str, str], ...] = (
    ("秘密", "机密"),
    ("パスワード", "秘密"),
)

RESERVED_ALIAS_VECTORS: tuple[str, ...] = (
    "keeper declarative manager",
    "keeper-declarative-manager",
    "keeper.declarative.manager",
    "KEEPER:DECLARATIVE:MANAGER",
    "$text:keeper-declarative-manager",
    "$keeper-declarative-manager:foo",
    "keeper\u200b_declarative_manager",
    "keeper manifest",
    "keeper-manifest",
    "email config",
    "email-config",
    "km policy payload",
    "km-mcp-agent-uid",
    "keeper-manifest-sha256",
)


def _all_reserved_aliases() -> list[str]:
    aliases: list[str] = list(RESERVED_ALIAS_VECTORS)
    for label in sorted(RESERVED_SYSTEM_FIELD_LABELS):
        trimmed = label.strip("_")
        aliases.extend(
            [
                label.replace("_", " "),
                label.replace("_", "-"),
                label.replace("_", "."),
                label.replace("_", ":").upper(),
                f"$text:{label}",
                f"$text:{trimmed.replace('_', '-')}",
                f"${trimmed.replace('_', '-')}:extra",
                f"  ${trimmed.replace('_', '.')}:note  ",
                f"{trimmed[:3]}\u200b{trimmed[3:]}",
            ]
        )
    return list(dict.fromkeys(aliases))


@pytest.mark.parametrize(("left", "right"), UNICODE_COLLISION_PAIRS)
def test_unicode_collision_key_parity_collide(left: str, right: str) -> None:
    key_l = canonical_collision_key(left)
    key_r = canonical_collision_key(right)
    assert key_l != ""
    assert key_l == key_r


@pytest.mark.parametrize(("left", "right"), UNICODE_DISTINCT_PAIRS)
def test_unicode_collision_key_parity_distinct(left: str, right: str) -> None:
    key_l = canonical_collision_key(left)
    key_r = canonical_collision_key(right)
    assert key_l != ""
    assert key_r != ""
    assert key_l != key_r


def test_ownership_and_primary_marker_predicates() -> None:
    assert OWNERSHIP_MARKER_LABELS == frozenset(
        {
            "keeper_declarative_manager",
            "_keeper_manifest",
            "__keeper_manifest",
            "keeper_manifest",
        }
    )
    for non_str in (None, 123, [], {}):
        assert is_ownership_marker_label(non_str) is False
        assert is_primary_marker_label(non_str) is False

    for label in RESERVED_SYSTEM_FIELD_LABELS:
        assert is_reserved_system_label(label) is True
        assert is_ownership_marker_label(label) is (label in OWNERSHIP_MARKER_LABELS)
        assert is_primary_marker_label(label) is (label == MARKER_FIELD_LABEL)

    assert is_ownership_marker_label("keeper-manifest") is True
    assert is_primary_marker_label("keeper-manifest") is False
    assert is_ownership_marker_label("$keeper-declarative-manager:foo") is True
    assert is_primary_marker_label("$keeper-declarative-manager:foo") is True
    assert is_ownership_marker_label("keeper\u200b_declarative_manager") is True
    assert is_primary_marker_label("keeper\u200b_declarative_manager") is True
    assert is_ownership_marker_label("keeper_manifest_policy") is False
    assert is_primary_marker_label("keeper_manifest_policy") is False


def test_field_name_matches_implies_reserved_across_alias_corpus() -> None:
    corpus = _all_reserved_aliases() + [
        "$$keeper_declarative_manager",
        "$:keeper_declarative_manager",
        "$keeper_declarative_manager:",
        "$text:  keeper.declarative.manager  ",
        "keeper_declarative_manager\u200d",
        "user_label",
        "API-Key",
        "keeper_manager_note",
    ]
    for candidate in corpus:
        matched_reserved = any(
            field_name_matches(candidate, reserved) for reserved in RESERVED_SYSTEM_FIELD_LABELS
        )
        if matched_reserved:
            assert is_reserved_system_label(candidate), f"missed reserved alias: {candidate!r}"


@pytest.mark.parametrize("alias", _all_reserved_aliases())
def test_reserved_aliases_rejected_at_schema_intents_and_merge(alias: str) -> None:
    with pytest.raises(SchemaError, match="reserved"):
        load_vault_manifest(_vault_doc(custom=[{"type": "text", "label": alias, "value": ["x"]}]))

    with pytest.raises(SchemaError, match="reserved"):
        load_vault_manifest(_vault_doc(fields=[{"type": "text", "label": alias, "value": ["x"]}]))

    with pytest.raises(ValueError, match="reserved"):
        VaultRecordCreateIntent(
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            record_type="login",
            title="T",
            custom_json=json.dumps([{"type": "text", "label": alias, "value": ["x"]}]),
        )

    with pytest.raises(ValueError, match="reserved"):
        VaultRecordUpdateIntent(
            target_uid="BBBBBBBBBBBBBBBBBBBBBB",
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            expected_custom_json=json.dumps([{"type": "text", "label": alias, "value": ["x"]}]),
        )

    with pytest.raises(ValueError, match="reserved"):
        CommanderCliProvider._vault_merge_custom_for_update(
            [_marker_entry()],
            [{"type": "text", "label": alias, "value": ["spoof"]}],
        )


def test_intent_rejects_duplicate_ownership_markers_even_when_reserved_allowed() -> None:
    m1 = _marker_entry()
    m2 = {"type": "text", "label": "_keeper_manifest", "value": ["{}"]}
    with pytest.raises(ValueError, match="duplicate ownership markers"):
        VaultRecordCreateIntent(
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            record_type="login",
            title="T",
            custom_json=json.dumps([m1, m2]),
            allow_reserved_custom_markers=True,
        )
    with pytest.raises(ValueError, match="duplicate ownership markers"):
        VaultRecordUpdateIntent(
            target_uid="BBBBBBBBBBBBBBBBBBBBBB",
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            expected_custom_json=json.dumps([m1, m2]),
            allow_reserved_custom_markers=True,
        )


@pytest.mark.parametrize(
    "alias",
    [
        "keeper-declarative-manager",
        "keeper.declarative.manager",
        "$text:keeper-declarative-manager",
        "$keeper-declarative-manager:foo",
        "keeper\u200b_declarative_manager",
        "email-config",
        "keeper-manifest-sha256",
    ],
)
def test_vault_add_login_record_rejects_alias_marker_before_write(
    monkeypatch: pytest.MonkeyPatch, alias: str
) -> None:
    from keeper_manifest.providers._commander_handlers import _vault_records

    write_called = False

    def _forbid_exec(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal write_called
        write_called = True
        raise AssertionError("execute_sealed_operation must not be called for reserved aliases")

    folder_uid = "FFFFFFFFFFFFFFFFFFFFFF"
    params = types.SimpleNamespace(
        folder_cache={folder_uid: types.SimpleNamespace(type="user_folder")},
        record_cache={},
        record_owner_cache={},
        user="alice@example.com",
    )
    from keeper_manifest.providers._commander_handlers import (
        vault as _vault_mod,
    )

    monkeypatch.setattr(_vault_records, "execute_sealed_operation", _forbid_exec)
    monkeypatch.setattr(
        _vault_mod,
        "record_add_command_class",
        lambda: types.SimpleNamespace,
    )
    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: types.SimpleNamespace(sync_down=lambda _p: None),
    )

    from keeper_manifest.providers._commander_handlers import _sharing_discover

    monkeypatch.setattr(
        _sharing_discover._SharingDiscoverMixin,
        "_sharing_native_folder_owned",
        staticmethod(lambda *_a, **_kw: True),
    )

    class _DummyCreator(_vault_records._VaultRecordsMixin):
        def _get_keeper_params(self) -> Any:
            return params

        def _get_folder_uid(self) -> str:
            return folder_uid

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

    handler = _DummyCreator()
    with pytest.raises(CapabilityError, match="reserved"):
        handler.vault_add_login_record(
            {
                "type": "login",
                "title": "AliasTest",
                "fields": [],
                "custom": [{"type": "text", "label": alias, "value": ["spoof"]}],
            }
        )
    assert write_called is False


@pytest.mark.parametrize(
    "dup_label",
    [
        "keeper-declarative-manager",
        "keeper.declarative.manager",
        "$text:keeper-declarative-manager",
        "$keeper-declarative-manager:foo",
        "keeper\u200b_declarative_manager",
        "_keeper_manifest",
    ],
)
def test_merge_and_transport_reject_canonical_plus_alias_markers(
    monkeypatch: pytest.MonkeyPatch, dup_label: str
) -> None:
    m1 = _marker_entry()
    m2 = {"type": "text", "label": dup_label, "value": ["{}"]}
    with pytest.raises(ValueError, match="duplicate ownership markers"):
        CommanderCliProvider._vault_merge_custom_for_update([m1, m2], [])

    from keeper_manifest.providers import _commander_facade
    from keeper_manifest.providers._gateway import _transport
    from keeper_manifest.providers._write_leases import acquire_write_lease

    uid = "AAAAAAAAAAAAAAAAAAAAAA"

    class _FakeTypedRecord:
        def __init__(self, custom: list[Any]) -> None:
            self.record_uid = uid
            self.custom = custom
            self.revision = 1

    class _FakeVault:
        TypedRecord = _FakeTypedRecord

        class KeeperRecord:
            @staticmethod
            def load(_params: Any, _uid: str) -> _FakeTypedRecord:
                return _FakeTypedRecord(
                    [
                        types.SimpleNamespace(type="text", label=MARKER_FIELD_LABEL, value=["{}"]),
                        types.SimpleNamespace(type="text", label=dup_label, value=["{}"]),
                    ]
                )

    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: _FakeVault())
    monkeypatch.setattr(
        _commander_facade, "keeper_record_management_module", lambda: types.SimpleNamespace()
    )
    from keeper_manifest.providers._gateway.scope import startup_scope_from_params

    params = types.SimpleNamespace(
        user="alice@example.com",
        server="keepersecurity.com",
        enterprise_id=1234,
        record_cache={},
        record_owner_cache={uid: types.SimpleNamespace(owner=True)},
    )
    scope = startup_scope_from_params(params)
    _verified, lease = acquire_write_lease(
        [{"uid": uid, "title": uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action="update",
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type="record",
        observed_revision="1",
        owner_proof=True,
        target_id=uid,
        entity_label="vault record marker",
    )
    intent = VaultRecordUpdateIntent(
        target_uid=uid,
        update_mode="record_object",
        expected_marker_payload='{"manager":"keeper-manifest"}',
        require_typed_record=True,
    )
    contract = types.SimpleNamespace(family="keeper-vault.v1", operation_name="vault_update")
    with pytest.raises(CapabilityError, match="duplicate ownership markers"):
        _transport._dispatch_vault_record_mutate_sdk(
            contract,
            intent,
            scope=scope,
            params=params,
            lease=lease,
            canonical_bytes=None,
            run_cmd=None,
            command_cls=None,
            observed_revision="1",
            uid_ref=uid,
        )


def test_transport_canonicalizes_single_alias_marker_and_diff_converges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.providers import _commander_facade
    from keeper_manifest.providers._gateway import _transport
    from keeper_manifest.providers._write_leases import acquire_write_lease

    uid = "AAAAAAAAAAAAAAAAAAAAAA"
    payload_str = serialize_marker(
        encode_marker(uid_ref="vault.login.alpha", manifest="demo", resource_type="login")
    )

    class _FakeTypedRecord:
        def __init__(self, custom: list[Any]) -> None:
            self.record_uid = uid
            self.custom = custom
            self.revision = 1

    rec = _FakeTypedRecord(
        [
            types.SimpleNamespace(type="text", label="Env", value=["prod"]),
            types.SimpleNamespace(
                type="text", label="$text:keeper-declarative-manager", value=["{}"]
            ),
        ]
    )

    class _FakeVault:
        TypedRecord = _FakeTypedRecord

        class KeeperRecord:
            @staticmethod
            def load(_params: Any, _uid: str) -> _FakeTypedRecord:
                return rec

    captured_record: list[Any] = []

    def _fake_update_vault_record(**kwargs: Any) -> str:
        captured_record.append(kwargs["record"])
        return "ok"

    monkeypatch.setattr(_commander_facade, "keeper_vault_module", lambda: _FakeVault())
    monkeypatch.setattr(
        _commander_facade, "keeper_record_management_module", lambda: types.SimpleNamespace()
    )
    monkeypatch.setattr(_transport, "update_vault_record", _fake_update_vault_record)

    from keeper_manifest.providers._gateway.scope import startup_scope_from_params

    params = types.SimpleNamespace(
        user="alice@example.com",
        server="keepersecurity.com",
        enterprise_id=1234,
        record_cache={},
        record_owner_cache={uid: types.SimpleNamespace(owner=True)},
    )
    scope = startup_scope_from_params(params)
    _verified, lease = acquire_write_lease(
        [{"uid": uid, "title": uid}],
        id_key=lambda item: str(item["uid"]),
        name_key=lambda item: str(item["title"]),
        action="update",
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        resource_type="record",
        observed_revision="1",
        owner_proof=True,
        target_id=uid,
        entity_label="vault record marker",
    )
    intent = VaultRecordUpdateIntent(
        target_uid=uid,
        update_mode="record_object",
        expected_marker_payload=payload_str,
        require_typed_record=True,
    )
    contract = types.SimpleNamespace(family="keeper-vault.v1", operation_name="vault_update")
    result = _transport._dispatch_vault_record_mutate_sdk(
        contract,
        intent,
        scope=scope,
        params=params,
        lease=lease,
        canonical_bytes=None,
        run_cmd=None,
        command_cls=None,
        observed_revision="1",
        uid_ref=uid,
    )
    assert result == "ok"
    assert len(captured_record) == 1
    written_custom = captured_record[0].custom
    ownership_fields = [f for f in written_custom if is_ownership_marker_label(f.label)]
    assert len(ownership_fields) == 1
    assert ownership_fields[0].label == MARKER_FIELD_LABEL
    assert ownership_fields[0].type == "text"
    assert ownership_fields[0].value == [payload_str]

    live_payload = {
        "type": "login",
        "title": "Alpha",
        "fields": [],
        "custom": [{"type": f.type, "label": f.label, "value": f.value} for f in written_custom],
    }
    desired_payload = {
        "type": "login",
        "title": "Alpha",
        "fields": [],
        "custom": [{"type": "text", "label": "Env", "value": ["prod"]}],
    }
    assert _field_diff_vault_login(live_payload, desired_payload) == []

    # Even if a live record still holds an alias marker label, diff ignores it cleanly.
    live_alias_payload = {
        "type": "login",
        "title": "Alpha",
        "fields": [],
        "custom": [
            {"type": "text", "label": "Env", "value": ["prod"]},
            {"type": "text", "label": "keeper\u200b_declarative_manager", "value": [payload_str]},
        ],
    }
    assert _field_diff_vault_login(live_alias_payload, desired_payload) == []


@pytest.mark.parametrize(
    "bad_label",
    [
        "API\u00adKey",
        "API\u061cKey",
        "API\u180eKey",
        "API\u200bKey",
        "API\u0378Key",
        "API\ue000Key",
        "API\u0007Key",
    ],
)
def test_unicode17_disallowed_category_labels_rejected(bad_label: str) -> None:
    from keeper_manifest.core.field_names import strict_field_name_matches

    assert has_disallowed_field_label_char(bad_label) is True
    assert canonical_collision_key(bad_label) == ""
    assert strict_field_name_matches(bad_label, bad_label) is False
    with pytest.raises(SchemaError):
        load_vault_manifest(
            _vault_doc(custom=[{"type": "text", "label": bad_label, "value": ["x"]}])
        )
    with pytest.raises(ValueError):
        VaultRecordCreateIntent(
            folder_uid="AAAAAAAAAAAAAAAAAAAAAA",
            record_type="login",
            title="T",
            custom_json=json.dumps([{"type": "text", "label": bad_label, "value": ["x"]}]),
        )


def test_unicode17_policy_constant_and_nfc_combining_sequences() -> None:
    from keeper_manifest.core._unicode17 import (
        UNICODE_POLICY_VERSION,
        _nfc_uax15_17,
        casefold_17,
        is_alnum_17,
        is_disallowed_category_17,
        nfc_17,
    )
    from keeper_manifest.core.field_names import strict_field_name_matches

    assert UNICODE_POLICY_VERSION == "17.0.0"

    # Case folding pairs added in Unicode 16.0 / 17.0.
    for left, right in (
        ("X\u1c89", "x\u1c8a"),
        ("X\ua7cb", "x\u0264"),
        ("X\U00010d50", "x\U00010d70"),
    ):
        assert casefold_17(left) == casefold_17(right)
        assert strict_field_name_matches(left, right) is True
        assert is_alnum_17(left[1]) is True
        assert is_disallowed_category_17(left[1]) is False

    # Combining sequences involving Unicode 15.1-17.0 marks and canonical decompositions.
    sequences = (
        ("\U000105d2\u0307", "\U000105c9"),
        ("\U000105da\u0307", "\U000105e4"),
        ("\U000105d2\u0323\u0307", "\U000105c9\u0323"),
        ("\U000105d2\u0307\u0323", "\U000105c9\u0323"),
        ("\U000105d2\u0301\u0307", "\U000105d2\u0301\u0307"),
        ("\U00011382\U000113c9", "\U00011383"),
        ("\U000113c2\U000113c9", "\U000113c8"),
        ("\U0001611e\U0001611e\U0001611f", "\U00016126"),
        ("\U0001611e\U00016129\U0001611f", "\U00016127"),
        ("\U00016d63\U00016d67\U00016d67", "\U00016d6a"),
        ("a\u0323\u0897", "\u1ea1\u0897"),
        ("a\u0897\u0323", "\u1ea1\u0897"),
        ("a\u1add\u1acf", "a\u1add\u1acf"),
        ("a\u1acf\u1add", "a\u1add\u1acf"),
        ("e\u0301", "\u00e9"),
        ("\u1100\u1161\u11a8", "\uac01"),
    )
    for raw, expected in sequences:
        assert nfc_17(raw) == expected, (raw, nfc_17(raw), expected)
        assert _nfc_uax15_17(raw) == expected, (raw, _nfc_uax15_17(raw), expected)
        assert nfc_17(expected) == expected

    # Gurung Khema vowel sign O (Mn) composes via NFC under strict label equality
    # while canonical_collision_key strips non-alphanumeric marks.
    assert strict_field_name_matches("\U00016126", "\U0001611e\U0001611e\U0001611f") is True
    assert canonical_collision_key("\U00016126") == ""

    # Unassigned code point (Cn) and disallowed format/control/private chars.
    for ch in ("\u00ad", "\u061c", "\u180e", "\u200b", "\u0378", "\ue000", "\u0007"):
        assert is_disallowed_category_17(ch) is True
        assert is_alnum_17(ch) is False


@pytest.mark.parametrize(
    ("existing_custom", "patch_custom", "expected_custom"),
    [
        (
            [{"label": "api_token", "value": "SYNTH_LIVE_TYPELESS_1"}],
            [{"type": "text", "label": "api_token", "value": []}],
            [{"type": "text", "label": "api_token", "value": ["SYNTH_LIVE_TYPELESS_1"]}],
        ),
        (
            [{"type": "text", "label": "api_token", "value": ["SYNTH_LIVE_TYPED_2"]}],
            [{"label": "api_token", "value": ""}],
            [{"type": "text", "label": "api_token", "value": ["SYNTH_LIVE_TYPED_2"]}],
        ),
        (
            [
                {"type": "text", "label": "api_token", "value": ["SYNTH_LIVE_TYPED_3"]},
                {"type": "text", "label": "note", "value": ["old"]},
            ],
            [
                {"label": "api_token", "value": ""},
                {"type": "text", "label": "note", "value": ["new"]},
            ],
            [
                {"type": "text", "label": "api_token", "value": ["SYNTH_LIVE_TYPED_3"]},
                {"type": "text", "label": "note", "value": ["new"]},
            ],
        ),
    ],
)
def test_vault_apply_login_body_update_preserves_custom_secret_cross_shape(
    monkeypatch: pytest.MonkeyPatch,
    existing_custom: list[dict[str, Any]],
    patch_custom: list[dict[str, Any]],
    expected_custom: list[dict[str, Any]],
) -> None:
    from keeper_manifest.providers._commander_handlers import _vault_records

    uid = "AAAAAAAAAAAAAAAAAAAAAA"
    existing_data = {"type": "login", "title": "Alpha", "fields": [], "custom": existing_custom}
    params = types.SimpleNamespace(
        user="alice@example.com",
        server="keepersecurity.com",
        enterprise_id=1234,
        record_cache={
            uid: {
                "version": 3,
                "revision": 7,
                "data_unencrypted": json.dumps(existing_data).encode("utf-8"),
            }
        },
        record_owner_cache={uid: types.SimpleNamespace(owner=True)},
    )

    class _Handler(_vault_records._VaultRecordsMixin):
        def _get_keeper_params(self) -> Any:
            return params

        def _assert_vault_record_owner(self, _p: Any, _u: str) -> None:
            return None

        def _get_folder_uid(self) -> str | None:
            return None

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

        def _patch_login_record_data(
            self, existing: dict[str, Any], patch: dict[str, Any]
        ) -> dict[str, Any]:
            return CommanderCliProvider._vault_patch_login_record_data(existing, patch)

    fake_api = types.SimpleNamespace(sync_down=lambda _p: None)
    monkeypatch.setattr(_vault_records, "commander_module", lambda _name: object())
    monkeypatch.setattr(_vault_records, "keeper_api_module", lambda: fake_api)
    monkeypatch.setattr(_vault_records, "record_edit_command_class", lambda: object)

    captured: list[Any] = []

    def _capture_execute(authority: Any, **_kw: Any) -> None:
        captured.append(authority)

    monkeypatch.setattr(_vault_records, "execute_sealed_operation", _capture_execute)

    _Handler().vault_apply_login_body_update(uid, {"custom": patch_custom})

    import hashlib

    if expected_custom == existing_custom:
        # Preserving the full live typed entry leaves zero drift, so no write is issued.
        assert captured == []
        return

    assert len(captured) == 1
    assert json.loads(captured[0].intent.expected_custom_json) == expected_custom
    expected_merged = {**existing_data, "custom": expected_custom}
    expected_sha = hashlib.sha256(
        json.dumps(expected_merged, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert captured[0].intent.expected_data_sha256 == expected_sha


def test_v3_typeless_custom_secret_and_normalize_field_list_roundtrip() -> None:
    """Preserve typed live schema on typeless secret patch and keep key/name on readback."""
    from keeper_manifest.core._diff_fields import _vault_keep_live_custom_secrets
    from keeper_manifest.providers._gateway._contracts_vault import _normalize_record_field_list

    live_typed = [{"type": "text", "label": "api_token", "value": ["SYNTH_SECRET_V3"]}]
    desired_typeless_key = [{"key": "api_token", "value": ""}]
    assert _vault_keep_live_custom_secrets(desired_typeless_key, live_typed) == live_typed

    raw_custom = [
        {"key": "api_key", "value": "SYNTH_KEY_VAL"},
        {"name": "api_name", "value": "SYNTH_NAME_VAL"},
        {"type": "text", "label": "api_token", "value": ["SYNTH_SECRET_V3"]},
    ]
    normalized = _normalize_record_field_list(raw_custom)
    assert normalized is not None
    assert _fields_match_expected(
        normalized,
        [
            {"type": None, "key": "api_key", "value": "SYNTH_KEY_VAL"},
            {"type": None, "name": "api_name", "value": "SYNTH_NAME_VAL"},
            {"type": "text", "label": "api_token", "value": ["SYNTH_SECRET_V3"]},
        ],
        generated_password_allowed=False,
    )
