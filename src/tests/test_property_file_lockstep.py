"""Lockstep tests for declarative propertyFile keyValuePairs variable groups (KC-1599)."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jsonschema
import pytest

from keeper_manifest.cli.plan_output import _plan_to_dict
from keeper_manifest.cli.renderer import RichRenderer
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.domains.vault.vault_diff import compute_vault_diff
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import MARKER_FIELD_LABEL, encode_marker
from keeper_manifest.core.planner import PreparedPlan, build_plan
from keeper_manifest.core.vault_models import (
    PROPERTY_VALUE_REDACTED,
    PROPERTY_VALUE_REDACTED_CHANGED,
    PROPERTY_VALUE_REDACTED_SET,
    load_vault_manifest,
    parse_property_groups_from_record_item,
    reconcile_property_group_ids,
    resolve_property_groups_secret_refs,
)
from keeper_manifest.providers._commander_handlers.vault import VaultHandler

_SCHEMA_PATH = (
    Path(__file__).resolve().parents[2]
    / "src/keeper_manifest/core/schemas/keeper-vault/keeper-vault.v1.schema.json"
)
_UID_REC = "AbCdEfGhIjKlMnOpQrStUv"
_UID_FOLDER = "FolderUid0123456789abc"
_CANARY_OLD = "CANARY_OLD_SECRET_VALUE_9911"
_CANARY_NEW = "CANARY_NEW_SECRET_VALUE_8822"
_CANARY_KEEP = "CANARY_KEEP_SECRET_VALUE_7733"
_MANIFEST_NAME = "propfile-lockstep"


def _schema() -> dict[str, Any]:
    return json.loads(_SCHEMA_PATH.read_text(encoding="utf-8"))


def _marker(uid_ref: str) -> dict[str, Any]:
    return encode_marker(
        uid_ref=uid_ref,
        manifest=_MANIFEST_NAME,
        resource_type="propertyFile",
        last_applied_at="2026-12-29T00:00:00Z",
    )


def _make_handler(
    *,
    run_cmd: Any,
    params: Any,
    manifest_source: dict[str, Any],
    folder_uid: str = _UID_FOLDER,
) -> VaultHandler:
    return VaultHandler(
        run_cmd=run_cmd,
        get_keeper_params=lambda: params,
        with_keeper_session_refresh=lambda fn: fn(),
        get_folder_uid=lambda: folder_uid,
        set_folder_uid=lambda _v: None,
        get_manifest_name=lambda: _MANIFEST_NAME,
        get_manifest_source=lambda: manifest_source,
        get_last_resolved_users_folder_uid=lambda: None,
        maybe_resolve_project_resources_folder=lambda _p: None,
        revoke_folder_grantee=lambda **_kw: None,
        share_folder_to_grantee=lambda **_kw: None,
        discover=lambda: [],
        ensure_operator_project_folder=lambda **_kw: folder_uid,
        resolve_folder_uid_by_path=lambda _p: folder_uid,
        ensure_folder_exists=lambda _p: None,
        write_marker=lambda _u, _m: True,
        delete_folder=lambda **_kw: None,
        vault_add_login_record=lambda _a: _UID_REC,
        vault_apply_login_body_update=lambda _u, _p: None,
        vault_add_shared_folder=lambda _a: _UID_FOLDER,
        vault_apply_shared_folder_membership_update=lambda *_a, **_kw: {},
        vault_apply_shared_folder_permissions_update=lambda *_a, **_kw: False,
        vault_apply_keeper_fill_create=lambda _a: _UID_REC,
        vault_apply_keeper_fill_update=lambda _u, _p: None,
        vault_apply_record_type_reject=lambda: None,
        vault_guard_shared_folder_membership_removals=lambda _p: None,
        vault_shared_folder_create_parent=lambda _p: "",
        patch_login_record_data=lambda existing, patch: {**existing, **patch},
        shared_folder_permissions=lambda _p: (False, False),
        shared_folder_role_permissions=lambda _r: (False, False),
        shared_folder_members_by_email=lambda _m: {},
        shared_folder_removed_member_count=lambda _b, _a: 0,
        folder_parent_path=lambda _p: None,
        ensure_keepercommander_version_for_apply=lambda: None,
        detect_unsupported_capabilities=lambda *_a, **_kw: [],
        utc_timestamp=lambda: "2026-12-29T00:00:00Z",
        rotation_apply_is_enabled=lambda: False,
    )


class TestPropertyFileSchemaAndModels:
    def test_valid_property_file_with_groups_and_refs(self) -> None:
        doc = {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "keeper-vault:records:env.prod",
                    "type": "propertyFile",
                    "title": "Prod Env",
                    "property_groups": [
                        {
                            "id": "grp-prod-1",
                            "name": "prod",
                            "pairs": [
                                {
                                    "key": "API_KEY",
                                    "value": "env:PROD_API_KEY",
                                    "notes": "from env",
                                },
                                {"key": "DB_PASS", "value": "ksm:RecUid12345678901234:password"},
                                {"key": "PADDED", "value": " keep spaces ", "notes": " keep note "},
                            ],
                        },
                        {"id": None, "name": "extra", "pairs": []},
                    ],
                }
            ],
        }
        jsonschema.validate(instance=doc, schema=_schema())
        manifest = load_vault_manifest(doc)
        assert len(manifest.records) == 1
        rec = manifest.records[0]
        assert rec.property_groups is not None
        assert len(rec.property_groups) == 2
        assert rec.property_groups[0].pairs[2].value == " keep spaces "
        assert rec.property_groups[0].pairs[2].notes == " keep note "

    @pytest.mark.parametrize("bad_type", ["login", "generalNote", "customWidget"])
    def test_property_groups_rejected_on_non_property_file_type(self, bad_type: str) -> None:
        doc = {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "keeper-vault:records:bad",
                    "type": bad_type,
                    "title": "Not a property file",
                    "property_groups": [{"name": "default", "pairs": []}],
                }
            ],
        }
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance=doc, schema=_schema())
        with pytest.raises(SchemaError):
            load_vault_manifest(doc)

    def test_duplicate_group_id_rejected(self) -> None:
        doc = {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "keeper-vault:records:dup",
                    "type": "propertyFile",
                    "title": "Dup IDs",
                    "property_groups": [
                        {"id": "dup-id", "name": "a", "pairs": []},
                        {"id": "dup-id", "name": "b", "pairs": []},
                    ],
                }
            ],
        }
        with pytest.raises(SchemaError, match="duplicate group id"):
            load_vault_manifest(doc)

    @pytest.mark.parametrize("bad_id", ["", "has#hash"])
    def test_invalid_group_id_rejected(self, bad_id: str) -> None:
        doc = {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "keeper-vault:records:badid",
                    "type": "propertyFile",
                    "title": "Bad ID",
                    "property_groups": [{"id": bad_id, "name": "a", "pairs": []}],
                }
            ],
        }
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(instance=doc, schema=_schema())
        with pytest.raises(SchemaError):
            load_vault_manifest(doc)

    def test_empty_property_groups_retains_one_empty_group(self) -> None:
        doc = {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "keeper-vault:records:empty",
                    "type": "propertyFile",
                    "title": "Empty",
                    "property_groups": [],
                }
            ],
        }
        jsonschema.validate(instance=doc, schema=_schema())
        manifest = load_vault_manifest(doc)
        assert manifest.records[0].property_groups is not None
        assert len(manifest.records[0].property_groups) == 1
        assert manifest.records[0].property_groups[0].name == ""
        assert manifest.records[0].property_groups[0].pairs == []

    def test_secret_ref_resolution_env_and_ksm(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PF_TEST_TOKEN", "env-secret-123")
        seen_refs: list[Any] = []

        class _FakeResolver:
            def resolve(self, ref: Any) -> str:
                seen_refs.append(ref)
                if getattr(ref, "var_name", None) == "PF_TEST_TOKEN":
                    return "env-secret-123"
                return "ksm-secret-456"

        groups, secrets = resolve_property_groups_secret_refs(
            [
                {
                    "id": "g1",
                    "name": "app",
                    "pairs": [
                        {"key": "ENV_TOK", "value": "env:PF_TEST_TOKEN", "notes": ""},
                        {
                            "key": "KSM_TOK",
                            "value": "ksm:RecUid12345678901234:secret:tok",
                            "notes": "",
                        },
                        {"key": "LIT", "value": "plain-literal", "notes": ""},
                    ],
                }
            ],
            resolver=_FakeResolver(),
        )
        assert [p["value"] for p in groups[0]["pairs"]] == [
            "env-secret-123",
            "ksm-secret-456",
            "plain-literal",
        ]
        assert {"env-secret-123", "ksm-secret-456", "plain-literal"} <= secrets
        assert seen_refs[1].uid == "RecUid12345678901234"
        assert seen_refs[1].field_type == "secret"
        assert seen_refs[1].label == "tok"

    def test_secret_ref_rejects_empty_and_redacted(self) -> None:
        with pytest.raises(CapabilityError, match="empty env:"):
            resolve_property_groups_secret_refs(
                [{"name": "a", "pairs": [{"key": "K", "value": "env:", "notes": ""}]}]
            )
        with pytest.raises(CapabilityError, match="empty ksm:"):
            resolve_property_groups_secret_refs(
                [{"name": "a", "pairs": [{"key": "K", "value": "ksm:", "notes": ""}]}]
            )
        with pytest.raises(CapabilityError, match="redacted sentinel"):
            resolve_property_groups_secret_refs(
                [
                    {
                        "name": "a",
                        "pairs": [{"key": "K", "value": PROPERTY_VALUE_REDACTED, "notes": ""}],
                    }
                ]
            )


class TestDiscoveryParsing:
    def test_parse_vault_18_7_key_value_pairs_drops_malformed_and_dupes(self) -> None:
        item = {
            "type": "propertyFile",
            "fields": [
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "g1",
                            "name": "prod",
                            "pairs": [
                                {"key": "A", "value": _CANARY_OLD, "notes": "n1"},
                                {"not_a_key": "skip"},
                            ],
                        },
                        {"id": "g1", "name": "dup-id", "pairs": []},
                        {"name": "missing-id", "pairs": []},
                        {"id": "g2", "name": "", "pairs": []},
                    ],
                }
            ],
        }
        parsed = parse_property_groups_from_record_item(item)
        assert parsed == [
            {
                "id": "g1",
                "name": "prod",
                "pairs": [{"key": "A", "value": _CANARY_OLD, "notes": "n1"}],
            },
            {"id": "g2", "name": "", "pairs": []},
        ]

    def test_discover_marker_records_parses_property_groups_and_strips_raw_field(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import keeper_manifest.providers._commander_handlers._vault_records as vr_mod

        monkeypatch.setattr(
            vr_mod,
            "keeper_api_module",
            lambda: SimpleNamespace(sync_down=lambda _p: None),
        )
        commands: list[list[str]] = []
        item = {
            "record_uid": _UID_REC,
            "type": "propertyFile",
            "title": "Prod Env",
            "fields": [
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "mount-id-1",
                            "name": "prod",
                            "pairs": [{"key": "SECRET", "value": _CANARY_OLD, "notes": ""}],
                        }
                    ],
                },
                {"type": "text", "label": "env", "value": ["prod"]},
            ],
            "custom": [
                {
                    "type": "text",
                    "label": MARKER_FIELD_LABEL,
                    "value": [json.dumps(_marker("pf.1"))],
                }
            ],
        }

        def fake_run_cmd(argv: list[str]) -> str:
            commands.append(list(argv))
            if argv[:1] == ["ls"]:
                return json.dumps([{"type": "record", "uid": _UID_REC, "title": "Prod Env"}])
            if argv[:1] == ["get"]:
                return json.dumps(item)
            raise AssertionError(f"unexpected command: {argv}")

        params = SimpleNamespace(
            sync_down_token=None,
            record_cache={_UID_REC: {"revision": 42}},
            record_owner_cache={_UID_REC: SimpleNamespace(owner=True)},
        )
        handler = _make_handler(run_cmd=fake_run_cmd, params=params, manifest_source={})
        discovered = handler.discover_marker_records()
        assert len(discovered) == 1
        rec = discovered[0]
        assert rec.owned is True
        assert rec.revision == 42
        assert rec.payload["property_groups"] == [
            {
                "id": "mount-id-1",
                "name": "prod",
                "pairs": [{"key": "SECRET", "value": _CANARY_OLD, "notes": ""}],
            }
        ]
        assert all(f.get("type") != "keyValuePairs" for f in rec.payload.get("fields", []))
        assert all("property-file" not in cmd for cmd in commands)
        assert all("--output" not in cmd for cmd in commands)


class TestRedactedPlanDiff:
    def _manifest(self, pairs: list[dict[str, str]], *, group_id: str | None = None) -> Any:
        return load_vault_manifest(
            {
                "schema": "keeper-vault.v1",
                "records": [
                    {
                        "uid_ref": "pf.1",
                        "type": "propertyFile",
                        "title": "Prod Env",
                        "property_groups": [{"id": group_id, "name": "prod", "pairs": pairs}],
                    }
                ],
            }
        )

    def _live(self, pairs: list[dict[str, str]], *, revision: int = 7) -> LiveRecord:
        return LiveRecord(
            keeper_uid=_UID_REC,
            title="Prod Env",
            resource_type="propertyFile",
            folder_uid=_UID_FOLDER,
            revision=revision,
            owned=True,
            marker=_marker("pf.1"),
            payload={
                "type": "propertyFile",
                "title": "Prod Env",
                "_vault_owner_verified": True,
                "fields": [
                    {
                        "type": "keyValuePairs",
                        "value": [{"id": "mount-id-1", "name": "prod", "pairs": pairs}],
                    }
                ],
            },
        )

    def test_create_update_delete_never_emit_secret_canary(self) -> None:
        manifest_create = self._manifest([{"key": "DB_PASS", "value": _CANARY_NEW, "notes": ""}])
        create_changes = compute_vault_diff(manifest_create, [], manifest_name=_MANIFEST_NAME)
        assert len(create_changes) == 1
        assert create_changes[0].kind is ChangeKind.CREATE
        assert (
            create_changes[0].after["property_groups"][0]["pairs"][0]["value"]
            == PROPERTY_VALUE_REDACTED_SET
        )
        create_plan = build_plan(_MANIFEST_NAME, create_changes, ["pf.1"])
        assert _CANARY_NEW not in repr(create_plan)
        assert _CANARY_NEW not in json.dumps(_plan_to_dict(create_plan))
        assert _CANARY_NEW not in RichRenderer().render_plan(create_plan)

        live = self._live(
            [
                {"key": "DB_PASS", "value": _CANARY_OLD, "notes": ""},
                {"key": "KEEP", "value": _CANARY_KEEP, "notes": ""},
            ],
            revision=19,
        )
        manifest_update = self._manifest(
            [
                {"key": "DB_PASS", "value": _CANARY_NEW, "notes": ""},
                {"key": "KEEP", "value": _CANARY_KEEP, "notes": ""},
            ]
        )
        upd_changes = compute_vault_diff(manifest_update, [live], manifest_name=_MANIFEST_NAME)
        assert len(upd_changes) == 1
        upd = upd_changes[0]
        assert upd.kind is ChangeKind.UPDATE
        assert upd.revision == 19
        assert upd.before["property_groups"][0]["pairs"][0]["value"] == PROPERTY_VALUE_REDACTED
        assert (
            upd.after["property_groups"][0]["pairs"][0]["value"] == PROPERTY_VALUE_REDACTED_CHANGED
        )
        assert upd.after["property_groups"][0]["pairs"][1]["value"] == PROPERTY_VALUE_REDACTED
        upd_plan = build_plan(_MANIFEST_NAME, upd_changes, ["pf.1"])
        prepared = PreparedPlan.from_plan(upd_plan)
        assert prepared.steps[0].revision == 19
        for blob in (
            repr(upd_plan),
            json.dumps(_plan_to_dict(upd_plan)),
            RichRenderer().render_plan(upd_plan),
        ):
            assert _CANARY_OLD not in blob
            assert _CANARY_NEW not in blob
            assert _CANARY_KEEP not in blob

        empty_manifest = load_vault_manifest({"schema": "keeper-vault.v1", "records": []})
        del_changes = compute_vault_diff(
            empty_manifest, [live], manifest_name=_MANIFEST_NAME, allow_delete=True
        )
        assert len(del_changes) == 1
        assert del_changes[0].kind is ChangeKind.DELETE
        del_plan = build_plan(_MANIFEST_NAME, del_changes, [])
        for blob in (
            repr(del_plan),
            json.dumps(_plan_to_dict(del_plan)),
            RichRenderer().render_plan(del_plan),
        ):
            assert _CANARY_OLD not in blob
            assert _CANARY_KEEP not in blob

    def test_unchanged_values_trigger_noop_even_when_manifest_omits_id(self) -> None:
        live = self._live([{"key": "DB_PASS", "value": _CANARY_KEEP, "notes": "n"}], revision=11)
        manifest = self._manifest([{"key": "DB_PASS", "value": _CANARY_KEEP, "notes": "n"}])
        changes = compute_vault_diff(manifest, [live], manifest_name=_MANIFEST_NAME)
        assert len(changes) == 1
        assert changes[0].kind is ChangeKind.NOOP


class TestGroupIdPreservationAndApply:
    def test_reconcile_preserves_id_then_unique_name_fallback(self) -> None:
        existing = [
            {"id": "id-mount-a", "name": "Prod", "pairs": []},
            {"id": "id-mount-b", "name": "Staging", "pairs": []},
            {"id": "id-dup-1", "name": "shared", "pairs": []},
            {"id": "id-dup-2", "name": "shared", "pairs": []},
        ]
        desired = [
            {"id": "id-mount-a", "name": "ProductionRenamed", "pairs": []},
            {"id": None, "name": "staging", "pairs": []},  # unique casefold fallback
            {"id": None, "name": "shared", "pairs": []},  # ambiguous -> fresh id
        ]
        merged = reconcile_property_group_ids(existing, desired, generate_id=True)
        assert merged[0]["id"] == "id-mount-a"
        assert merged[0]["name"] == "ProductionRenamed"
        assert merged[1]["id"] == "id-mount-b"
        assert merged[2]["id"] not in {"id-dup-1", "id-dup-2", "id-mount-a", "id-mount-b"}

        cleared = reconcile_property_group_ids(existing, [], generate_id=True)
        assert len(cleared) == 1
        assert cleared[0]["id"] == "id-mount-a"
        assert cleared[0]["pairs"] == []

    def test_unused_secret_in_argv_helpers_removed(self) -> None:
        import keeper_manifest.providers._commander_handlers._vault_records as vr_mod

        assert not hasattr(vr_mod, "build_property_file_update_argv")
        assert not hasattr(vr_mod, "format_key_value_pairs_field_arg")

    def test_apply_update_preserves_group_id_and_refuses_revision_mismatch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import keeper_manifest.providers._commander_handlers._vault_records as vr_mod

        existing_data = {
            "type": "propertyFile",
            "title": "Prod Env",
            "fields": [
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "mount-id-preserve",
                            "name": "prod",
                            "pairs": [{"key": "DB_PASS", "value": _CANARY_OLD, "notes": ""}],
                        }
                    ],
                }
            ],
            "custom": [],
        }
        params = SimpleNamespace(
            user="owner@example.com",
            account_uid_bytes=b"\x01" * 16,
            record_cache={
                _UID_REC: {
                    "version": 3,
                    "revision": 15,
                    "data_unencrypted": json.dumps(existing_data).encode("utf-8"),
                }
            },
            record_owner_cache={_UID_REC: SimpleNamespace(owner=True)},
            folder_cache={_UID_FOLDER: SimpleNamespace(uid=_UID_FOLDER, type="user_folder")},
            shared_folder_cache={},
        )
        run_cmds: list[list[str]] = []
        captured_intents: list[Any] = []

        monkeypatch.setattr(vr_mod, "commander_module", lambda _name: SimpleNamespace())
        monkeypatch.setattr(
            vr_mod,
            "keeper_api_module",
            lambda: SimpleNamespace(sync_down=lambda _p: None),
        )
        monkeypatch.setattr(vr_mod, "record_edit_command_class", lambda: object)
        monkeypatch.setattr(
            vr_mod,
            "startup_scope_from_params",
            lambda _p, startup_folder_uid=None: SimpleNamespace(
                tenant_id="tenant-1",
                mc_context_id="mc-1",
                startup_folder_uid=startup_folder_uid,
            ),
        )
        monkeypatch.setattr(
            vr_mod,
            "acquire_write_lease",
            lambda *_a, **_kw: ([{"uid": _UID_REC}], SimpleNamespace()),
        )
        monkeypatch.setattr(
            vr_mod.IntentAuthorityIssuer,
            "issue_direct_cli",
            staticmethod(lambda intent, **_kw: (captured_intents.append(intent), intent)[1]),
        )
        monkeypatch.setattr(
            vr_mod,
            "execute_sealed_operation",
            lambda authority, **_kw: SimpleNamespace(target_id=_UID_REC, authority=authority),
        )

        handler = _make_handler(
            run_cmd=lambda argv: (run_cmds.append(list(argv)), "")[1],
            params=params,
            manifest_source={},
        )

        # Concurrent edit: revision 14 != live revision 15 must fail closed.
        with pytest.raises(CapabilityError, match="revision precondition failed"):
            handler.vault_apply_login_body_update(
                _UID_REC,
                {
                    "property_groups": [
                        {
                            "id": None,
                            "name": "prod",
                            "pairs": [{"key": "DB_PASS", "value": _CANARY_NEW, "notes": ""}],
                        }
                    ]
                },
                expected_revision=14,
            )
        assert captured_intents == []

        # Matching revision 15 succeeds and preserves mount-id-preserve.
        handler.vault_apply_login_body_update(
            _UID_REC,
            {
                "property_groups": [
                    {
                        "id": None,
                        "name": "prod",
                        "pairs": [{"key": "DB_PASS", "value": _CANARY_NEW, "notes": ""}],
                    }
                ]
            },
            expected_revision=15,
        )
        assert len(captured_intents) == 1
        intent = captured_intents[0]
        assert intent.target_uid == _UID_REC
        fields = json.loads(intent.expected_fields_json)
        assert fields == [
            {
                "type": "keyValuePairs",
                "value": [
                    {
                        "id": "mount-id-preserve",
                        "name": "prod",
                        "pairs": [{"key": "DB_PASS", "value": _CANARY_NEW, "notes": ""}],
                    }
                ],
            }
        ]
        assert all("property-file" not in cmd for cmd in run_cmds)
        assert all("--output" not in cmd for cmd in run_cmds)

    def test_apply_vault_plan_hydrates_redacted_groups_and_passes_revision(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        manifest_doc = {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "pf.1",
                    "type": "propertyFile",
                    "title": "Prod Env",
                    "property_groups": [
                        {
                            "id": None,
                            "name": "prod",
                            "pairs": [{"key": "DB_PASS", "value": _CANARY_NEW, "notes": ""}],
                        }
                    ],
                }
            ],
        }
        manifest = load_vault_manifest(manifest_doc)
        live = LiveRecord(
            keeper_uid=_UID_REC,
            title="Prod Env",
            resource_type="propertyFile",
            folder_uid=_UID_FOLDER,
            revision=23,
            owned=True,
            marker=_marker("pf.1"),
            payload={
                "type": "propertyFile",
                "title": "Prod Env",
                "_vault_owner_verified": True,
                "fields": [
                    {
                        "type": "keyValuePairs",
                        "value": [
                            {
                                "id": "mount-id-23",
                                "name": "prod",
                                "pairs": [{"key": "DB_PASS", "value": _CANARY_OLD, "notes": ""}],
                            }
                        ],
                    }
                ],
            },
        )
        changes = compute_vault_diff(manifest, [live], manifest_name=_MANIFEST_NAME)
        plan = build_plan(_MANIFEST_NAME, changes, ["pf.1"])
        assert (
            plan.updates[0].after["property_groups"][0]["pairs"][0]["value"]
            == PROPERTY_VALUE_REDACTED_CHANGED
        )

        calls: list[tuple[str, dict[str, Any], Any]] = []
        handler = _make_handler(
            run_cmd=lambda _argv: (_ for _ in ()).throw(AssertionError("unexpected run_cmd")),
            params=SimpleNamespace(),
            manifest_source=manifest_doc,
        )
        monkeypatch.setattr(handler, "_require_vault_record_owner", lambda *_a, **_kw: None)
        monkeypatch.setattr(
            handler,
            "vault_apply_login_body_update",
            lambda uid, patch, *, expected_revision=None: calls.append(
                (uid, patch, expected_revision)
            ),
        )
        outcomes = handler.apply_vault_plan(plan)
        assert len(outcomes) == 1
        assert calls == [
            (
                _UID_REC,
                {
                    "property_groups": [
                        {
                            "id": None,
                            "name": "prod",
                            "pairs": [{"key": "DB_PASS", "value": _CANARY_NEW, "notes": ""}],
                        }
                    ]
                },
                23,
            )
        ]
        # Original Change remains redacted after apply.
        assert (
            plan.updates[0].after["property_groups"][0]["pairs"][0]["value"]
            == PROPERTY_VALUE_REDACTED_CHANGED
        )

    def test_vault_add_login_record_embeds_key_value_pairs_and_resolves_env(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import keeper_manifest.providers._commander_handlers._vault_records as vr_mod
        import keeper_manifest.providers._commander_handlers.vault as vault_mod

        monkeypatch.setenv("PF_CREATE_SECRET", "env-created-canary-4455")
        params = SimpleNamespace(
            user="owner@example.com",
            account_uid_bytes=b"\x01" * 16,
            record_cache={},
            folder_cache={_UID_FOLDER: SimpleNamespace(uid=_UID_FOLDER, type="user_folder")},
            shared_folder_cache={},
        )
        captured_intents: list[Any] = []
        run_cmds: list[list[str]] = []

        monkeypatch.setattr(vault_mod, "record_add_command_class", lambda: object)
        monkeypatch.setattr(
            vr_mod,
            "keeper_api_module",
            lambda: SimpleNamespace(sync_down=lambda _p: None),
        )
        monkeypatch.setattr(
            vr_mod,
            "startup_scope_from_params",
            lambda _p, startup_folder_uid=None: SimpleNamespace(
                tenant_id="tenant-1",
                mc_context_id="mc-1",
                startup_folder_uid=startup_folder_uid,
            ),
        )
        monkeypatch.setattr(
            vr_mod,
            "acquire_create_lease",
            lambda **_kw: SimpleNamespace(),
        )
        monkeypatch.setattr(
            vr_mod.IntentAuthorityIssuer,
            "issue_direct_cli",
            staticmethod(lambda intent, **_kw: (captured_intents.append(intent), intent)[1]),
        )
        monkeypatch.setattr(
            vr_mod,
            "execute_sealed_operation",
            lambda authority, **_kw: SimpleNamespace(target_id=_UID_REC, authority=authority),
        )
        from keeper_manifest.providers._commander_handlers import (
            _sharing_discover as sharing_disc,
        )

        monkeypatch.setattr(
            sharing_disc._SharingDiscoverMixin,
            "_sharing_native_folder_owned",
            staticmethod(lambda *_a, **_kw: True),
        )

        handler = _make_handler(
            run_cmd=lambda argv: (run_cmds.append(list(argv)), "")[1],
            params=params,
            manifest_source={},
        )
        created_uid = handler.vault_add_login_record(
            {
                "uid_ref": "pf.create",
                "type": "propertyFile",
                "title": "New Prop File",
                "property_groups": [
                    {
                        "id": None,
                        "name": "prod",
                        "pairs": [
                            {"key": "API_TOKEN", "value": "env:PF_CREATE_SECRET", "notes": "secret"}
                        ],
                    }
                ],
            }
        )
        assert created_uid == _UID_REC
        assert len(captured_intents) == 1
        fields = json.loads(captured_intents[0].fields_json)
        assert len(fields) == 1
        assert fields[0]["type"] == "keyValuePairs"
        groups = fields[0]["value"]
        assert len(groups) == 1
        assert groups[0]["id"]
        assert groups[0]["name"] == "prod"
        assert groups[0]["pairs"] == [
            {"key": "API_TOKEN", "value": "env-created-canary-4455", "notes": "secret"}
        ]
        assert all("property-file" not in cmd for cmd in run_cmds)
        assert all("--output" not in cmd for cmd in run_cmds)


class TestSecurityReviewRegressions:
    def test_central_and_mcp_redaction_and_extraction_cover_property_groups(self) -> None:
        from keeper_manifest.core.redact import (
            REDACTED,
            extract_structured_secrets,
            redact,
            redact_command_output,
        )
        from keeper_manifest_mcp_server.redact import (
            extract_mcp_structured_secrets,
        )
        from keeper_manifest_mcp_server.redact import (
            redact as mcp_redact,
        )

        canary = "CANARY_PF_VALUE_98765"
        cmd_canary = "CMD_OUT_SECRET_777"
        raw_pf = {
            "type": "propertyFile",
            "title": "Prod Env",
            "property_groups": [
                {
                    "id": "g1",
                    "name": "prod",
                    "pairs": [{"key": "DB_PASS", "value": canary, "notes": "keep note"}],
                }
            ],
        }

        core_redacted = redact(raw_pf)
        assert canary not in json.dumps(core_redacted)
        assert core_redacted["property_groups"][0]["pairs"][0]["value"] == REDACTED
        assert core_redacted["property_groups"][0]["pairs"][0]["key"] == "DB_PASS"
        assert core_redacted["property_groups"][0]["pairs"][0]["notes"] == "keep note"

        # Existing diff sentinels inside property_groups remain intact under core.redact().
        diff_redacted = redact(
            {
                "property_groups": [
                    {
                        "id": "g1",
                        "name": "prod",
                        "pairs": [
                            {"key": "A", "value": PROPERTY_VALUE_REDACTED_SET, "notes": ""},
                            {"key": "B", "value": PROPERTY_VALUE_REDACTED_CHANGED, "notes": ""},
                        ],
                    }
                ]
            }
        )
        assert (
            diff_redacted["property_groups"][0]["pairs"][0]["value"] == PROPERTY_VALUE_REDACTED_SET
        )
        assert (
            diff_redacted["property_groups"][0]["pairs"][1]["value"]
            == PROPERTY_VALUE_REDACTED_CHANGED
        )

        mcp_redacted = mcp_redact(raw_pf)
        assert canary not in json.dumps(mcp_redacted)

        cmd_json = json.dumps(
            {
                "property_groups": [
                    {
                        "id": "g1",
                        "name": "prod",
                        "pairs": [{"key": "API_KEY", "value": cmd_canary, "notes": ""}],
                    }
                ]
            }
        )
        assert cmd_canary not in redact_command_output(None, cmd_json)
        assert cmd_canary not in redact_command_output(None, f"error: {cmd_canary} in {cmd_json}")
        assert cmd_canary not in redact(cmd_json)
        assert cmd_canary not in mcp_redact(cmd_json)

        assert extract_structured_secrets(raw_pf) == {canary}
        assert canary in extract_mcp_structured_secrets(raw_pf)
        assert extract_structured_secrets(diff_redacted) == set()

    def test_diff_classify_detects_key_value_pairs_on_non_property_file_payload(self) -> None:
        from keeper_manifest.core._diff_classify import (
            _classify_create_change,
            _classify_orphans,
            _is_property_file_payload,
        )

        canary_fields = "CANARY_NON_PF_FIELDS_111"
        canary_custom = "CANARY_NON_PF_CUSTOM_222"
        fields_payload = {
            "type": "login",
            "title": "Synthetic",
            "fields": [
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "g1",
                            "name": "prod",
                            "pairs": [{"key": "K1", "value": canary_fields, "notes": ""}],
                        }
                    ],
                }
            ],
        }
        custom_payload = {
            "type": "login",
            "title": "Synthetic Custom",
            "custom": [
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "g2",
                            "name": "prod",
                            "pairs": [{"key": "K2", "value": canary_custom, "notes": ""}],
                        }
                    ],
                }
            ],
        }
        assert _is_property_file_payload("login", fields_payload) is True
        assert _is_property_file_payload("login", custom_payload) is True

        create_change = _classify_create_change(
            uid_ref="rec.1",
            resource_type="login",
            title="Synthetic",
            payload=fields_payload,
        )
        assert canary_fields not in json.dumps(create_change.after)
        assert create_change.after["fields"] == []

        live = LiveRecord(
            keeper_uid=_UID_REC,
            title="Synthetic Custom",
            resource_type="login",
            folder_uid=_UID_FOLDER,
            revision=5,
            owned=True,
            marker=encode_marker(uid_ref="rec.2", manifest=_MANIFEST_NAME, resource_type="login"),
            payload=custom_payload,
        )
        deletes = _classify_orphans(
            [live],
            matched=set(),
            manifest_name=_MANIFEST_NAME,
            allow_delete=True,
        )
        assert len(deletes) == 1
        assert canary_custom not in json.dumps(deletes[0].before)
        assert deletes[0].before["custom"] == []

    def test_parse_property_groups_merges_all_key_value_pairs_entries(self) -> None:
        item = {
            "type": "propertyFile",
            "fields": [
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "g1",
                            "name": "first",
                            "pairs": [{"key": "A", "value": "val-a", "notes": ""}],
                        }
                    ],
                },
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "g2",
                            "name": "second",
                            "pairs": [{"key": "B", "value": "val-b", "notes": ""}],
                        }
                    ],
                },
            ],
            "custom": [
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "g3",
                            "name": "third",
                            "pairs": [{"key": "C", "value": "val-c", "notes": ""}],
                        },
                        {
                            "id": "g1",
                            "name": "dup-id-ignored",
                            "pairs": [{"key": "DUP", "value": "ignored", "notes": ""}],
                        },
                    ],
                }
            ],
        }
        parsed = parse_property_groups_from_record_item(item)
        assert [g["id"] for g in parsed] == ["g1", "g2", "g3"]
        assert [g["pairs"][0]["key"] for g in parsed] == ["A", "B", "C"]

    def test_resolve_property_groups_rejects_resolved_sentinels_and_skips_empty_secrets(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("PF_SENTINEL_VAR", PROPERTY_VALUE_REDACTED)
        with pytest.raises(CapabilityError, match="redacted sentinel"):
            resolve_property_groups_secret_refs(
                [{"name": "app", "pairs": [{"key": "K", "value": "env:PF_SENTINEL_VAR"}]}]
            )

        class _SentinelKsmResolver:
            def resolve(self, _ref: Any) -> str:
                return PROPERTY_VALUE_REDACTED_CHANGED

        with pytest.raises(CapabilityError, match="redacted sentinel"):
            resolve_property_groups_secret_refs(
                [
                    {
                        "name": "app",
                        "pairs": [{"key": "K", "value": "ksm:RecUid12345678901234:password"}],
                    }
                ],
                resolver=_SentinelKsmResolver(),
            )

        class _EmptyResolver:
            def resolve(self, _ref: Any) -> str:
                return ""

        monkeypatch.setenv("PF_EMPTY_VAR", "")
        groups, secrets = resolve_property_groups_secret_refs(
            [
                {
                    "name": "app",
                    "pairs": [
                        {"key": "E", "value": "env:PF_EMPTY_VAR", "notes": ""},
                        {"key": "K", "value": "ksm:RecUid12345678901234:password", "notes": ""},
                    ],
                }
            ],
            resolver=_EmptyResolver(),
        )
        assert [p["value"] for p in groups[0]["pairs"]] == ["", ""]
        assert "" not in secrets
        assert secrets == set()

    def test_hydrate_property_groups_requires_non_empty_uid_ref(self) -> None:
        from keeper_manifest.core.diff import Change

        handler = _make_handler(
            run_cmd=lambda _argv: "",
            params=SimpleNamespace(),
            manifest_source={
                "schema": "keeper-vault.v1",
                "records": [
                    {
                        "type": "propertyFile",
                        "title": "Orphaned",
                        "property_groups": [
                            {"id": None, "name": "prod", "pairs": [{"key": "K", "value": "v"}]}
                        ],
                    }
                ],
            },
        )
        redacted_pg = [
            {
                "id": None,
                "name": "prod",
                "pairs": [{"key": "K", "value": PROPERTY_VALUE_REDACTED, "notes": ""}],
            }
        ]
        for bad_uid_ref in (None, "", "   "):
            change = Change(
                kind=ChangeKind.UPDATE,
                uid_ref=bad_uid_ref,
                resource_type="propertyFile",
                title="Orphaned",
                keeper_uid=_UID_REC,
            )
            with pytest.raises(CapabilityError, match="non-empty uid_ref"):
                handler._hydrate_property_groups_from_manifest(
                    change, {"property_groups": redacted_pg}
                )

    def test_vault_apply_login_body_update_rejects_raw_kv_and_none_revision(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import keeper_manifest.providers._commander_handlers._vault_records as vr_mod

        existing_data = {
            "type": "propertyFile",
            "title": "Prod Env",
            "fields": [
                {
                    "type": "keyValuePairs",
                    "value": [
                        {
                            "id": "mount-id-preserve",
                            "name": "prod",
                            "pairs": [{"key": "DB_PASS", "value": _CANARY_OLD, "notes": ""}],
                        }
                    ],
                }
            ],
            "custom": [],
        }
        params = SimpleNamespace(
            user="owner@example.com",
            account_uid_bytes=b"\x01" * 16,
            record_cache={
                _UID_REC: {
                    "version": 3,
                    "revision": 15,
                    "data_unencrypted": json.dumps(existing_data).encode("utf-8"),
                }
            },
            record_owner_cache={_UID_REC: SimpleNamespace(owner=True)},
            folder_cache={_UID_FOLDER: SimpleNamespace(uid=_UID_FOLDER, type="user_folder")},
            shared_folder_cache={},
        )
        monkeypatch.setattr(vr_mod, "commander_module", lambda _name: SimpleNamespace())
        monkeypatch.setattr(
            vr_mod,
            "keeper_api_module",
            lambda: SimpleNamespace(sync_down=lambda _p: None),
        )
        monkeypatch.setattr(vr_mod, "record_edit_command_class", lambda: object)
        monkeypatch.setattr(
            vr_mod,
            "execute_sealed_operation",
            lambda *_a, **_kw: (_ for _ in ()).throw(
                AssertionError("must not reach execute_sealed_operation")
            ),
        )
        handler = _make_handler(run_cmd=lambda _a: "", params=params, manifest_source={})

        # Raw keyValuePairs write via fields or custom must fail closed.
        for raw_patch in (
            {
                "fields": [
                    {
                        "type": "keyValuePairs",
                        "value": [
                            {
                                "id": "g1",
                                "name": "n",
                                "pairs": [{"key": "K", "value": PROPERTY_VALUE_REDACTED}],
                            }
                        ],
                    }
                ]
            },
            {
                "custom": [
                    {
                        "type": "keyValuePairs",
                        "value": [
                            {
                                "id": "g1",
                                "name": "n",
                                "pairs": [{"key": "K", "value": "secret"}],
                            }
                        ],
                    }
                ]
            },
        ):
            with pytest.raises(CapabilityError, match="raw keyValuePairs"):
                handler.vault_apply_login_body_update(_UID_REC, raw_patch, expected_revision=15)

        # property_groups patch with expected_revision=None must fail closed.
        with pytest.raises(CapabilityError, match="non-null expected_revision"):
            handler.vault_apply_login_body_update(
                _UID_REC,
                {"property_groups": [{"id": None, "name": "prod", "pairs": []}]},
                expected_revision=None,
            )

        # Title-only update on an existing propertyFile record with expected_revision=None fails closed.
        with pytest.raises(CapabilityError, match="non-null expected_revision"):
            handler.vault_apply_login_body_update(
                _UID_REC,
                {"title": "Renamed Prod Env"},
                expected_revision=None,
            )

    def test_apply_vault_plan_routes_property_file_title_only_update_with_revision(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from keeper_manifest.core.diff import Change
        from keeper_manifest.core.planner import Plan

        change = Change(
            kind=ChangeKind.UPDATE,
            uid_ref="pf.1",
            resource_type="propertyFile",
            title="Prod Env",
            keeper_uid=_UID_REC,
            before={"title": "Old Env"},
            after={"title": "Prod Env"},
            revision=29,
        )
        plan = Plan(_MANIFEST_NAME, [change], ["pf.1"])
        calls: list[tuple[str, dict[str, Any], Any]] = []
        handler = _make_handler(
            run_cmd=lambda _a: "",
            params=SimpleNamespace(),
            manifest_source={},
        )
        monkeypatch.setattr(handler, "_require_vault_record_owner", lambda *_a, **_kw: None)
        monkeypatch.setattr(
            handler,
            "vault_apply_login_body_update",
            lambda uid, patch, *, expected_revision=None: calls.append(
                (uid, patch, expected_revision)
            ),
        )
        handler.apply_vault_plan(plan)
        assert calls == [(_UID_REC, {"title": "Prod Env"}, 29)]

    def test_discover_marker_records_root_enriches_once_per_row(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import keeper_manifest.providers._commander_handlers._vault_records as vr_mod
        import keeper_manifest.providers._commander_mixins.adoption as adoption_mod

        row = LiveRecord(
            keeper_uid=_UID_REC,
            title="Root PF",
            resource_type="propertyFile",
            folder_uid="/",
            owned=True,
            marker=_marker("pf.root"),
            payload={
                "type": "propertyFile",
                "title": "Root PF",
                "fields": [
                    {
                        "type": "keyValuePairs",
                        "value": [
                            {
                                "id": "g-root",
                                "name": "prod",
                                "pairs": [{"key": "K", "value": _CANARY_KEEP, "notes": ""}],
                            }
                        ],
                    }
                ],
            },
        )
        params = SimpleNamespace(record_cache={_UID_REC: {"revision": 7}})
        monkeypatch.setattr(
            vr_mod,
            "keeper_api_module",
            lambda: SimpleNamespace(sync_down=lambda _p: None),
        )
        monkeypatch.setattr(adoption_mod, "root_records", lambda _p: [row])

        enrich_calls = 0
        orig_enrich = vr_mod._enrich_property_file_live_record

        def counting_enrich(rec: LiveRecord, item: Any) -> LiveRecord:
            nonlocal enrich_calls
            enrich_calls += 1
            return orig_enrich(rec, item)

        monkeypatch.setattr(vr_mod, "_enrich_property_file_live_record", counting_enrich)

        handler = _make_handler(
            run_cmd=lambda _a: "",
            params=params,
            manifest_source={},
            folder_uid="/",
        )
        discovered = handler.discover_marker_records()
        assert len(discovered) == 1
        assert enrich_calls == 1
        assert discovered[0].revision == 7
        assert discovered[0].payload["_vault_owner_verified"] is True
        assert discovered[0].payload["property_groups"][0]["pairs"][0]["value"] == _CANARY_KEEP

    @pytest.mark.parametrize(
        "bad_folder_uid",
        ["../../etc", "not-a-22-char-uid", "too_short", "has space 123456789012", "-flag"],
    )
    def test_plan_diff_validate_reject_invalid_folder_uid_before_provider_init(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_folder_uid: str
    ) -> None:
        import importlib

        from click.testing import CliRunner

        import keeper_manifest.cli.plan_context as plan_context_mod
        from keeper_manifest.cli.main import cli

        cli_main_mod = importlib.import_module("keeper_manifest.cli.main")

        manifest = tmp_path / "vault.yaml"
        manifest.write_text(
            "schema: keeper-vault.v1\nrecords:\n  - uid_ref: r1\n    type: login\n    title: T\n",
            encoding="utf-8",
        )

        def fail_provider(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("CommanderCliProvider must not be instantiated for bad folder UID")

        monkeypatch.setattr(plan_context_mod, "CommanderCliProvider", fail_provider)
        monkeypatch.setattr(cli_main_mod, "CommanderCliProvider", fail_provider)

        runner = CliRunner()
        for argv in (
            ["diff", str(manifest), "--provider", "commander", "--folder-uid", bad_folder_uid],
            ["plan", str(manifest), "--provider", "commander", "--folder-uid", bad_folder_uid],
            [
                "validate",
                str(manifest),
                "--provider",
                "commander",
                "--folder-uid",
                bad_folder_uid,
                "--online",
            ],
            ["--provider", "commander", "--folder-uid", bad_folder_uid, "diff", str(manifest)],
            [
                "--provider",
                "commander",
                "--folder-uid",
                bad_folder_uid,
                "validate",
                str(manifest),
                "--online",
            ],
        ):
            res = runner.invoke(cli, argv)
            assert res.exit_code == 2, f"argv={argv!r} output={res.output!r}"
            assert "22-character Keeper UID" in res.output

    def test_plan_diff_accept_canonical_leading_hyphen_folder_uid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from click.testing import CliRunner

        import keeper_manifest.cli.cmd_plan as cmd_plan_mod
        from keeper_manifest.cli.main import cli

        manifest = tmp_path / "vault.yaml"
        manifest.write_text(
            "schema: keeper-vault.v1\nrecords:\n  - uid_ref: r1\n    type: login\n    title: T\n",
            encoding="utf-8",
        )
        seen: list[str | None] = []
        monkeypatch.setattr(
            cmd_plan_mod,
            "_dispatch_diff",
            lambda ctx, *_a, **_kw: seen.append(ctx.obj.get("folder_uid")),
        )
        leading_hyphen_uid = "-dLUua1seJKPQnUMOsvM1Q"
        res = CliRunner().invoke(
            cli,
            ["diff", str(manifest), "--provider", "commander", "--folder-uid", leading_hyphen_uid],
        )
        assert res.exit_code == 0, res.output
        assert seen == [leading_hyphen_uid]
