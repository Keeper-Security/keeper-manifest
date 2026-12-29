"""Compatibility safeguard tests for Commander 18.2.2 records in Keeper Manifest 1.2.0."""

from __future__ import annotations

import json
from typing import Any

import pytest

from keeper_manifest.cli.plan_output import _plan_to_dict
from keeper_manifest.cli.renderer import RichRenderer
from keeper_manifest.core._diff_fields import (
    _field_diff_pam_settings_resource,
    _field_diff_vault_login,
    _vault_merge_fields_for_update,
)
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.interfaces import LiveRecord, TrashObservation
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import (
    REDACTED,
    extract_structured_secrets,
    is_secret_field_type,
    is_secret_key,
    redact,
)
from keeper_manifest.core.sealed import _SENSITIVE_VAULT_FIELD_TYPES
from keeper_manifest.providers._commander_cli_helpers import _record_from_get
from keeper_manifest.providers._commander_mixins.vault import _VaultMixin

_KVP_CANARY = "kvp-canary-val-9876543210-secret"  # pragma: allowlist secret
_KVP_GROUP_ID = "grp-0001-immutable"
_KVP_FIELD: dict[str, Any] = {
    "type": "keyValuePairs",
    "value": [
        {
            "id": _KVP_GROUP_ID,
            "name": "prod-vars",
            "pairs": [
                {"key": "APP_MODE", "value": "production"},
                {"key": "CUSTOM_ENTRY", "value": _KVP_CANARY},
            ],
        }
    ],
}


def test_key_value_pairs_classified_as_secret_bearing() -> None:
    assert is_secret_field_type("keyValuePairs") is True
    assert is_secret_field_type("key_value_pairs") is True
    assert is_secret_key("keyValuePairs") is True
    assert "keyvaluepairs" in _SENSITIVE_VAULT_FIELD_TYPES


def test_property_file_key_value_pairs_redacted_across_discovery_diff_and_plan_json() -> None:
    raw_item: dict[str, Any] = {
        "record_uid": "PROP_REC_0000000000001",
        "type": "propertyFile",
        "title": "service-config",
        "notes": "before-note",
        "fields": [_KVP_FIELD],
        "custom": [],
    }
    live = _record_from_get(raw_item, listing_entry={"folder_uid": "FLD_00000000000000001"})
    assert live is not None
    assert live.resource_type == "propertyFile"
    assert live.payload["fields"] == [_KVP_FIELD]

    # Redact structured payloads & extract secrets for error scrubbing.
    redacted_payload = redact(live.payload)
    assert _KVP_CANARY not in json.dumps(redacted_payload)
    assert "production" not in json.dumps(redacted_payload)
    assert redacted_payload["fields"][0]["value"] == [REDACTED]

    # Top-level keyValuePairs dict key (if flattened by a caller) is also redacted.
    redacted_flat = redact({"keyValuePairs": _KVP_FIELD["value"]})
    assert _KVP_CANARY not in json.dumps(redacted_flat)
    assert redacted_flat["keyValuePairs"] == REDACTED

    extracted = extract_structured_secrets(live.payload)
    assert _KVP_CANARY in extracted
    assert "production" in extracted

    # Plan JSON serialization and terminal diff rendering must never leak values.
    change = Change(
        kind=ChangeKind.UPDATE,
        uid_ref="service-config",
        resource_type="propertyFile",
        title="service-config",
        keeper_uid=live.keeper_uid,
        before=live.payload,
        after={"title": "service-config", "notes": "after-note"},
        reason="changed: notes",
    )
    plan = Plan(manifest_name="compat-test", changes=[change], order=["service-config"])
    plan_json = json.dumps(_plan_to_dict(plan))
    assert _KVP_CANARY not in plan_json
    assert "production" not in plan_json

    renderer = RichRenderer()
    rendered_diff = renderer.render_diff(plan)
    assert _KVP_CANARY not in rendered_diff
    assert "production" not in rendered_diff


def test_property_file_key_value_pairs_preserved_on_unrelated_updates_and_no_spurious_drift() -> (
    None
):
    existing_record: dict[str, Any] = {
        "type": "propertyFile",
        "title": "service-config",
        "notes": "initial",
        "fields": [
            {"type": "fileRef", "value": ["FILE_UID_1"]},
            _KVP_FIELD,
        ],
        "custom": [],
    }

    # Unrelated notes/title update leaves fields[] (including keyValuePairs) intact.
    patched_notes = _VaultMixin._vault_patch_login_record_data(
        existing_record,
        {"title": "service-config-renamed", "notes": "updated"},
    )
    assert patched_notes["title"] == "service-config-renamed"
    assert patched_notes["notes"] == "updated"
    assert patched_notes["fields"] == existing_record["fields"]

    # Updating another field entry in fields[] must preserve untouched live keyValuePairs.
    merged_fields = _vault_merge_fields_for_update(
        existing_record["fields"],
        [{"type": "text", "label": "env", "value": ["prod"]}],
    )
    assert _KVP_FIELD in merged_fields
    assert {"type": "fileRef", "value": ["FILE_UID_1"]} in merged_fields
    assert {"type": "text", "label": "env", "value": ["prod"]} in merged_fields

    # Undeclared live keyValuePairs must not trigger spurious fields drift.
    changed_fields = _field_diff_vault_login(
        existing_record,
        {
            "title": "service-config",
            "notes": "initial",
            "fields": [{"type": "fileRef", "value": ["FILE_UID_1"]}],
        },
    )
    assert changed_fields == []


@pytest.mark.parametrize("pam_settings_value", [None, [], [{}]])
def test_pam_record_with_profile_metadata_and_empty_pam_settings_is_safe(
    pam_settings_value: Any,
) -> None:
    fields: list[dict[str, Any]] = []
    if pam_settings_value is not None:
        fields.append({"type": "pamSettings", "value": pam_settings_value})
    raw_item: dict[str, Any] = {
        "record_uid": "PAM_REC_0000000000001",
        "type": "pamMachine",
        "title": "app-host",
        "pamProfile": {"profile_uid": "PAM_PROFILE_000000002", "name": "ssh-baseline"},
        "fields": fields,
        "custom": [],
    }
    live = _record_from_get(raw_item, listing_entry={"folder_uid": "FLD_00000000000000001"})
    assert live is not None
    assert live.resource_type == "pamMachine"
    assert live.payload["pamProfile"]["profile_uid"] == "PAM_PROFILE_000000002"

    # Diffing against a manifest without pam_profile metadata produces no crash or spurious drift.
    changed_no_ps = _field_diff_pam_settings_resource(
        live.payload,
        {"title": "app-host"},
    )
    assert changed_no_ps == []

    # When live pam_settings is None/empty, comparing with desired dict does not crash.
    changed_empty_ps = _field_diff_pam_settings_resource(
        {**live.payload, "pam_settings": None},
        {"title": "app-host", "pam_settings": {"options": {"connections": True}}},
    )
    assert changed_empty_ps == []

    changed_empty_dict_ps = _field_diff_pam_settings_resource(
        {**live.payload, "pam_settings": {}},
        {"title": "app-host", "pam_settings": {"options": {"connections": True}}},
    )
    assert changed_empty_dict_ps == ["pam_settings"]


def test_commander_1822_ssl_verify_default_and_trash_observation() -> None:
    from keepercommander.params import KeeperParams

    params: Any = KeeperParams()
    # Commander 18.2.2 (KC-1617): ssl_verify=None means verify using default trust store.
    assert params.ssl_verify is None
    assert params.ssl_verify is not False

    # TrashObservation remains cleanly usable alongside Commander 18.2.2.
    verified = TrashObservation.verified_records(
        ({"keeper_uid": "TRASH_UID_1", "title": "old-rec", "status": "record"},)
    )
    assert verified.verified is True
    assert len(verified.records) == 1
    assert verified.records[0]["keeper_uid"] == "TRASH_UID_1"

    unavailable = TrashObservation.unavailable("network timeout")
    assert unavailable.verified is False
    assert unavailable.error == "network timeout"
    assert isinstance(
        LiveRecord(keeper_uid="REC_1", title="t", resource_type="propertyFile", payload={}),
        LiveRecord,
    )
