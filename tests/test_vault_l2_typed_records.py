"""keeper-vault.v1 L2 typed record coverage."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from keeper_manifest.cli.main import _plan_to_dict
from keeper_manifest.core import (
    build_plan,
    compute_vault_diff,
    load_vault_manifest,
    vault_record_apply_order,
)
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.redact import REDACTED
from keeper_manifest.providers import MockProvider


def _field(field_type: str, label: str, value: Any) -> dict[str, Any]:
    return {"type": field_type, "label": label, "value": [value]}


def _file_ref(name: str) -> dict[str, str]:
    return {
        "uid_ref": f"att.{name.rsplit('.', 1)[0]}",
        "name": name,
        "mime_type": "application/octet-stream",
        "content_sha256": "a" * 64,
    }


_L2_CASES: list[tuple[str, list[dict[str, Any]], list[dict[str, Any]]]] = [
    (
        "bankAccount",
        [
            _field(
                "bankAccount",
                "Bank Account",
                {
                    "accountType": "Checking",
                    "routingNumber": "<routing-number>",
                    "accountNumber": "<account-number>",
                },
            )
        ],
        [
            _field(
                "bankAccount",
                "Bank Account",
                {
                    "accountType": "Savings",
                    "routingNumber": "<routing-number>",
                    "accountNumber": "<account-number>",
                },
            )
        ],
    ),
    (
        "address",
        [_field("address", "Postal Address", {"street1": "1 Example St", "city": "London"})],
        [_field("address", "Postal Address", {"street1": "2 Example St", "city": "London"})],
    ),
    (
        "paymentCard",
        [
            _field(
                "paymentCard",
                "Payment Card",
                {
                    "cardNumber": "<card-number>",
                    "cardExpirationDate": "01/2099",
                    "cardSecurityCode": "<cvv>",
                },
            )
        ],
        [
            _field(
                "paymentCard",
                "Payment Card",
                {
                    "cardNumber": "<card-number>",
                    "cardExpirationDate": "02/2099",
                    "cardSecurityCode": "<cvv>",
                },
            )
        ],
    ),
    (
        "contact",
        [_field("name", "Name", {"first": "Alex", "last": "Example"})],
        [_field("name", "Name", {"first": "Alex", "last": "Updated"})],
    ),
    (
        "ssnCard",
        [_field("secret", "SSN", "<ssn>")],
        [_field("secret", "SSN", "<updated-ssn>")],
    ),
    (
        "healthInsurance",
        [_field("secret", "Member Number", "<member-number>")],
        [_field("secret", "Member Number", "<updated-member-number>")],
    ),
    (
        "photo",
        [_field("fileRef", "Photo", _file_ref("photo-a.jpg"))],
        [_field("fileRef", "Photo", _file_ref("photo-b.jpg"))],
    ),
    (
        "file",
        [_field("fileRef", "File", _file_ref("doc-a.pdf"))],
        [_field("fileRef", "File", _file_ref("doc-b.pdf"))],
    ),
    (
        "generalNote",
        [_field("multiline", "Note", "first line\nsecond line")],
        [_field("multiline", "Note", "updated first line\nsecond line")],
    ),
]

_CASE_IDS = [record_type for record_type, _, _ in _L2_CASES]


def _doc(record_type: str, fields: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": f"vault.l2.{record_type}",
                "type": record_type,
                "title": f"{record_type} record",
                "fields": copy.deepcopy(fields),
            }
        ],
    }


def _marker(record_type: str) -> dict[str, str]:
    return encode_marker(
        uid_ref=f"vault.l2.{record_type}",
        manifest="l2-fixture",
        resource_type=record_type,
    )


def _live(record_type: str, fields: list[dict[str, Any]]) -> LiveRecord:
    return LiveRecord(
        keeper_uid=f"uid-{record_type}",
        title=f"{record_type} record",
        resource_type=record_type,
        payload={
            "type": record_type,
            "title": f"{record_type} record",
            "fields": copy.deepcopy(fields),
        },
        marker=_marker(record_type),
    )


@pytest.mark.parametrize(("record_type", "fields", "updated_fields"), _L2_CASES, ids=_CASE_IDS)
def test_l2_record_type_validates(
    record_type: str,
    fields: list[dict[str, Any]],
    updated_fields: list[dict[str, Any]],
) -> None:
    del updated_fields

    manifest = load_vault_manifest(_doc(record_type, fields))

    assert manifest.records[0].type == record_type
    assert manifest.records[0].fields == fields


@pytest.mark.parametrize(("record_type", "fields", "updated_fields"), _L2_CASES, ids=_CASE_IDS)
def test_l2_record_type_rejects_disallowed_fields(
    record_type: str,
    fields: list[dict[str, Any]],
    updated_fields: list[dict[str, Any]],
) -> None:
    del fields, updated_fields

    with pytest.raises(SchemaError, match="does not allow"):
        load_vault_manifest(_doc(record_type, [_field("host", "Host", {"hostName": "host"})]))


@pytest.mark.parametrize(("record_type", "fields", "updated_fields"), _L2_CASES, ids=_CASE_IDS)
def test_l2_record_type_diff_detects_field_change(
    record_type: str,
    fields: list[dict[str, Any]],
    updated_fields: list[dict[str, Any]],
) -> None:
    manifest = load_vault_manifest(_doc(record_type, updated_fields))

    rows = compute_vault_diff(manifest, [_live(record_type, fields)], manifest_name="l2-fixture")
    updates = [row for row in rows if row.kind is ChangeKind.UPDATE]

    assert len(updates) == 1
    assert updates[0].before == {"fields": fields}
    assert updates[0].after == {"fields": updated_fields}


@pytest.mark.parametrize(("record_type", "fields", "updated_fields"), _L2_CASES, ids=_CASE_IDS)
def test_l2_record_type_mock_apply_replans_clean(
    record_type: str,
    fields: list[dict[str, Any]],
    updated_fields: list[dict[str, Any]],
) -> None:
    del updated_fields
    manifest = load_vault_manifest(_doc(record_type, fields))
    provider = MockProvider("l2-fixture")
    order = vault_record_apply_order(manifest)

    create_rows = compute_vault_diff(manifest, provider.discover(), manifest_name="l2-fixture")
    outcomes = provider.apply_plan(build_plan("l2-fixture", create_rows, order))
    replan_rows = compute_vault_diff(manifest, provider.discover(), manifest_name="l2-fixture")

    assert [row.kind for row in create_rows] == [ChangeKind.CREATE]
    assert [outcome.action for outcome in outcomes] == ["create"]
    assert [row.kind for row in replan_rows] == [ChangeKind.NOOP]


@pytest.mark.parametrize(
    ("record_type", "fields", "secret_token"),
    [
        ("bankAccount", _L2_CASES[0][1], "<account-number>"),
        ("paymentCard", _L2_CASES[2][1], "<card-number>"),
        ("ssnCard", _L2_CASES[4][1], "<ssn>"),
        ("healthInsurance", _L2_CASES[5][1], "<member-number>"),
        ("photo", _L2_CASES[6][1], "photo-a.jpg"),
        ("file", _L2_CASES[7][1], "doc-a.pdf"),
    ],
)
def test_l2_secret_class_fields_are_redacted(
    record_type: str,
    fields: list[dict[str, Any]],
    secret_token: str,
) -> None:
    manifest = load_vault_manifest(_doc(record_type, fields))
    rows = compute_vault_diff(manifest, [], manifest_name="l2-fixture")
    plan = build_plan("l2-fixture", rows, vault_record_apply_order(manifest))

    rendered = _plan_to_dict(plan)
    rendered_json = json.dumps(rendered, sort_keys=True)

    assert secret_token not in rendered_json
    assert REDACTED in rendered_json


@pytest.mark.parametrize(
    ("manifest_type", "live_type"),
    [("paymentCard", "bankCard"), ("generalNote", "encryptedNotes")],
)
def test_l2_commander_record_type_aliases_normalize_for_diff(
    manifest_type: str,
    live_type: str,
) -> None:
    fields = next(case_fields for rt, case_fields, _ in _L2_CASES if rt == manifest_type)
    manifest = load_vault_manifest(_doc(manifest_type, fields))
    live = _live(manifest_type, fields)
    live = LiveRecord(
        keeper_uid=live.keeper_uid,
        title=live.title,
        resource_type=live_type,
        payload={**live.payload, "type": live_type},
        marker=live.marker,
    )

    rows = compute_vault_diff(manifest, [live], manifest_name="l2-fixture")

    assert [row.kind for row in rows] == [ChangeKind.NOOP]
