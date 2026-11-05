"""Unit tests for M3b maintainability extractions: _diff_helpers, _validate_stages, and report helpers."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import MagicMock, patch

import click
import pytest
from click.testing import CliRunner

from keeper_manifest.cli import _validate_stages, cmd_report, cmd_validate
from keeper_manifest.cli._report import vault_health
from keeper_manifest.cli.main import cli
from keeper_manifest.core import _diff_helpers as core_diff_helpers
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.vault import _diff_helpers as vault_diff_helpers
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import (
    MANAGER_NAME,
    MARKER_FIELD_LABEL,
    MARKER_VERSION,
    encode_marker,
)

# ---------------------------------------------------------------------------
# F17: _diff_helpers tests
# ---------------------------------------------------------------------------


def test_core_diff_helpers_reexports_all_expected_symbols() -> None:
    """keeper_manifest.core._diff_helpers re-exports both core.diff_helpers and vault._diff_helpers."""
    for name in (
        "MARKER_FIELD_LABEL",
        "_DEFAULT_WRAPPER_KEYS",
        "_block_rows",
        "_check_marker_supported",
        "_duplicates",
        "_extract_live_marker",
        "_extract_uid_ref",
        "_field_delta",
        "_live_keeper_uid",
        "_live_rows",
        "_managed_by_manifest",
        "_marker_value",
        "_normalise_value",
        "_payload_for_delta",
        "_role_action_from_readback",
        "_roles_from_readback",
        "_unwrap_row_payload",
        "_with_encoded_marker",
    ):
        assert hasattr(core_diff_helpers, name), f"Missing {name} on core._diff_helpers"


def test_check_marker_supported_accepts_current_and_foreign_rejects_unknown_version() -> None:
    vault_diff_helpers._check_marker_supported(
        {"manager": MANAGER_NAME, "version": MARKER_VERSION},
        uid_ref="u-1",
    )
    vault_diff_helpers._check_marker_supported(
        {"manager": "other-tool", "version": "99.0"},
        uid_ref="u-1",
    )
    with pytest.raises(OwnershipError, match="not supported by core"):
        vault_diff_helpers._check_marker_supported(
            {"manager": MANAGER_NAME, "version": "2.0"},
            uid_ref="u-1",
        )


def test_extract_live_marker_from_mapping_variants() -> None:
    marker_dict = {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "manifest": "m-1",
        "uid_ref": "r-1",
    }
    row_with_marker = {"keeper_uid": "K1", "marker": marker_dict}
    assert vault_diff_helpers._extract_live_marker(row_with_marker) == marker_dict

    encoded = encode_marker(uid_ref="r-2", manifest="m-2", resource_type="login")
    row_with_custom_list = {
        "keeper_uid": "K2",
        "custom_fields": [{"label": MARKER_FIELD_LABEL, "value": encoded}],
    }
    extracted = vault_diff_helpers._extract_live_marker(row_with_custom_list)
    assert extracted is not None
    assert extracted["manifest"] == "m-2"
    assert extracted["uid_ref"] == "r-2"

    # When include_custom_fields=False, custom_fields is ignored
    assert (
        vault_diff_helpers._extract_live_marker(
            row_with_custom_list, include_custom_fields=False
        )
        is None
    )

    row_with_custom_mapping = {
        "keeper_uid": "K3",
        "custom": {MARKER_FIELD_LABEL: encoded},
    }
    extracted_map = vault_diff_helpers._extract_live_marker(row_with_custom_mapping)
    assert extracted_map is not None
    assert extracted_map["uid_ref"] == "r-2"


def test_managed_by_manifest_checks_manager_and_manifest_name() -> None:
    marker = {
        "manager": MANAGER_NAME,
        "version": MARKER_VERSION,
        "manifest": "my-manifest",
    }
    assert (
        vault_diff_helpers._managed_by_manifest(
            marker, uid_ref="u-1", manifest_name="my-manifest", resource_type="folder"
        )
        is True
    )
    assert (
        vault_diff_helpers._managed_by_manifest(
            marker, uid_ref="u-1", manifest_name="other-manifest", resource_type="folder"
        )
        is False
    )
    assert (
        vault_diff_helpers._managed_by_manifest(
            {"manager": "other", "version": MARKER_VERSION},
            uid_ref="u-1",
            manifest_name="my-manifest",
            resource_type="folder",
        )
        is False
    )
    assert (
        vault_diff_helpers._managed_by_manifest(
            None, uid_ref="u-1", manifest_name="my-manifest", resource_type="folder"
        )
        is False
    )


def test_live_keeper_uid_and_unwrap_row_payload() -> None:
    row_wrapped = {
        "record_uid": "UID-REC",
        "title": "Top Title",
        "payload": {"login": "bob"},
    }
    assert (
        vault_diff_helpers._live_keeper_uid(row_wrapped, ("record_uid",)) == "UID-REC"
    )
    assert vault_diff_helpers._unwrap_row_payload(row_wrapped, ("title",)) == {
        "login": "bob",
        "title": "Top Title",
    }

    row_flat = {
        "keeper_uid": "UID-FLAT",
        "title": "Flat",
        "resource_type": "login",
        "custom_fields": [{"k": "v"}],
        "domain": "example.com",
    }
    assert vault_diff_helpers._unwrap_row_payload(row_flat) == {"domain": "example.com"}
    assert vault_diff_helpers._live_keeper_uid({"keeper_uid": ""}, truthy_only=True) is None
    assert vault_diff_helpers._live_keeper_uid({"keeper_uid": ""}, truthy_only=False) == ""


def test_extract_uid_ref_and_with_encoded_marker() -> None:
    assert vault_diff_helpers._extract_uid_ref({"uid_ref": "ref-1"}) == "ref-1"
    assert vault_diff_helpers._extract_uid_ref({}, {"uid_ref": "ref-2"}) == "ref-2"
    assert vault_diff_helpers._extract_uid_ref({}) is None

    payload = {"title": "Item"}
    stamped = vault_diff_helpers._with_encoded_marker(
        payload,
        uid_ref="uid-1",
        manifest_name="man-1",
        resource_type="sharing_folder",
    )
    assert "marker" in stamped
    decoded = vault_diff_helpers._marker_value(stamped["marker"])
    assert decoded is not None
    assert decoded["uid_ref"] == "uid-1"
    assert decoded["manifest"] == "man-1"


# ---------------------------------------------------------------------------
# F18: _validate_stages tests
# ---------------------------------------------------------------------------


def test_diff_counts_basic_and_extended() -> None:
    changes = [
        Change(kind=ChangeKind.CREATE, uid_ref="c1", resource_type="r", title="t"),
        Change(kind=ChangeKind.UPDATE, uid_ref="u1", resource_type="r", title="t"),
        Change(kind=ChangeKind.DELETE, uid_ref="d1", resource_type="r", title="t"),
        Change(kind=ChangeKind.CONFLICT, uid_ref="x1", resource_type="r", title="t"),
        Change(kind=ChangeKind.NOOP, uid_ref="n1", resource_type="r", title="t"),
        Change(kind=ChangeKind.SKIP, uid_ref="s1", resource_type="r", title="t"),
    ]
    assert _validate_stages._diff_counts_basic(changes) == (1, 1, 1, 1)
    assert _validate_stages._diff_counts_extended(changes) == (1, 1, 1, 1, 1, 1)


def test_canonical_yaml_helpers() -> None:
    dumped = _validate_stages._canonical_yaml_dump({"b": 1, "a": 2})
    assert "b: 1" in dumped
    assert "a: 2" in dumped

    out: dict[str, Any] = {"valid": True}
    _validate_stages._attach_canonical_yaml(out, {"a": 1})
    assert "a: 1" in out["canonical_yaml"]


def test_pam_stage4_gateway_check_variants() -> None:
    manifest = MagicMock()
    gw = MagicMock()
    gw.mode = "reference_existing"
    gw.keeper_uid = None
    gw.name = "Gateway One"
    manifest.gateways = [gw]

    live_ok = [
        LiveRecord(
            keeper_uid="GW-UID-1",
            title="Gateway One",
            resource_type="gateway",
            payload={},
            marker=None,
        )
    ]
    assert (
        _validate_stages._pam_stage4_gateway_check(manifest, live_ok, as_json=True)
        is False
    )
    assert (
        _validate_stages._pam_stage4_gateway_check(manifest, [], as_json=True)
        is True
    )


def test_validate_stages_resolves_monkeypatched_cmd_validate_symbols(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_validate_stages resolves CommanderCliProvider and _make_provider via cmd_validate."""
    sentinel_provider = object()
    monkeypatch.setattr(cmd_validate, "CommanderCliProvider", lambda *a, **kw: sentinel_provider)
    assert _validate_stages.CommanderCliProvider() is sentinel_provider


# ---------------------------------------------------------------------------
# F19: cmd_report & vault_health tests
# ---------------------------------------------------------------------------


def test_report_external_roles_table_format() -> None:
    runner = CliRunner()
    fake_roles = [
        {"enterprise_role_id": 101, "name": "Keeper Administrator", "node_id": 10},
        {"role_id": "202", "displayname": "Auditor", "node_id": "20"},
    ]
    with patch("keeper_manifest.cli.main._make_provider_from_ctx") as mock_factory:
        fake_provider = MagicMock()
        fake_provider.discover_enterprise_for_target_mc.return_value = {"roles": fake_roles}
        mock_factory.return_value = fake_provider

        result = runner.invoke(
            cli,
            ["report", "external-roles", "--target-mc", "acme-mc", "--format", "table"],
        )

    assert result.exit_code == 0, result.output
    assert "Target MC: acme-mc (2 role(s))" in result.output
    assert "ROLE_ID" in result.output
    assert "Keeper Administrator" in result.output
    assert "Auditor" in result.output


def test_parse_commander_json_rows_shared_helper() -> None:
    raw_list = json.dumps([{"record_uid": "R1"}, "scalar-item", {"record_uid": "R2"}])
    assert vault_health._parse_list_records(raw_list) == [
        {"record_uid": "R1"},
        {"value": "scalar-item"},
        {"record_uid": "R2"},
    ]

    raw_wrapped_sf = json.dumps({"shared_folders": [{"shared_folder_uid": "SF1"}]})
    assert vault_health._parse_shared_folder_list(raw_wrapped_sf) == [
        {"shared_folder_uid": "SF1"}
    ]

    with pytest.raises(CapabilityError, match="list-records returned non-JSON stdout"):
        vault_health._parse_list_records("{not-valid-json")

    with pytest.raises(
        CapabilityError,
        match="shared-folder-list JSON object did not contain shared_folders/items/rows",
    ):
        vault_health._parse_shared_folder_list(json.dumps({"unexpected_key": 123}))


def test_build_summary_and_value_indicates_weak() -> None:
    records = [
        {"issues": ["orphan", "weak_password"]},
        {"issues": ["weak_password", "reused_password"]},
    ]
    summary = vault_health._build_summary(
        total_records=5,
        records=records,
        record_count_by_type={"login": 5},
        shared_folder_count=2,
    )
    assert summary["total_records"] == 5
    assert summary["flagged_records"] == 2
    assert summary["orphan_record_count"] == 1
    assert summary["weak_password_records"] == 2
    assert summary["reused_password_records"] == 1
    assert summary["shared_folder_count"] == 2

    assert vault_health._value_indicates_weak(0, numeric_score=True) is True
    assert vault_health._value_indicates_weak(2, numeric_score=True) is True
    assert vault_health._value_indicates_weak(40, numeric_score=True) is True
    assert vault_health._value_indicates_weak(41, numeric_score=True) is False
    assert vault_health._value_indicates_weak(-1, numeric_score=True) is False
    assert vault_health._value_indicates_weak(0, numeric_score=False) is False
    assert vault_health._value_indicates_weak(1, numeric_score=False) is True


def test_json_compat_option_does_not_pass_as_json_kwarg() -> None:
    @click.command()
    @cmd_report._json_compat_option("Emit JSON")
    def sample_cmd() -> None:
        click.echo("ok")

    runner = CliRunner()
    res = runner.invoke(sample_cmd, ["--json"])
    assert res.exit_code == 0
    assert res.output.strip() == "ok"
