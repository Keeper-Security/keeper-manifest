"""keeper-vault.v1 typed models (PR-V1)."""

from __future__ import annotations

from typing import cast

import pytest

from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.manifest import load_declarative_manifest_string
from keeper_manifest.core.vault_models import (
    VAULT_FAMILY,
    VaultManifestV1,
    VaultRecord,
    load_vault_manifest,
)


def test_vault_manifest_empty_roundtrip() -> None:
    doc = {"schema": "keeper-vault.v1", "records": []}
    m = load_vault_manifest(doc)
    assert m.vault_schema == VAULT_FAMILY
    assert m.records == []
    assert m.iter_uid_refs() == []


def test_vault_manifest_login_ok() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "rec.login-one",
                "type": "login",
                "title": "Lab Login",
                "fields": [{"type": "login", "label": "Login", "value": ["x"]}],
            }
        ],
    }
    m = load_vault_manifest(doc)
    assert len(m.records) == 1
    assert m.records[0].uid_ref == "rec.login-one"
    assert m.iter_uid_refs() == [("rec.login-one", "login")]


@pytest.mark.parametrize(
    "rtype",
    [
        "pamMachine",
        "PamMachine",
        "  pamMachine  ",
        "PAMMACHINE",
        "pamCloudResource",
        "pamcloudresource",
    ],
)
def test_vault_manifest_rejects_pam_machine_variants(rtype: str) -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [{"uid_ref": "a", "type": rtype, "title": "nope"}],
    }
    with pytest.raises(SchemaError, match="is a PAM type"):
        load_vault_manifest(doc)


def test_load_vault_manifest_rejects_pam_document() -> None:
    doc = {"version": "1", "name": "pam-only", "resources": []}
    with pytest.raises(SchemaError, match="pam-environment"):
        load_vault_manifest(doc)


def test_vault_record_model_direct() -> None:
    r = VaultRecord(uid_ref="r1", type="login", title="t")
    assert r.uid_ref == "r1"


def test_vault_record_optional_fields_default_to_none_and_empty_lists() -> None:
    r = VaultRecord(uid_ref="r1", type="login", title="t")
    assert r.folder_ref is None
    assert r.notes is None
    assert r.keeper_uid is None
    assert r.fields == []
    assert r.custom == []


def test_vault_record_accepts_empty_optional_nested_name_value() -> None:
    r = VaultRecord(
        uid_ref="r1",
        type="passport",
        title="Passport",
        fields=[{"type": "name", "value": [{}]}],
    )
    assert r.fields[0]["value"] == [{}]


def test_vault_record_rejects_extra_key_in_typed_nested_value() -> None:
    with pytest.raises(Exception):
        VaultRecord(
            uid_ref="r1",
            type="serverCredentials",
            title="Server",
            fields=[{"type": "host", "value": [{"hostName": "srv", "unexpected": True}]}],
        )


def test_vault_record_custom_rejects_deep_nested_value() -> None:
    with pytest.raises(Exception):
        VaultRecord(
            uid_ref="r1",
            type="login",
            title="Login",
            custom=[{"key": "deep", "value": {"outer": {"inner": "not allowed"}}}],
        )


def test_custom_record_type_accepts_standard_field_without_profile_check() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "custom.r1",
                "type": "adminDefinedRecord",
                "title": "Custom",
                "fields": [{"type": "host", "value": [{"hostName": "srv", "port": "22"}]}],
            }
        ],
    }
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "adminDefinedRecord"


def test_file_ref_alias_counts_for_file_record_profile() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "file.r1",
                "type": "file",
                "title": "Attachment",
                "fields": [{"type": "file_ref", "value": [{"uid_ref": "attach.1"}]}],
            }
        ],
    }
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].fields[0]["type"] == "file_ref"


def test_load_vault_manifest_wraps_field_profile_error_as_schema_error() -> None:
    doc = {
        "schema": "keeper-vault.v1",
        "records": [
            {
                "uid_ref": "ssh.bad",
                "type": "sshKeys",
                "title": "Bad SSH",
                "fields": [{"type": "fileRef", "value": []}],
            }
        ],
    }
    with pytest.raises(SchemaError, match="does not allow"):
        load_vault_manifest(doc)


def test_load_declarative_manifest_string_vault() -> None:
    raw = '{"schema": "keeper-vault.v1", "records": []}'
    m = cast(VaultManifestV1, load_declarative_manifest_string(raw, suffix=".json"))
    assert m.vault_schema == VAULT_FAMILY
    assert m.records == []


def test_vault_record_accepts_labels_toggle() -> None:
    r = VaultRecord(uid_ref="r1", type="login", title="t", labels=True)
    assert r.labels is True
