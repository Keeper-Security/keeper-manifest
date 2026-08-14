"""Characterization tests for the current manifest loader pipeline."""

from __future__ import annotations

import pytest

from keeper_manifest.core import build_graph, execution_order
from keeper_manifest.core.errors import RefError
from keeper_manifest.core.manifest import (
    load_manifest_string,
    read_manifest_document_string,
)
from keeper_manifest.core.schema import PAM_FAMILY, validate_manifest

_PAM_WITH_ALIASES = """version: "1"
name: char-project
shared_folders:
  users:
    uid_ref: sf.users
    manage_users: true
    manage_records: true
    can_edit: true
    can_share: true
  resources:
    uid_ref: sf.resources
    manage_users: true
    manage_records: true
    can_edit: true
    can_share: true
gateways:
  - uid_ref: gw.main
    name: Gateway
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg.main
    environment: local
    title: Config
    gateway: gw.main
resources:
  - uid_ref: res.host
    type: pamMachine
    title: Host
    pam_config: cfg.main
    shared_folder: resources
    hostname: 192.0.2.10
    pam_settings:
      connection:
        administrative_credentials: user.root
    users:
      - uid_ref: user.root
        type: pamUser
        title: root
        login: root
"""


def test_loader_canonicalizes_aliases_then_typed_validation_accepts_valid_pam() -> None:
    document = read_manifest_document_string(_PAM_WITH_ALIASES)

    assert validate_manifest(document) == PAM_FAMILY
    assert document["pam_configurations"][0]["gateway_uid_ref"] == "gw.main"
    resource = document["resources"][0]
    assert resource["host"] == "192.0.2.10"
    assert resource["pam_configuration_uid_ref"] == "cfg.main"
    connection = resource["pam_settings"]["connection"]
    assert connection["administrative_credentials_uid_ref"] == "user.root"

    manifest = load_manifest_string(_PAM_WITH_ALIASES)
    assert manifest.name == "char-project"
    assert execution_order(build_graph(manifest)) == [
        "sf.users",
        "sf.resources",
        "gw.main",
        "cfg.main",
        "res.host",
        "user.root",
    ]


def test_uid_ref_resolution_current_error_for_missing_canonicalized_ref() -> None:
    raw = _PAM_WITH_ALIASES.replace("pam_config: cfg.main", "pam_config: cfg.missing")
    manifest = load_manifest_string(raw)

    with pytest.raises(RefError) as exc_info:
        build_graph(manifest)

    assert "[uid_ref=res.host]" in str(exc_info.value)
    assert "cfg.missing" in str(exc_info.value)
    assert "fix the uid_ref" in str(exc_info.value)


def test_yaml_alias_limit_is_checked_before_schema_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("KEEPER_MANIFEST_MAX_YAML_ALIASES", "1")
    raw = """schema: keeper-vault.v1
records:
  - &login
    uid_ref: rec.one
    type: login
    title: One
  - *login
  - *login
"""

    with pytest.raises(ValueError, match=r"contains 2 aliases \(max 1\)"):
        read_manifest_document_string(raw)
