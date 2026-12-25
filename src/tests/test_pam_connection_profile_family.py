from __future__ import annotations

import pytest

from keeper_manifest.core.connection_profile_diff import compute_connection_profile_diff
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.models_connection_profile import PamConnectionProfileManifestV1
from keeper_manifest.core.schema import load_schema_for_family


def _connection_profile_manifest() -> PamConnectionProfileManifestV1:
    return PamConnectionProfileManifestV1.model_validate(
        {
            "schema": "pam-connection-profile.v1",
            "name": "connection-profiles",
            "profiles": [
                {
                    "uid_ref": "profile.ssh-admin",
                    "name": "SSH Admin",
                    "protocol": "ssh",
                    "record_uid_ref": "keeper-vault:records:REC_UID",
                    "ssh": {"port": 2222},
                    "recording_quality": "high",
                }
            ],
        }
    )


def test_pam_connection_profile_schema_loads() -> None:
    blob = load_schema_for_family("pam-connection-profile.v1")

    assert blob["title"]
    assert blob["properties"]["schema"]["const"] == "pam-connection-profile.v1"
    assert blob["x-keeper-live-proof"]["status"] in (
        "partial",
        "wired",
        "partial-live",
        "live-proven",
        "supported",
    )


def test_pam_connection_profile_empty_live_state_returns_create_plan() -> None:
    changes = compute_connection_profile_diff(
        _connection_profile_manifest(),
        live={},
        manifest_name="connection-profiles",
    )

    assert [change.kind for change in changes] == [ChangeKind.CREATE]
    assert changes[0].resource_type == "pam_connection_profile"
    assert changes[0].after["record_uid_ref"] == "keeper-vault:records:REC_UID"


def test_pam_connection_profile_matching_state_returns_noop() -> None:
    changes = compute_connection_profile_diff(
        _connection_profile_manifest(),
        live={
            "REC_UID": {
                "record_uid": "REC_UID",
                "protocol": "ssh",
                "port": 2222,
            }
        },
        manifest_name="connection-profiles",
    )

    assert [change.kind for change in changes] == [ChangeKind.NOOP]
    assert changes[0].keeper_uid == "REC_UID"
    assert changes[0].reason == "no drift"


def test_profile_false_boolean_readback_is_compared():
    manifest = PamConnectionProfileManifestV1.model_validate(
        {
            "schema": "pam-connection-profile.v1",
            "name": "profiles",
            "profiles": [
                {
                    "uid_ref": "profile",
                    "name": "Profile",
                    "protocol": "ssh",
                    "record_uid_ref": "UID",
                    "key_events": False,
                }
            ],
        }
    )
    changes = compute_connection_profile_diff(
        manifest, {"UID": {"record_uid": "UID", "protocol": "ssh", "key_events": True}}
    )
    assert changes[0].kind is ChangeKind.UPDATE


def test_profile_nested_unknown_fields_rejected_by_model_and_schema():
    import jsonschema
    import pytest
    from pydantic import ValidationError

    from keeper_manifest.core.models_connection_profile import PamConnectionProfile

    with pytest.raises(ValidationError):
        PamConnectionProfile(name="SSH", protocol="ssh", ssh={"host_key_cheking": False})
    schema = load_schema_for_family("pam-connection-profile.v1")
    document = {
        "schema": "pam-connection-profile.v1",
        "name": "profiles",
        "profiles": [{"name": "SSH", "protocol": "ssh", "ssh": {"host_key_cheking": False}}],
    }
    assert list(jsonschema.Draft202012Validator(schema).iter_errors(document))


def test_explicit_recording_quality_off_cannot_be_noop_against_recording_on():
    manifest = PamConnectionProfileManifestV1.model_validate(
        {
            "schema": "pam-connection-profile.v1",
            "name": "profiles",
            "profiles": [
                {
                    "uid_ref": "profile",
                    "name": "Profile",
                    "protocol": "ssh",
                    "record_uid_ref": "UID",
                    "recording_quality": "off",
                }
            ],
        }
    )
    assert (
        compute_connection_profile_diff(
            manifest, {"UID": {"record_uid": "UID", "protocol": "ssh", "recording": True}}
        )[0].kind
        is ChangeKind.UPDATE
    )
    from keeper_manifest.core.diff import Change
    from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
        _connection_profile_command_kwargs,
    )

    assert (
        _connection_profile_command_kwargs(
            Change(
                ChangeKind.UPDATE,
                "profile",
                "pam_connection_profile",
                "Profile",
                keeper_uid="UID",
                after={"recording_quality": "off"},
            )
        )["recording"]
        == "off"
    )


def test_profile_reference_fields_survive_manifest_alias_normalization(tmp_path):
    from keeper_manifest.core.manifest import load_declarative_manifest

    path = tmp_path / "profile.yaml"
    path.write_text("""schema: pam-connection-profile.v1
name: reference-contract
profiles:
  - name: ssh
    protocol: ssh
    pam_config_uid_ref: CFG
    launch_credentials: USER
""")
    loaded = load_declarative_manifest(path)
    assert loaded.profiles[0].pam_config_uid_ref == "CFG"
    assert loaded.profiles[0].launch_credentials == "USER"


@pytest.mark.parametrize(
    "field,attribute,readback",
    [
        ("launch_credentials", "launch_credentials", "launch_user_uid_ref"),
        ("launch_credentials_uid_ref", "launch_credentials", "launch_user_uid_ref"),
        ("pam_config_uid_ref", "pam_config_uid_ref", "pam_config_uid_ref"),
        ("pam_configuration_uid_ref", "pam_config_uid_ref", "pam_config_uid_ref"),
    ],
)
def test_profile_raw_and_canonical_reference_spellings_preserve_intent(field, attribute, readback):
    from keeper_manifest.core.schema import validate_manifest
    from keeper_manifest.providers._commander_mixins.workflow_epm_workflow import (
        _connection_profile_command_kwargs,
    )

    document = {
        "schema": "pam-connection-profile.v1",
        "name": "references",
        "profiles": [{"name": "SSH", "protocol": "ssh", "record_uid_ref": "REC", field: "REF"}],
    }
    assert validate_manifest(document) == "pam-connection-profile.v1"
    manifest = PamConnectionProfileManifestV1.model_validate(document)
    assert getattr(manifest.profiles[0], attribute) == "REF"
    change = compute_connection_profile_diff(
        manifest, {"REC": {"record_uid": "REC", "protocol": "ssh"}}
    )[0]
    assert change.kind is ChangeKind.UPDATE
    assert change.after[attribute] == "REF"
    assert (
        _connection_profile_command_kwargs(change)[
            "launch_user" if readback == "launch_user_uid_ref" else "config"
        ]
        == "REF"
    )
    assert (
        compute_connection_profile_diff(
            manifest, {"REC": {"record_uid": "REC", "protocol": "ssh", readback: "REF"}}
        )[0].kind
        is ChangeKind.NOOP
    )


@pytest.mark.parametrize(
    "original,canonical",
    [
        ("launch_credentials", "launch_credentials_uid_ref"),
        ("pam_config_uid_ref", "pam_configuration_uid_ref"),
    ],
)
@pytest.mark.parametrize("second", ["SAME", "DIFFERENT"])
def test_profile_duplicate_aliases_rejected_by_schema_model_and_cli(
    tmp_path, original, canonical, second
):
    import json

    from click.testing import CliRunner
    from pydantic import ValidationError

    from keeper_manifest.cli import main
    from keeper_manifest.cli.main import EXIT_SCHEMA
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.schema import validate_manifest

    document = {
        "schema": "pam-connection-profile.v1",
        "name": "references",
        "profiles": [{"name": "SSH", "protocol": "ssh", original: "SAME", canonical: second}],
    }
    with pytest.raises(SchemaError):
        validate_manifest(document)
    with pytest.raises(ValidationError):
        PamConnectionProfileManifestV1.model_validate(document)
    path = tmp_path / "duplicate.json"
    path.write_text(json.dumps(document))
    result = CliRunner().invoke(main, ["--provider", "mock", "plan", str(path), "--json"])
    assert result.exit_code == EXIT_SCHEMA
    assert "alias" in result.output.lower()


@pytest.mark.parametrize(
    "field",
    [
        "launch_credentials",
        "launch_credentials_uid_ref",
        "pam_config_uid_ref",
        "pam_configuration_uid_ref",
        "launch_credential",
    ],
)
def test_profile_reference_spellings_reject_malformed_or_unknown_fields(field):
    from pydantic import ValidationError

    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.schema import validate_manifest

    document = {
        "schema": "pam-connection-profile.v1",
        "name": "references",
        "profiles": [{"name": "SSH", "protocol": "ssh", field: {"bad": "shape"}}],
    }
    with pytest.raises(SchemaError):
        validate_manifest(document)
    with pytest.raises(ValidationError):
        PamConnectionProfileManifestV1.model_validate(document)


@pytest.mark.parametrize(
    "first,second",
    [
        ("pam_config", "pam_configuration_uid_ref"),
        ("pam_config_uid", "pam_config_uid_ref"),
        ("pam_configuration_uid", "pam_config"),
    ],
)
def test_profile_existing_loader_aliases_cannot_overwrite_each_other(first, second):
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.normalize import canonicalize

    document = {"schema": "pam-connection-profile.v1", "profiles": [{first: "CFG", second: "CFG"}]}
    with pytest.raises(SchemaError, match="alias"):
        canonicalize(document)
    # The profile-specific guard leaves existing other-family behavior unchanged.
    document["schema"] = "pam-environment.v1"
    assert canonicalize(document)["profiles"][0] == {"pam_configuration_uid_ref": "CFG"}
