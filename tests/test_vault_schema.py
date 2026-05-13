"""— vault schema tests for native Keeper record types.

Verifies that the 7 newly-native record types (sshKeys, databaseCredentials,
serverCredentials, softwareLicense, passport, driverLicense, membership) are
accepted by the keeper-vault.v1 schema and that unsupported types still fall
back cleanly to login via the documented alias.
"""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.vault_models import VaultManifestV1


def _minimal_vault_doc(**extra: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {"schema": "keeper-vault.v1"}
    doc.update(extra)
    return doc


def _vault_record(
    uid_ref: str,
    record_type: str,
    title: str,
    fields: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    rec: dict[str, Any] = {"uid_ref": uid_ref, "type": record_type, "title": title}
    if fields is not None:
        rec["fields"] = fields
    return rec


# ---------------------------------------------------------------------------
# native type acceptance
# ---------------------------------------------------------------------------


def test_sshkeys_record_type_accepted() -> None:
    """sshKeys record with a keyPair field must validate successfully."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="ssh.key.1",
                record_type="sshKeys",
                title="Dev SSH Key",
                fields=[
                    {
                        "type": "keyPair",
                        "value": [
                            {"publicKey": "ssh-ed25519 AAAA...", "privateKey": "-----BEGIN..."}
                        ],
                    }
                ],
            )
        ]
    )
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "sshKeys"


def test_database_credentials_record_type_accepted() -> None:
    """databaseCredentials record with host + login + password fields must validate."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="db.creds.prod",
                record_type="databaseCredentials",
                title="Production DB",
                fields=[
                    {"type": "host", "value": [{"hostName": "db.example.com", "port": 5432}]},
                    {"type": "login", "value": ["dbadmin"]},
                    {"type": "password", "value": ["s3cret"]},
                ],
            )
        ]
    )
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "databaseCredentials"


def test_server_credentials_record_type_accepted() -> None:
    """serverCredentials with host + login + url fields must validate."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="server.1",
                record_type="serverCredentials",
                title="Web Server",
                fields=[
                    {"type": "host", "value": [{"hostName": "web01.example.com", "port": 22}]},
                    {"type": "login", "value": ["deploy"]},
                    {"type": "url", "value": ["https://web01.example.com"]},
                ],
            )
        ]
    )
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "serverCredentials"


def test_software_license_record_type_accepted() -> None:
    """softwareLicense record with a secret field must validate."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="lic.acrobat",
                record_type="softwareLicense",
                title="Adobe Acrobat",
                fields=[
                    {"type": "secret", "value": ["XXXX-YYYY-ZZZZ-1234"]},
                    {"type": "text", "value": ["Seat count: 5"]},
                ],
            )
        ]
    )
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "softwareLicense"


def test_passport_record_type_accepted() -> None:
    """passport record with name + text fields must validate."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="passport.alice",
                record_type="passport",
                title="Alice Passport",
                fields=[
                    {"type": "name", "value": [{"first": "Alice", "last": "Smith"}]},
                    {"type": "text", "value": ["United States"]},
                ],
            )
        ]
    )
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "passport"


def test_driver_license_record_type_accepted() -> None:
    """driverLicense record with name + secret fields must validate."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="dl.bob",
                record_type="driverLicense",
                title="Bob Driver License",
                fields=[
                    {"type": "name", "value": [{"first": "Bob", "last": "Jones"}]},
                    {"type": "secret", "value": ["DL-123456"]},
                ],
            )
        ]
    )
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "driverLicense"


def test_membership_record_type_accepted() -> None:
    """membership record with name + secret fields must validate."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="membership.gym",
                record_type="membership",
                title="Gym Membership",
                fields=[
                    {"type": "name", "value": [{"first": "Alice"}]},
                    {"type": "secret", "value": ["MEMBER-9999"]},
                ],
            )
        ]
    )
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "membership"


# ---------------------------------------------------------------------------
# Documented fallback: unsupported types must collapse to login
# ---------------------------------------------------------------------------


def test_unsupported_type_falls_back_to_login() -> None:
    """wifiCredentials has no native Keeper Manifest support and must normalise to login."""
    from keeper_manifest.cli.cmd_import_from_keepercmd import _normalise_record_type

    assert _normalise_record_type("wifiCredentials")[0] == "login"
    assert _normalise_record_type("birthCertificate")[0] == "login"


def test_wifi_credentials_manifest_validates_as_login() -> None:
    """A manifest with wifiCredentials (after alias normalisation) round-trips as login."""
    from keeper_manifest.core.vault_models import normalize_vault_record_type

    normalised = normalize_vault_record_type("wifiCredentials")
    assert normalised == "login"

    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="wifi.home",
                record_type="wifiCredentials",
                title="Home WiFi",
            )
        ]
    )
    manifest = VaultManifestV1.model_validate(doc)
    assert manifest.records[0].type == "login"


# ---------------------------------------------------------------------------
# Field-profile enforcement: disallowed fields must be rejected
# ---------------------------------------------------------------------------


def test_sshkeys_rejects_disallowed_field_type() -> None:
    """sshKeys must reject field types outside its allowed profile (e.g. fileRef)."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="ssh.bad",
                record_type="sshKeys",
                title="Bad SSH",
                fields=[
                    {"type": "fileRef", "value": []},
                ],
            )
        ]
    )
    with pytest.raises(Exception):
        VaultManifestV1.model_validate(doc)


def test_software_license_rejects_host_field() -> None:
    """softwareLicense must not accept a host field (not in its profile)."""
    doc = _minimal_vault_doc(
        records=[
            _vault_record(
                uid_ref="lic.bad",
                record_type="softwareLicense",
                title="Bad License",
                fields=[
                    {"type": "host", "value": [{"hostName": "example.com"}]},
                ],
            )
        ]
    )
    with pytest.raises(Exception):
        VaultManifestV1.model_validate(doc)


# ---------------------------------------------------------------------------
# L2 field profiles vs Keeper stock templates
# ---------------------------------------------------------------------------


def test_software_license_profile_includes_date() -> None:
    """softwareLicense stock template has expirationDate field."""
    from keeper_manifest.core.vault_models import _VAULT_L2_ALLOWED_FIELD_TYPES

    assert "date" in _VAULT_L2_ALLOWED_FIELD_TYPES["softwareLicense"]


def test_passport_profile_includes_date_address_phone() -> None:
    """passport stock template has date, address, phone fields."""
    from keeper_manifest.core.vault_models import _VAULT_L2_ALLOWED_FIELD_TYPES

    profile = _VAULT_L2_ALLOWED_FIELD_TYPES["passport"]
    for field in ("date", "address", "phone"):
        assert field in profile, f"passport profile missing {field}"


def test_driver_license_profile_includes_date_address_phone() -> None:
    """driverLicense stock template has date, address, phone fields."""
    from keeper_manifest.core.vault_models import _VAULT_L2_ALLOWED_FIELD_TYPES

    profile = _VAULT_L2_ALLOWED_FIELD_TYPES["driverLicense"]
    for field in ("date", "address", "phone"):
        assert field in profile, f"driverLicense profile missing {field}"
