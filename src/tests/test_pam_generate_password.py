"""Tests for the `generate: true` password security pattern in pam-environment.v1.

Design intent:
- pamUser with rotation_settings: omit password entirely - rotation sets it on first run.
- login type (RBI autofill): use generate: true - provider generates a secure password
  at apply time without ever committing a value to git. The provider side is covered
  in test_pam_record_updates.py.
- Explicit password field: still accepted for migration / testing, but discouraged in production.
"""

from __future__ import annotations

import json
from pathlib import Path

import jsonschema
import pytest

_SCHEMA_PATH = (
    Path(__file__).parent.parent.parent
    / "src"
    / "keeper_manifest"
    / "core"
    / "schemas"
    / "pam-environment"
    / "pam-environment.v1.schema.json"
)


def _schema() -> dict:
    return json.loads(_SCHEMA_PATH.read_text())


# ──────────────────────────────────────────────────────────────────────────────
# Schema validation: generate field is accepted
# ──────────────────────────────────────────────────────────────────────────────


def _minimal_manifest(users: list[dict], resources: list[dict] | None = None) -> dict:
    return {
        "schema": "pam-environment.v1",
        "version": "1",
        "name": "test-env",
        "users": users,
        "resources": resources or [],
    }


def test_login_record_accepts_generate_true() -> None:
    """login_record schema must accept generate: true without password."""
    manifest = _minimal_manifest(
        users=[
            {
                "uid_ref": "u.rbi",
                "type": "login",
                "title": "RBI Portal",
                "login": "admin@acme.local",
                "generate": True,
            }
        ]
    )
    jsonschema.validate(manifest, _schema())


def test_login_record_accepts_generate_false() -> None:
    manifest = _minimal_manifest(
        users=[
            {
                "type": "login",
                "title": "Portal",
                "generate": False,
            }
        ]
    )
    jsonschema.validate(manifest, _schema())


def test_pam_user_accepts_generate_true() -> None:
    """pam_user schema must accept generate: true."""
    manifest = _minimal_manifest(
        users=[],
        resources=[
            {
                "uid_ref": "res.machine",
                "type": "pamMachine",
                "title": "test-host",
                "pam_configuration_uid_ref": "cfg.x",
                "shared_folder": "resources",
                "host": "10.0.0.1",
                "port": "22",
                "users": [
                    {
                        "uid_ref": "u.root",
                        "type": "pamUser",
                        "title": "root",
                        "login": "root",
                        "generate": True,
                    }
                ],
            }
        ],
    )
    jsonschema.validate(manifest, _schema())


def test_login_record_generate_and_explicit_password_both_accepted_by_schema() -> None:
    """Schema does not enforce mutual exclusion - the provider layer handles that."""
    manifest = _minimal_manifest(
        users=[
            {
                "type": "login",
                "title": "Portal",
                "password": "s3cr3t",
                "generate": True,
            }
        ]
    )
    # Schema accepts both; provider will prefer explicit password over generate
    jsonschema.validate(manifest, _schema())


# ──────────────────────────────────────────────────────────────────────────────
# Manifest file validation: showcase manifests must not contain REPLACE_ME
# ──────────────────────────────────────────────────────────────────────────────

_EXAMPLES_DIR = Path(__file__).parent.parent.parent / "examples" / "use-cases"


@pytest.mark.parametrize("manifest_file", sorted(_EXAMPLES_DIR.rglob("*.yaml")))
def test_example_use_case_manifest_has_no_replace_me(manifest_file: Path) -> None:
    """Example use-case manifests must not contain REPLACE_ME."""
    content = manifest_file.read_text()
    assert "REPLACE_ME" not in content, (
        f"{manifest_file.relative_to(_EXAMPLES_DIR)} contains 'REPLACE_ME' - "
        "use `generate: true` or omit `password` for rotated users."
    )
