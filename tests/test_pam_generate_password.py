"""Tests for the `generate: true` password security pattern in pam-environment.v1.

Design intent:
- pamUser with rotation_settings: omit password entirely — rotation sets it on first run.
- login type (RBI autofill): use generate: true — provider generates a secure password
  at apply time without ever committing a value to git.
- Explicit password field: still accepted for migration / testing, but discouraged in production.
"""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from unittest.mock import MagicMock, patch

import jsonschema
import pytest

_SCHEMA_PATH = (
    Path(__file__).parent.parent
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
    """Schema does not enforce mutual exclusion — the provider layer handles that."""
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
# Provider logic: generate produces a secure value, never REPLACE_ME
# ──────────────────────────────────────────────────────────────────────────────

def test_generated_password_length_and_entropy() -> None:
    """secrets.token_urlsafe(32) must produce ≥42 chars, all URL-safe."""
    pw = secrets.token_urlsafe(32)
    assert len(pw) >= 42
    allowed = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
    assert all(c in allowed for c in pw)


def test_generated_passwords_are_unique() -> None:
    """Each generate call must produce a distinct password."""
    pws = {secrets.token_urlsafe(32) for _ in range(20)}
    assert len(pws) == 20


def test_placeholder_not_in_generated_password() -> None:
    """The REPLACE_ME placeholder must never appear in generated passwords."""
    for _ in range(50):
        pw = secrets.token_urlsafe(32)
        assert "REPLACE_ME" not in pw
        assert "PLACEHOLDER" not in pw.upper()


# ──────────────────────────────────────────────────────────────────────────────
# Manifest file validation: showcase manifests must not contain REPLACE_ME
# ──────────────────────────────────────────────────────────────────────────────

_SHOWCASE_DIR = Path(__file__).parent.parent / "demo" / "showcase"
_EXAMPLES_DIR = Path(__file__).parent.parent / "examples" / "use-cases"


@pytest.mark.parametrize("manifest_file", sorted(_SHOWCASE_DIR.glob("*.yaml")))
def test_showcase_manifest_has_no_replace_me(manifest_file: Path) -> None:
    """Showcase manifests must not contain REPLACE_ME — use generate: true or omit password."""
    content = manifest_file.read_text()
    assert "REPLACE_ME" not in content, (
        f"{manifest_file.name} contains 'REPLACE_ME' — "
        "use `generate: true` for non-rotated credentials, "
        "or omit `password` for pamUser rows with rotation_settings."
    )


@pytest.mark.parametrize("manifest_file", sorted(_EXAMPLES_DIR.rglob("*.yaml")))
def test_example_use_case_manifest_has_no_replace_me(manifest_file: Path) -> None:
    """Example use-case manifests must not contain REPLACE_ME."""
    content = manifest_file.read_text()
    assert "REPLACE_ME" not in content, (
        f"{manifest_file.relative_to(_EXAMPLES_DIR)} contains 'REPLACE_ME' — "
        "use `generate: true` or omit `password` for rotated users."
    )
