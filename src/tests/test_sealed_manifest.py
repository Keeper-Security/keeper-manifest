"""Tests for the sealed manifest security model.

Covers:
- Credential detection (find_credential_values) across all Keeper record types
- is_sealed() - top-level flag and filename convention
- strip_sealed_key() - pre-loader strip
- Core redact.py expanded coverage
- MCP redact.py: key regex, field-type coverage, redact_text pattern-based
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from keeper_manifest.core.redact import redact as core_redact

# ──────────────────────────────────────────────────────────────────────────────
# Core sealed.py
# ──────────────────────────────────────────────────────────────────────────────
from keeper_manifest.core.sealed import (
    CredentialFinding,
    find_credential_values,
    is_sealed,
    strip_sealed_key,
)


class TestIsSealed:
    def test_top_level_flag(self):
        assert is_sealed({"sealed": True, "schema": "pam-environment.v1"})

    def test_sealed_false_not_sealed(self):
        assert not is_sealed({"sealed": False})

    def test_no_sealed_key_not_sealed(self):
        assert not is_sealed({"schema": "keeper-vault.v1"})

    def test_seed_filename_convention(self, tmp_path):
        p = tmp_path / "org-seed.yaml"
        p.write_text("schema: keeper-vault.v1")
        assert is_sealed({}, path=p)

    def test_sealed_filename_convention(self, tmp_path):
        p = tmp_path / "bootstrap-sealed.yaml"
        assert is_sealed({}, path=p)

    def test_secrets_filename_convention(self, tmp_path):
        p = tmp_path / "prod-secrets.yaml"
        assert is_sealed({}, path=p)

    def test_credentials_filename_convention(self, tmp_path):
        p = tmp_path / "my-credentials.yaml"
        assert is_sealed({}, path=p)

    def test_normal_manifest_filename_not_sealed(self, tmp_path):
        p = tmp_path / "pam-environment.yaml"
        assert not is_sealed({}, path=p)

    def test_case_insensitive_filename(self, tmp_path):
        p = tmp_path / "BOOTSTRAP-SEED.YAML"
        assert is_sealed({}, path=p)


class TestStripSealedKey:
    def test_strips_sealed_true(self):
        raw = {"sealed": True, "schema": "pam-environment.v1", "name": "x"}
        result = strip_sealed_key(raw)
        assert "sealed" not in result
        assert result["schema"] == "pam-environment.v1"

    def test_strips_sealed_false(self):
        raw = {"sealed": False, "schema": "keeper-vault.v1"}
        result = strip_sealed_key(raw)
        assert "sealed" not in result

    def test_no_sealed_key_unchanged(self):
        raw = {"schema": "keeper-vault.v1", "name": "x"}
        result = strip_sealed_key(raw)
        assert result == raw

    def test_does_not_mutate_original(self):
        raw = {"sealed": True, "schema": "pam-environment.v1"}
        _ = strip_sealed_key(raw)
        assert "sealed" in raw


# ──────────────────────────────────────────────────────────────────────────────
# find_credential_values - all record field types
# ──────────────────────────────────────────────────────────────────────────────


class TestFindCredentialValues:
    def _findings_paths(self, raw: dict) -> list[str]:
        return [f.path for f in find_credential_values(raw)]

    def test_pam_user_password_flagged(self):
        raw = {"users": [{"type": "pamUser", "title": "t", "login": "root", "password": "s3cr3t"}]}
        paths = self._findings_paths(raw)
        assert any("password" in p for p in paths)

    def test_pam_user_with_generate_not_flagged(self):
        raw = {"users": [{"type": "pamUser", "title": "t", "login": "root", "generate": True}]}
        assert find_credential_values(raw) == []

    def test_pam_user_generate_with_password_still_flagged(self):
        raw = {
            "users": [
                {
                    "type": "pamUser",
                    "title": "t",
                    "login": "root",
                    "generate": True,
                    "password": "s3cr3t",
                }
            ]
        }
        paths = self._findings_paths(raw)
        assert any("password" in p for p in paths)

    def test_pam_user_omit_password_not_flagged(self):
        raw = {"users": [{"type": "pamUser", "title": "t", "login": "root"}]}
        assert find_credential_values(raw) == []

    def test_pam_user_empty_password_not_flagged(self):
        raw = {"users": [{"type": "pamUser", "title": "t", "password": ""}]}
        assert find_credential_values(raw) == []

    def test_pam_user_private_pem_key_flagged(self):
        raw = {"users": [{"type": "pamUser", "title": "t", "private_pem_key": "-----BEGIN RSA"}]}
        paths = self._findings_paths(raw)
        assert any("private_pem_key" in p for p in paths)

    def test_pam_user_otp_flagged(self):
        raw = {"users": [{"type": "pamUser", "title": "t", "otp": "JBSWY3DPEHPK3PXP"}]}
        paths = self._findings_paths(raw)
        assert any("otp" in p for p in paths)

    def test_login_record_password_flagged(self):
        raw = {
            "users": [{"type": "login", "title": "Portal", "login": "admin", "password": "pass"}]
        }
        paths = self._findings_paths(raw)
        assert any("password" in p for p in paths)

    def test_login_record_generate_not_flagged(self):
        raw = {"users": [{"type": "login", "title": "Portal", "generate": True}]}
        assert find_credential_values(raw) == []

    def test_login_record_generate_with_password_still_flagged(self):
        raw = {
            "users": [
                {
                    "type": "login",
                    "title": "Portal",
                    "generate": True,
                    "password": "pass",
                }
            ]
        }
        paths = self._findings_paths(raw)
        assert any("password" in p for p in paths)

    # Vault record field types
    @pytest.mark.parametrize(
        "field_type",
        [
            "password",
            "pincode",
            "secret",
            "keypair",
            "bankAccount",
            "paymentCard",
            "ssnCard",
            "softwareLicense",
            "encryptedNotes",
        ],
    )
    def test_vault_sensitive_field_flagged(self, field_type):
        raw = {
            "records": [
                {
                    "uid_ref": "r.x",
                    "title": "X",
                    "fields": [{"type": field_type, "value": ["sensitive-value"]}],
                }
            ]
        }
        assert len(find_credential_values(raw)) >= 1

    @pytest.mark.parametrize("field_type", ["login", "url", "text", "phone"])
    def test_vault_safe_field_not_flagged(self, field_type):
        raw = {
            "records": [
                {
                    "uid_ref": "r.x",
                    "title": "X",
                    "fields": [{"type": field_type, "value": ["visible-value"]}],
                }
            ]
        }
        assert find_credential_values(raw) == []

    def test_vault_empty_field_value_not_flagged(self):
        raw = {
            "records": [
                {
                    "uid_ref": "r.x",
                    "title": "X",
                    "fields": [{"type": "password", "value": []}],
                }
            ]
        }
        assert find_credential_values(raw) == []

    def test_nested_resource_user_flagged(self):
        raw = {
            "resources": [
                {
                    "uid_ref": "res.x",
                    "type": "pamMachine",
                    "title": "host",
                    "users": [{"type": "pamUser", "title": "root", "password": "pass"}],
                }
            ]
        }
        paths = self._findings_paths(raw)
        assert any("password" in p for p in paths)

    def test_ssh_keypair_value_flagged(self):
        raw = {
            "records": [
                {
                    "uid_ref": "r.x",
                    "title": "Keys",
                    "fields": [
                        {
                            "type": "keyPair",
                            "value": [
                                {
                                    "publicKey": "ssh-ed25519 AAA...",
                                    "privateKey": "-----BEGIN OPENSSH",
                                }
                            ],
                        }
                    ],
                }
            ]
        }
        assert len(find_credential_values(raw)) >= 1

    def test_returns_finding_objects(self):
        raw = {"users": [{"type": "login", "title": "P", "password": "x"}]}
        findings = find_credential_values(raw)
        assert all(isinstance(f, CredentialFinding) for f in findings)
        assert all(f.path for f in findings)
        assert all(f.field_type for f in findings)


# ──────────────────────────────────────────────────────────────────────────────
# Core redact.py expanded coverage
# ──────────────────────────────────────────────────────────────────────────────


class TestCoreRedactExpanded:
    @pytest.mark.parametrize(
        "key",
        [
            "recovery_code",
            "recovery_phrase",
            "backup_code",
            "license_key",
            "activation_code",
            "product_key",
            "passphrase",
            "totp_seed",
            "totp_secret",
            "account_number",
            "card_number",
        ],
    )
    def test_new_secret_keys_redacted(self, key):
        result = core_redact({key: "sensitive-value"})
        from keeper_manifest.core.redact import REDACTED

        assert result[key] == REDACTED, f"key '{key}' was not redacted"

    @pytest.mark.parametrize(
        "field_type",
        [
            "ssncard",
            "softwarelicense",
            "encryptednotes",
            "bankaccount",
            "paymentcard",
            "creditcard",
            "healthinsurance",
        ],
    )
    def test_new_secret_field_types_redacted(self, field_type):
        obj = {"type": field_type, "value": ["very-sensitive-data"]}
        result = core_redact(obj)
        from keeper_manifest.core.redact import REDACTED

        assert result["value"] == [REDACTED], f"field type '{field_type}' value was not redacted"

    def test_enrol_totp_not_redacted(self):
        result = core_redact({"enrol_totp": True})
        assert result["enrol_totp"] is True

    def test_totp_issuer_not_redacted(self):
        result = core_redact({"totp_issuer": "Acme Corp"})
        assert result["totp_issuer"] == "Acme Corp"


# ──────────────────────────────────────────────────────────────────────────────
# MCP redact.py - key regex, field types, redact_text
# ──────────────────────────────────────────────────────────────────────────────

sys.path.insert(
    0,
    str(Path(__file__).parent.parent / "keeper-manifest-mcp-server"),
)

from keeper_manifest_mcp_server.redact import (  # noqa: E402 - sibling package import needs test sys.path setup
    REDACTION,
    _is_sensitive_key,
    redact_text,
)
from keeper_manifest_mcp_server.redact import (  # noqa: E402 - sibling package import needs test sys.path setup
    redact as mcp_redact,
)


class TestMcpRedactKeyExpansion:
    @pytest.mark.parametrize(
        "key",
        [
            "recovery_phrase",
            "recovery_key",
            "backup_codes",
            "recovery_codes",
            "private_pem_key",
            "ssh_key",
            "pem_key",
            "otp",
            "mfa_code",
            "mfa_seed",
            "bank_account",
            "account_number",
            "routing_number",
            "card_number",
            "cvv",
            "cvc",
            "pin",
            "ssn",
            "social_security",
            "tax_id",
            "national_id",
            "license_key",
            "activation_code",
            "product_key",
            "serial_number",
            "totp_seed",
            "totp_secret",
        ],
    )
    def test_new_keys_are_sensitive(self, key):
        assert _is_sensitive_key(key), f"key '{key}' should be sensitive"

    @pytest.mark.parametrize(
        "key",
        [
            "enrol_totp",
            "totp_issuer",
            "totp_label",
            "password_policy_id",
            "secret_ref",
            "credential_ref",
            "account_type",
            "account_name",
            "pin_required",
        ],
    )
    def test_allowlist_keys_not_sensitive(self, key):
        assert not _is_sensitive_key(key), f"key '{key}' should NOT be sensitive"

    def test_mcp_redact_new_keys(self):
        data = {
            "recovery_phrase": "abandon abandon abandon",
            "license_key": "XXXX-XXXX-XXXX",
            "bank_account": "12345678",
            "ssh_key": "-----BEGIN OPENSSH PRIVATE KEY-----",
            "title": "visible title",
        }
        result = mcp_redact(data)
        assert result["recovery_phrase"] == REDACTION
        assert result["license_key"] == REDACTION
        assert result["bank_account"] == REDACTION
        assert result["ssh_key"] == REDACTION
        assert result["title"] == "visible title"


class TestMcpRedactFieldTypes:
    @pytest.mark.parametrize(
        "field_type",
        [
            "password",
            "keypair",
            "bankAccount",
            "paymentCard",
            "ssnCard",
            "softwareLicense",
            "encryptedNotes",
            "pincode",
            "secret",
        ],
    )
    def test_sensitive_keeper_field_type_redacted(self, field_type):
        obj = {"type": field_type, "value": ["super-secret-value"]}
        result = mcp_redact(obj)
        assert result["value"] == REDACTION

    @pytest.mark.parametrize("field_type", ["login", "url"])
    def test_safe_keeper_field_type_not_redacted(self, field_type):
        obj = {"type": field_type, "value": ["visible@acme.com"]}
        result = mcp_redact(obj)
        assert result["value"] == ["visible@acme.com"]


class TestMcpRedactText:
    def test_pem_private_key_redacted(self):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK..."
        result = redact_text(text)
        assert "PRIVATE KEY" not in result or result == REDACTION

    def test_openssh_private_key_redacted(self):
        text = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC..."
        result = redact_text(text)
        assert "OPENSSH PRIVATE KEY" not in result or result == REDACTION

    def test_aws_access_key_redacted(self):
        result = redact_text("key: AKIADEMOEXAMPLE123456")
        assert "AKIADEMOEXAMPLE123456" not in result

    def test_jwt_token_partially_redacted(self):
        token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signature"
        result = redact_text(token)
        assert "eyJzdWIiOiJ1c2VyIn0" not in result  # payload should be masked

    def test_plain_text_preserved(self):
        text = "validation passed: pam-environment.v1"
        assert redact_text(text) == text

    def test_partial_redaction_preserves_context(self):
        text = "error applying manifest: password=hunter2 at line 42"
        result = redact_text(text)
        assert "line 42" in result  # diagnostic context preserved
        assert "hunter2" not in result  # secret value masked

    def test_bearer_token_redacted(self):
        result = redact_text("Authorization: Bearer eyJhbGci.payload.sig")
        assert "payload" not in result


@pytest.mark.slow
@pytest.mark.subprocess
class TestMcpToolsAlwaysRedact:
    """Ensure km_plan, km_validate, km_apply_dry never return plain credentials."""

    SECRET_VALUE = "super-secret-credential-1234"

    def _manifest_with_secret(self, tmp_path: Path) -> str:
        manifest = {
            "schema": "keeper-vault.v1",
            "records": [
                {
                    "uid_ref": "r.test",
                    "title": "Test",
                    "fields": [{"type": "password", "value": [self.SECRET_VALUE]}],
                }
            ],
        }
        p = tmp_path / "test.yaml"
        p.write_text(yaml.dump(manifest))
        return str(p)

    def test_km_validate_does_not_leak_credentials(self, tmp_path):
        from keeper_manifest_mcp_server.tools.km_validate import km_validate

        path = self._manifest_with_secret(tmp_path)
        result = km_validate(path)
        output = json.dumps(result)
        assert self.SECRET_VALUE not in output
        assert result.get("redacted") is True

    def test_km_plan_does_not_leak_credentials(self, tmp_path):
        from keeper_manifest_mcp_server.tools.km_plan import km_plan

        path = self._manifest_with_secret(tmp_path)
        result = km_plan(path, provider="mock")
        output = json.dumps(result)
        assert self.SECRET_VALUE not in output
        assert result.get("redacted") is True

    def test_km_apply_dry_does_not_leak_credentials(self, tmp_path):
        from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry

        path = self._manifest_with_secret(tmp_path)
        # Patch assert_no_apply: the test process loads keepercommander transitively.
        # We test output-redaction here, not the apply-safety guard itself.
        with patch("keeper_manifest_mcp_server.tools.km_apply_dry.assert_no_apply"):
            result = km_apply_dry(path, provider="mock")
        output = json.dumps(result)
        assert self.SECRET_VALUE not in output
        assert result.get("redacted") is True

    def test_nonexistent_manifest_returns_redacted_flag(self):
        from keeper_manifest_mcp_server.tools.km_validate import km_validate

        result = km_validate("/nonexistent/path/manifest.yaml")
        assert result.get("redacted") is True

    def test_all_tools_set_redacted_true(self, tmp_path):
        """Every tool response must carry redacted=True."""
        from keeper_manifest_mcp_server.tools.km_apply_dry import km_apply_dry
        from keeper_manifest_mcp_server.tools.km_plan import km_plan
        from keeper_manifest_mcp_server.tools.km_validate import km_validate

        path = self._manifest_with_secret(tmp_path)
        for tool, args in [
            (km_validate, (path,)),
            (km_plan, (path, "mock")),
        ]:
            result = tool(*args)
            assert result.get("redacted") is True, f"{tool.__name__} missing redacted=True"
        # km_apply_dry: patch guard since test process loads keepercommander
        with patch("keeper_manifest_mcp_server.tools.km_apply_dry.assert_no_apply"):
            result = km_apply_dry(path, "mock")
        assert result.get("redacted") is True, "km_apply_dry missing redacted=True"
