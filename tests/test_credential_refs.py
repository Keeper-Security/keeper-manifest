"""Tests for Tier-2 credential reference parsing, resolution, and manifest injection.

Coverage:
  parse_ref()                   — all notation variants
  CredentialResolver.resolve()  — KSM and env-var paths (mocked)
  has_credential_refs()         — manifest detection
  describe_refs()               — annotation list
  resolve_manifest_credentials() — deep substitution
  inject_ref_into_manifest()    — rewrite helpers
  scan_manifest_credential_fields() — field scanner
  score_title_match()           — title similarity
  sealed.py integration         — ref keys suppress leakage findings
  redact.py integration         — ref keys are NOT masked
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from keeper_manifest.core.credential_refs import (
    CREDENTIAL_REF_KEYS,
    CredentialResolver,
    EnvRef,
    KsmRef,
    describe_refs,
    has_credential_refs,
    inject_ref_into_manifest,
    parse_ref,
    resolve_manifest_credentials,
    scan_manifest_credential_fields,
    score_title_match,
)
from keeper_manifest.core.errors import CapabilityError

# ── parse_ref ─────────────────────────────────────────────────────────────────


class TestParseRef:
    def test_uid_only_gives_password_field(self):
        ref = parse_ref("AbCdEf1234567890123456")
        assert isinstance(ref, KsmRef)
        assert ref.uid == "AbCdEf1234567890123456"
        assert ref.field_type == "password"
        assert ref.label is None

    def test_uid_colon_field(self):
        ref = parse_ref("AbCdEf1234567890123456:login")
        assert isinstance(ref, KsmRef)
        assert ref.field_type == "login"
        assert ref.label is None

    def test_uid_colon_field_colon_label(self):
        ref = parse_ref("AbCdEf1234567890123456:text:api_key")
        assert isinstance(ref, KsmRef)
        assert ref.field_type == "text"
        assert ref.label == "api_key"

    def test_env_explicit_prefix(self):
        ref = parse_ref("env:MY_SECRET")
        assert isinstance(ref, EnvRef)
        assert ref.var_name == "MY_SECRET"

    def test_env_uppercase_no_colon(self):
        ref = parse_ref("MY_SECRET_VAR")
        assert isinstance(ref, EnvRef)
        assert ref.var_name == "MY_SECRET_VAR"

    def test_lowercase_uid_treated_as_ksm(self):
        ref = parse_ref("abc123xyz")
        assert isinstance(ref, KsmRef)

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            parse_ref("")

    def test_whitespace_raises(self):
        with pytest.raises(ValueError):
            parse_ref("   ")

    def test_env_missing_var_raises(self):
        with pytest.raises(ValueError):
            parse_ref("env:")

    def test_notation_roundtrip_ksm(self):
        ref = KsmRef(uid="AbCd", field_type="password")
        assert ref.notation() == "AbCd:password"

    def test_notation_roundtrip_ksm_with_label(self):
        ref = KsmRef(uid="AbCd", field_type="text", label="api_key")
        assert ref.notation() == "AbCd:text:api_key"

    def test_notation_roundtrip_env(self):
        ref = EnvRef(var_name="MY_VAR")
        assert ref.notation() == "MY_VAR"


# ── CredentialResolver ────────────────────────────────────────────────────────


class TestCredentialResolverEnv:
    def test_resolve_env_ref_success(self, monkeypatch):
        monkeypatch.setenv("TEST_CRED_VAR", "supersecret")
        resolver = CredentialResolver()
        assert resolver.resolve(EnvRef("TEST_CRED_VAR")) == "supersecret"

    def test_resolve_env_ref_missing_raises(self, monkeypatch):
        monkeypatch.delenv("TEST_CRED_VAR", raising=False)
        resolver = CredentialResolver()
        with pytest.raises(CapabilityError, match="TEST_CRED_VAR"):
            resolver.resolve(EnvRef("TEST_CRED_VAR"))

    def test_resolve_env_ref_empty_raises(self, monkeypatch):
        monkeypatch.setenv("TEST_CRED_VAR", "")
        resolver = CredentialResolver()
        with pytest.raises(CapabilityError):
            resolver.resolve(EnvRef("TEST_CRED_VAR"))


class TestCredentialResolverKsm:
    def _mock_store(self, return_value: str = "resolved_password") -> MagicMock:
        store = MagicMock()
        store.field.return_value = return_value
        return store

    def test_resolve_ksm_ref_success(self):
        resolver = CredentialResolver()
        mock_store = self._mock_store("resolved_password")
        resolver._store = mock_store
        result = resolver.resolve(KsmRef(uid="AbCd", field_type="password"))
        assert result == "resolved_password"
        mock_store.field.assert_called_once_with("AbCd", "password", label=None)

    def test_resolve_ksm_ref_with_label(self):
        resolver = CredentialResolver()
        mock_store = self._mock_store("api_key_value")
        resolver._store = mock_store
        resolver.resolve(KsmRef(uid="AbCd", field_type="text", label="api_key"))
        mock_store.field.assert_called_once_with("AbCd", "text", label="api_key")

    def test_resolve_ksm_empty_value_raises(self):
        resolver = CredentialResolver()
        mock_store = self._mock_store("")
        resolver._store = mock_store
        with pytest.raises(CapabilityError, match="empty"):
            resolver.resolve(KsmRef(uid="AbCd", field_type="password"))

    def test_resolve_ksm_none_value_raises(self):
        resolver = CredentialResolver()
        mock_store = self._mock_store(None)  # type: ignore[arg-type]
        resolver._store = mock_store
        with pytest.raises(CapabilityError):
            resolver.resolve(KsmRef(uid="AbCd", field_type="password"))


# ── has_credential_refs / describe_refs ──────────────────────────────────────


class TestHasDescribeRefs:
    def test_no_refs_returns_false(self):
        doc = {"resources": [{"uid_ref": "r1", "type": "pamMachine"}]}
        assert not has_credential_refs(doc)

    def test_password_ksm_ref_found(self):
        doc = {"resources": [{"users": [{"type": "pamUser", "password_ksm_ref": "UID:password"}]}]}
        assert has_credential_refs(doc)

    def test_value_ksm_ref_found(self):
        doc = {"records": [{"fields": [{"type": "password", "value_ksm_ref": "UID"}]}]}
        assert has_credential_refs(doc)

    def test_describe_refs_returns_details(self):
        doc = {"users": [{"type": "login", "password_ksm_ref": "UID123:password"}]}
        refs = describe_refs(doc)
        assert len(refs) == 1
        assert refs[0]["ref_key"] == "password_ksm_ref"
        assert refs[0]["notation"] == "UID123:password"
        assert refs[0]["target"] == "password"

    def test_describe_refs_multiple(self):
        doc = {
            "users": [
                {"type": "pamUser", "password_ksm_ref": "UID1"},
                {"type": "login", "password_env_ref": "MY_VAR"},
            ]
        }
        refs = describe_refs(doc)
        ref_keys = {r["ref_key"] for r in refs}
        assert "password_ksm_ref" in ref_keys
        assert "password_env_ref" in ref_keys


# ── resolve_manifest_credentials ──────────────────────────────────────────────


def _make_resolver(values: dict[str, str]) -> CredentialResolver:
    """Build a resolver that returns preset values by KSM UID."""
    resolver = CredentialResolver()
    mock_store = MagicMock()

    def _field(uid, field_type, *, label=None):
        key = uid + ":" + field_type + ((":" + label) if label else "")
        val = values.get(key) or values.get(uid)
        if not val:
            raise CapabilityError(reason=f"no mock value for {uid}:{field_type}", next_action="")
        return val

    mock_store.field.side_effect = _field
    resolver._store = mock_store
    return resolver


class TestResolveManifestCredentials:
    def test_pam_user_password_ref_resolved(self):
        doc = {
            "resources": [
                {
                    "users": [
                        {
                            "uid_ref": "pamuser.root",
                            "type": "pamUser",
                            "password_ksm_ref": "UID1:password",
                        }
                    ]
                }
            ]
        }
        resolver = _make_resolver({"UID1:password": "s3cr3t"})
        result = resolve_manifest_credentials(doc, resolver)
        user = result["resources"][0]["users"][0]
        assert user["password"] == "s3cr3t"
        assert "password_ksm_ref" not in user

    def test_original_unchanged(self):
        doc = {"users": [{"type": "login", "password_ksm_ref": "UID1:password"}]}
        resolver = _make_resolver({"UID1:password": "pass"})
        resolve_manifest_credentials(doc, resolver)
        assert "password_ksm_ref" in doc["users"][0]

    def test_env_ref_resolved(self, monkeypatch):
        monkeypatch.setenv("TEST_PW", "envpass")
        doc = {"users": [{"type": "login", "password_env_ref": "TEST_PW"}]}
        resolver = CredentialResolver()
        result = resolve_manifest_credentials(doc, resolver)
        assert result["users"][0]["password"] == "envpass"
        assert "password_env_ref" not in result["users"][0]

    def test_value_ksm_ref_on_vault_field(self):
        doc = {
            "records": [
                {
                    "fields": [
                        {
                            "type": "password",
                            "value_ksm_ref": "UID2:password",
                        }
                    ]
                }
            ]
        }
        resolver = _make_resolver({"UID2:password": "vaultpass"})
        result = resolve_manifest_credentials(doc, resolver)
        field = result["records"][0]["fields"][0]
        assert field["value"] == ["vaultpass"]
        assert "value_ksm_ref" not in field

    def test_generate_key_removed_when_ref_present(self):
        doc = {
            "users": [{"type": "pamUser", "generate": True, "password_ksm_ref": "UID1:password"}]
        }
        resolver = _make_resolver({"UID1:password": "resolved"})
        result = resolve_manifest_credentials(doc, resolver)
        user = result["users"][0]
        assert "generate" not in user
        assert user["password"] == "resolved"

    def test_no_refs_unchanged(self):
        doc = {"resources": [{"uid_ref": "r1", "type": "pamMachine"}]}
        resolver = CredentialResolver()
        result = resolve_manifest_credentials(doc, resolver)
        assert result == doc

    def test_otp_ksm_ref_resolved(self):
        doc = {"users": [{"type": "pamUser", "otp_ksm_ref": "UID3:oneTimeCode"}]}
        resolver = _make_resolver({"UID3:oneTimeCode": "TOTP_SECRET"})
        result = resolve_manifest_credentials(doc, resolver)
        user = result["users"][0]
        assert user["otp"] == "TOTP_SECRET"
        assert "otp_ksm_ref" not in user


# ── inject_ref_into_manifest ──────────────────────────────────────────────────


class TestInjectRef:
    def _doc(self):
        return {
            "resources": [
                {
                    "uid_ref": "machine.1",
                    "users": [
                        {
                            "uid_ref": "pamuser.root",
                            "type": "pamUser",
                            "password": "REPLACE_ME",
                        },
                        {
                            "uid_ref": "pamuser.admin",
                            "type": "pamUser",
                            "generate": True,
                        },
                    ],
                }
            ]
        }

    def test_inject_removes_password(self):
        result = inject_ref_into_manifest(
            self._doc(),
            uid_ref="pamuser.root",
            ref_key="password_ksm_ref",
            notation="UID1:password",
        )
        user = result["resources"][0]["users"][0]
        assert user["password_ksm_ref"] == "UID1:password"
        assert "password" not in user

    def test_inject_removes_generate(self):
        result = inject_ref_into_manifest(
            self._doc(),
            uid_ref="pamuser.admin",
            ref_key="password_ksm_ref",
            notation="UID2:password",
        )
        user = result["resources"][0]["users"][1]
        assert user["password_ksm_ref"] == "UID2:password"
        assert "generate" not in user

    def test_inject_does_not_modify_original(self):
        doc = self._doc()
        inject_ref_into_manifest(
            doc, uid_ref="pamuser.root", ref_key="password_ksm_ref", notation="UID"
        )
        assert doc["resources"][0]["users"][0].get("password") == "REPLACE_ME"

    def test_inject_not_found_returns_unchanged(self):
        doc = self._doc()
        result = inject_ref_into_manifest(
            doc, uid_ref="nonexistent.user", ref_key="password_ksm_ref", notation="UID"
        )
        assert result["resources"][0]["users"][0]["password"] == "REPLACE_ME"


# ── scan_manifest_credential_fields ──────────────────────────────────────────


class TestScanManifestCredentialFields:
    def _pam_doc(self):
        return {
            "resources": [
                {
                    "uid_ref": "machine.1",
                    "type": "pamMachine",
                    "users": [
                        {
                            "uid_ref": "pamuser.root",
                            "type": "pamUser",
                            "password": "PLAIN",
                            "title": "Root User",
                        },
                        {
                            "uid_ref": "pamuser.svc",
                            "type": "pamUser",
                            "generate": True,
                            "title": "Service User",
                        },
                        {
                            "uid_ref": "pamuser.rotated",
                            "type": "pamUser",
                            "rotation_settings": {"rotation": "general"},
                            "title": "Rotated",
                        },
                        {
                            "uid_ref": "pamuser.linked",
                            "type": "pamUser",
                            "password_ksm_ref": "UID:password",
                            "title": "KSM Linked",
                        },
                    ],
                }
            ]
        }

    def test_plain_password_detected(self):
        fields = scan_manifest_credential_fields(self._pam_doc())
        plain = [f for f in fields if f.current_pattern == "plain"]
        assert any(f.uid_ref == "pamuser.root" for f in plain)

    def test_generate_detected(self):
        fields = scan_manifest_credential_fields(self._pam_doc())
        gen = [f for f in fields if f.current_pattern == "generate"]
        assert any(f.uid_ref == "pamuser.svc" for f in gen)

    def test_rotated_not_included(self):
        """Rotated users omit password — no entry for that uid_ref."""
        fields = scan_manifest_credential_fields(self._pam_doc())
        uids = {f.uid_ref for f in fields}
        assert "pamuser.rotated" not in uids

    def test_ksm_ref_detected(self):
        fields = scan_manifest_credential_fields(self._pam_doc())
        linked = [f for f in fields if f.current_pattern == "ksm_ref"]
        assert any(f.uid_ref == "pamuser.linked" for f in linked)

    def test_correct_ref_key_suggested(self):
        fields = scan_manifest_credential_fields(self._pam_doc())
        for f in fields:
            if f.uid_ref == "pamuser.root":
                assert f.ref_key == "password_ksm_ref"
                break


# ── score_title_match ─────────────────────────────────────────────────────────


class TestScoreTitleMatch:
    def test_exact_match(self):
        assert score_title_match("DB Root Password", "DB Root Password") == 1.0

    def test_substring(self):
        assert score_title_match("Root Password", "DB Root Password") >= 0.7

    def test_no_overlap(self):
        assert score_title_match("Zebra Moon", "Alpha Cloud") < 0.4

    def test_empty(self):
        assert score_title_match("", "anything") == 0.0


# ── sealed.py integration ─────────────────────────────────────────────────────


class TestSealedIntegration:
    """Manifests with credential refs must not trigger leakage findings."""

    def test_ksm_ref_suppresses_pam_finding(self):
        from keeper_manifest.core.sealed import find_credential_values

        doc = {"users": [{"type": "pamUser", "password_ksm_ref": "UID:password"}]}
        findings = find_credential_values(doc)
        assert not findings

    def test_env_ref_suppresses_pam_finding(self):
        from keeper_manifest.core.sealed import find_credential_values

        doc = {"users": [{"type": "pamUser", "password_env_ref": "MY_SECRET"}]}
        findings = find_credential_values(doc)
        assert not findings

    def test_value_ksm_ref_suppresses_vault_finding(self):
        from keeper_manifest.core.sealed import find_credential_values

        doc = {
            "records": [
                {"fields": [{"type": "password", "value": [], "value_ksm_ref": "UID:password"}]}
            ]
        }
        findings = find_credential_values(doc)
        assert not findings

    def test_plain_password_still_flagged(self):
        from keeper_manifest.core.sealed import find_credential_values

        doc = {"users": [{"type": "pamUser", "password": "hunter2"}]}
        findings = find_credential_values(doc)
        assert findings


# ── redact.py integration ─────────────────────────────────────────────────────


class TestRedactIntegration:
    """Credential ref keys must never be masked in plan/validate output."""

    def test_core_redact_preserves_password_ksm_ref(self):
        from keeper_manifest.core.redact import redact

        data = {"password_ksm_ref": "AbCdEf1234567890123456:password"}
        result = redact(data)
        assert result["password_ksm_ref"] == "AbCdEf1234567890123456:password"

    def test_core_redact_preserves_value_ksm_ref(self):
        from keeper_manifest.core.redact import redact

        data = {"value_ksm_ref": "XyZaBc1234567890123456"}
        result = redact(data)
        assert result["value_ksm_ref"] == "XyZaBc1234567890123456"

    def test_core_redact_preserves_env_refs(self):
        from keeper_manifest.core.redact import redact

        for key in ("password_env_ref", "otp_env_ref", "value_env_ref"):
            result = redact({key: "MY_ENV_VAR"})
            assert result[key] == "MY_ENV_VAR", f"{key} was unexpectedly redacted"

    def test_mcp_redact_preserves_password_ksm_ref(self):
        from keeper_manifest_mcp_server.redact import redact

        data = {"password_ksm_ref": "AbCdEf1234567890123456:password"}
        result = redact(data)
        assert result["password_ksm_ref"] == "AbCdEf1234567890123456:password"

    def test_mcp_redact_preserves_value_ksm_ref(self):
        from keeper_manifest_mcp_server.redact import redact

        data = {"value_ksm_ref": "XyZaBc1234567890123456"}
        result = redact(data)
        assert result["value_ksm_ref"] == "XyZaBc1234567890123456"

    def test_mcp_redact_preserves_all_ref_keys(self):
        from keeper_manifest_mcp_server.redact import redact

        for key in CREDENTIAL_REF_KEYS:
            result = redact({key: "SOME_NOTATION_OR_VAR"})
            assert result[key] == "SOME_NOTATION_OR_VAR", f"MCP redact clobbered {key}"


# ── CREDENTIAL_REF_KEYS completeness ─────────────────────────────────────────


def test_credential_ref_keys_exhaustive():
    """Ensure every *_ksm_ref and *_env_ref key is in CREDENTIAL_REF_KEYS."""
    expected = {
        "password_ksm_ref",
        "password_env_ref",
        "otp_ksm_ref",
        "otp_env_ref",
        "value_ksm_ref",
        "value_env_ref",
    }
    assert expected <= CREDENTIAL_REF_KEYS


def test_credential_ref_keys_in_both_non_secret_sets():
    from keeper_manifest_mcp_server.redact import _NON_SECRET_KEYS as mcp_keys

    from keeper_manifest.core.redact import _NON_SECRET_KEYS as core_keys

    for key in CREDENTIAL_REF_KEYS:
        assert key in core_keys, f"{key} missing from core _NON_SECRET_KEYS"
        assert key in mcp_keys, f"{key} missing from MCP _NON_SECRET_KEYS"
