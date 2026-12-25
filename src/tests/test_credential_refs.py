"""Tests for Tier-2 credential reference parsing, resolution, and manifest injection.

Coverage:
  parse_ref() - all notation variants
  CredentialResolver.resolve() - KSM and env-var paths (mocked)
  has_credential_refs() - manifest detection
  describe_refs() - annotation list
  resolve_manifest_credentials() - deep substitution
  inject_ref_into_manifest() - rewrite helpers
  scan_manifest_credential_fields() - field scanner
  score_title_match() - title similarity
  sealed.py integration - ref keys suppress leakage findings
  redact.py integration - ref keys are NOT masked
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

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

_KM20_A = "AbCdEfGhIjKlMnOpQrStUv"
_KM20_B = "ZyXwVuTsRqPoNmLkJiHgFe"


def test_ksm_auto_match_does_not_select_duplicate_or_fuzzy_titles() -> None:
    from keeper_manifest.cli.cmd_ksm_ref import _auto_match
    from keeper_manifest.core.credential_refs import ManifestCredentialField

    field = ManifestCredentialField(
        "records[0]", "db", "DB Root Password", "empty", "password_ksm_ref"
    )
    duplicate = [
        {"uid": "AttackerRecordUid", "title": field.title},
        {"uid": "OwnerRecordUid", "title": field.title},
    ]
    assert _auto_match([field], duplicate) == []
    assert _auto_match([field], list(reversed(duplicate))) == []
    assert _auto_match([field], [{"uid": "OtherUid", "title": "DB Root Password extra"}]) == []
    assert _auto_match([field], [{"uid": "OtherUid", "title": "DB-Root Password"}]) == []
    assert _auto_match([field], [{"uid": "UniqueUid", "title": field.title}]) == [
        ("db", "UniqueUid", "password")
    ]


def test_ksm_auto_match_requires_dry_run_before_explicit_uid_write(tmp_path: Path) -> None:
    from keeper_manifest.cli.cmd_ksm_ref import ksm_ref_group

    manifest = tmp_path / "manifest.yaml"
    content = "schema: keeper-vault.v1\nrecords: [{uid_ref: db, type: login, title: DB Root Password, password: ''}]\n"
    manifest.write_text(content, encoding="utf-8")
    result = CliRunner().invoke(ksm_ref_group, ["inject", str(manifest), "--auto-match"])
    assert result.exit_code != 0
    assert "dry-run" in result.output
    assert manifest.read_text(encoding="utf-8") == content


def test_ksm_inject_dry_run_never_prints_manifest_secrets(tmp_path: Path) -> None:
    from keeper_manifest.cli.cmd_ksm_ref import ksm_ref_group

    manifest = tmp_path / "manifest.yaml"
    canary = "dry-run-canary-credential"  # pragma: allowlist secret
    manifest.write_text(
        f"schema: keeper-vault.v1\nnotes: {canary}\nrecords:\n  - uid_ref: db\n    type: login\n    title: DB\n    password: {canary}\n",
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        ksm_ref_group,
        [
            "inject",
            str(manifest),
            "--uid-ref",
            "db",
            "--ksm-uid",
            "UniqueRecordUid",
            "--dry-run",
        ],
    )
    assert result.exit_code == 0, result.output
    assert canary not in result.output


def _km20_records(revision="first"):
    from tests._fakes.ksm import FakeRecord

    return {
        uid: FakeRecord(
            uid=uid,
            fields=[
                {"type": "password", "value": [f"{revision}-{name}-password"]},
                {"type": "login", "value": [f"{revision}-{name}-login"]},
                {"type": "oneTimeCode", "value": [f"{revision}-{name}-otp"]},
            ],
            custom=[{"type": "text", "label": "api-key", "value": [f"{revision}-{name}-key"]}],
        )
        for uid, name in ((_KM20_A, "a"), (_KM20_B, "b"))
    }


def _km20_document():
    return {
        "records": [
            {
                "fields": [
                    {"type": "password", "value_ksm_ref": f"{_KM20_A}:password"},
                    {"type": "text", "value_ksm_ref": f"{_KM20_B}:text:api-key"},
                ]
            }
        ],
        "users": [
            {"password_ksm_ref": f"{_KM20_A}:login", "otp_ksm_ref": f"{_KM20_B}:oneTimeCode"}
        ],
    }


def _km20_resolver(monkeypatch, tmp_path):
    from keeper_manifest.secrets.ksm import KsmSecretStore
    from tests._fakes.ksm import install_fake_ksm_core

    config = tmp_path / "synthetic-ksm.json"
    config.write_text("{}", encoding="utf-8")
    client_class = install_fake_ksm_core(monkeypatch, _km20_records())
    get_secrets = client_class.get_secrets
    calls = []

    def fetch(self, uids=None):
        assert uids is not None, "credential resolution must use bounded requested UIDs"
        calls.append(tuple(uids))
        return list(reversed(get_secrets(self, uids)))

    monkeypatch.setattr(client_class, "get_secrets", fetch)
    store = KsmSecretStore(config_path=config)
    resolver = CredentialResolver(ksm_config_path=str(config))
    resolver._store = store
    return resolver, store, client_class, calls


def test_km20_manifest_resolution_batches_unique_ids_and_maps_reordered_records(
    monkeypatch, tmp_path
):
    import copy

    resolver, _, _, calls = _km20_resolver(monkeypatch, tmp_path)
    document = _km20_document()
    original = copy.deepcopy(document)

    resolved = resolve_manifest_credentials(document, resolver)

    assert document == original
    assert resolved["records"][0]["fields"][0]["value"] == ["first-a-password"]
    assert resolved["records"][0]["fields"][1]["value"] == ["first-b-key"]
    assert resolved["users"][0] == {
        "password": "first-a-login",  # pragma: allowlist secret
        "otp": "first-b-otp",
    }
    assert len(calls) == 1, f"expected one operation batch; fetched {calls}"
    assert len(calls[0]) == 2 and set(calls[0]) == {_KM20_A, _KM20_B}


def test_km20_same_resolver_fetches_fresh_values_next_operation(monkeypatch, tmp_path):
    resolver, _, client_class, calls = _km20_resolver(monkeypatch, tmp_path)
    first = resolve_manifest_credentials(_km20_document(), resolver)
    client_class.records = _km20_records("second")
    second = resolve_manifest_credentials(_km20_document(), resolver)

    assert first["records"][0]["fields"][0]["value"] == ["first-a-password"]
    assert second["records"][0]["fields"][0]["value"] == ["second-a-password"]
    assert second["records"][0]["fields"][1]["value"] == ["second-b-key"]
    assert len(calls) == 2
    assert all(len(call) == 2 and set(call) == {_KM20_A, _KM20_B} for call in calls)


@pytest.mark.parametrize("problem", ["missing", "duplicate", "unrequested"])
def test_km20_manifest_resolution_rejects_invalid_batch_identity(monkeypatch, tmp_path, problem):
    import copy

    from tests._fakes.ksm import FakeRecord

    resolver, _, client_class, _ = _km20_resolver(monkeypatch, tmp_path)
    records = _km20_records()
    response = list(records.values())
    if problem == "missing":
        response = [records[_KM20_A]]
    elif problem == "duplicate":
        response.append(records[_KM20_A])
    else:
        response.append(FakeRecord(uid="UnrequestedRecordUid001"))
    monkeypatch.setattr(client_class, "get_secrets", lambda self, uids=None: response)
    document = _km20_document()
    original = copy.deepcopy(document)

    with pytest.raises(CapabilityError):
        resolve_manifest_credentials(document, resolver)
    assert document == original


@pytest.mark.parametrize("invalid", [":password", "env:", "   "])
def test_km20_all_notations_validated_before_any_fetch(monkeypatch, tmp_path, invalid):
    import copy

    resolver, _, _, calls = _km20_resolver(monkeypatch, tmp_path)
    document = {
        "users": [{"password_ksm_ref": f"{_KM20_A}:password"}, {"password_ksm_ref": invalid}]
    }
    original = copy.deepcopy(document)

    with pytest.raises((ValueError, CapabilityError)):
        resolve_manifest_credentials(document, resolver)
    assert document == original
    assert calls == [], "a valid earlier reference fetched before validation of the whole operation"


@pytest.mark.parametrize(
    "allowed,notation",
    [(frozenset({"env"}), f"{_KM20_A}:password"), (frozenset({"ksm"}), "env:KM20_DENIED")],
)
def test_km20_policy_denial_precedes_store_config_and_scrubbing(monkeypatch, allowed, notation):
    from keeper_manifest.core.credential_refs import ResolutionPolicy
    from keeper_manifest.secrets import ksm

    calls = []

    def forbidden(*args, **kwargs):
        calls.append(True)
        raise AssertionError("denied policy touched KSM configuration or client")

    resolver = CredentialResolver()
    monkeypatch.setattr(resolver, "_ksm_store", forbidden)
    monkeypatch.setattr(resolver, "_known_ksm_secrets", forbidden)
    monkeypatch.setattr(ksm, "_ksm_known_secrets", forbidden)
    monkeypatch.setattr(ksm, "_resolve_config_path", forbidden)
    monkeypatch.setenv("KM20_DENIED", "synthetic-denied-value")
    document = {"password_ksm_ref": notation}
    policy = ResolutionPolicy(purpose="offline-preview", allowed_sources=allowed)

    with pytest.raises(CapabilityError):
        resolve_manifest_credentials(document, resolver, policy=policy)
    assert calls == []
    assert document == {"password_ksm_ref": notation}


def test_km20_env_only_policy_performs_zero_ksm_reads(monkeypatch):
    from keeper_manifest.core.credential_refs import ResolutionPolicy

    resolver = CredentialResolver()

    def forbidden(*args, **kwargs):
        pytest.fail("env-only resolution touched KSM")

    monkeypatch.setattr(resolver, "_ksm_store", forbidden)
    monkeypatch.setattr(resolver, "_known_ksm_secrets", forbidden)
    monkeypatch.setenv("KM20_LOCAL_PASSWORD", "synthetic-local-value")
    policy = ResolutionPolicy(purpose="local-apply", allowed_sources=frozenset({"env"}))

    resolved = resolve_manifest_credentials(
        {"password_env_ref": "KM20_LOCAL_PASSWORD"},  # pragma: allowlist secret
        resolver,
        policy=policy,
    )
    assert resolved == {"password": "synthetic-local-value"}  # pragma: allowlist secret


@pytest.mark.parametrize("fail", [False, True], ids=["success", "failure"])
def test_km20_operation_releases_raw_records_and_recovers(monkeypatch, tmp_path, fail):
    import gc
    import weakref

    from tests._fakes.ksm import FakeRecord

    resolver, _, client_class, _ = _km20_resolver(monkeypatch, tmp_path)
    refs = []

    def fetch(self, uids=None):
        records = [
            FakeRecord(
                uid=uid, fields=[{"type": "password", "value": ["" if fail else "synthetic-first"]}]
            )
            for uid in uids
        ]
        refs.extend(weakref.ref(record) for record in records)
        return records

    monkeypatch.setattr(client_class, "get_secrets", fetch)
    document = {"password_ksm_ref": f"{_KM20_A}:password"}
    if fail:
        with pytest.raises(CapabilityError):
            resolve_manifest_credentials(document, resolver)
    else:
        assert (
            resolve_manifest_credentials(document, resolver)["password"]
            == "synthetic-first"  # pragma: allowlist secret
        )
    gc.collect()
    assert refs and all(ref() is None for ref in refs), "operation retained decrypted raw records"
    client_class.records = _km20_records("fresh")
    monkeypatch.setattr(
        client_class,
        "get_secrets",
        lambda self, uids=None: [client_class.records[uid] for uid in uids],
    )
    assert (
        resolve_manifest_credentials(document, resolver)["password"]
        == "fresh-a-password"  # pragma: allowlist secret
    )
    assert document == {"password_ksm_ref": f"{_KM20_A}:password"}


def test_km20_dynamic_mock_batch_attributes_do_not_bypass_field_override():
    resolver = CredentialResolver()
    store = MagicMock()
    store.field.side_effect = ["synthetic-one", "synthetic-two"]
    resolver._store = store

    resolved = resolve_manifest_credentials(
        {
            "users": [
                {
                    "password_ksm_ref": (
                        "abc:password"  # pragma: allowlist secret
                    )
                },
                {
                    "password_ksm_ref": (
                        "def:password"  # pragma: allowlist secret
                    )
                },
            ]
        },
        resolver,
    )

    assert [row["password"] for row in resolved["users"]] == ["synthetic-one", "synthetic-two"]
    assert store.field.call_count == 2
    assert [call[0] for call in store.method_calls] == ["field", "field"]


def test_km20_overridden_resolve_preserves_nested_operation_and_freshness(monkeypatch, tmp_path):
    resolver, _, client_class, _ = _km20_resolver(monkeypatch, tmp_path)
    resolve = resolver.resolve
    inner_values = []

    def nested(ref):
        if isinstance(ref, KsmRef) and ref.uid == _KM20_A:
            inner_values.append(
                resolve_manifest_credentials({"password_ksm_ref": f"{_KM20_B}:password"}, resolver)[
                    "password"
                ]
            )
        return resolve(ref)

    monkeypatch.setattr(resolver, "resolve", nested)
    document = {"password_ksm_ref": f"{_KM20_A}:password"}
    assert (
        resolve_manifest_credentials(document, resolver)["password"]
        == "first-a-password"  # pragma: allowlist secret
    )
    client_class.records = _km20_records("next")
    assert (
        resolve_manifest_credentials(document, resolver)["password"]
        == "next-a-password"  # pragma: allowlist secret
    )
    assert inner_values == ["first-b-password", "next-b-password"]


def test_km20_batch_capability_error_scrubs_known_config_material(monkeypatch, tmp_path):
    import json

    resolver, store, client_class, _ = _km20_resolver(monkeypatch, tmp_path)
    canary = "synthetic-low-entropy-batch-config-value"
    store.config_path.write_text(json.dumps({"privateKey": canary}), encoding="utf-8")

    def fail_fetch(self, uids=None):
        raise CapabilityError(
            reason=f"SDK rejected {canary}",
            next_action=f"replace {canary}",
            context={"detail": canary},
        )

    monkeypatch.setattr(client_class, "get_secrets", fail_fetch)
    with pytest.raises(CapabilityError) as error:
        resolve_manifest_credentials(_km20_document(), resolver)

    assert canary not in str(error.value)
    assert canary not in json.dumps(error.value.context)
    assert canary not in (error.value.next_action or "")


def test_km20_direct_call_cannot_broaden_active_operation_policy(monkeypatch, tmp_path):
    from keeper_manifest.core.credential_refs import (
        ResolutionPolicy,
        credential_resolution_operation,
    )

    resolver, _, _, calls = _km20_resolver(monkeypatch, tmp_path)
    monkeypatch.setenv("KM20_LOCAL_PASSWORD", "synthetic-local-value")
    policy = ResolutionPolicy(purpose="local-only", allowed_sources=frozenset({"env"}))
    with credential_resolution_operation(resolver, ["env:KM20_LOCAL_PASSWORD"], policy=policy):
        with pytest.raises(CapabilityError):
            resolver.resolve(KsmRef(_KM20_A), policy=ResolutionPolicy())
        assert resolver.resolve(EnvRef("KM20_LOCAL_PASSWORD")) == "synthetic-local-value"
    assert calls == []
    assert (
        resolve_manifest_credentials({"password_ksm_ref": f"{_KM20_A}:password"}, resolver)[
            "password"
        ]
        == "first-a-password"
    )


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
        """Rotated users omit password - no entry for that uid_ref."""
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


def test_b2_02_ksm_client_and_credential_resolver_wrap_sdk_errors_with_redaction(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    import json
    import sys
    import types

    from keeper_manifest.core.credential_refs import (
        CredentialResolver,
        EnvRef,
    )
    from keeper_manifest.core.errors import CapabilityError

    canary_secret = "correct-horse-battery-staple-battery-staple"  # pragma: allowlist secret
    cfg_path = tmp_path / "ksm-cfg.json"
    cfg_path.write_text(
        json.dumps({"hostname": "keepersecurity.com", "clientKey": canary_secret}),
        encoding="utf-8",
    )

    class ExplodingSM:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def get_secrets(self, *_args: object) -> list[object]:
            raise RuntimeError(f"KSM HTTP 403 rejected client {canary_secret}")

    core_mod = types.ModuleType("keeper_secrets_manager_core")
    core_mod.SecretsManager = ExplodingSM  # type: ignore[attr-defined]
    storage_mod = types.ModuleType("keeper_secrets_manager_core.storage")
    storage_mod.FileKeyValueStorage = lambda p: p  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core", core_mod)
    monkeypatch.setitem(sys.modules, "keeper_secrets_manager_core.storage", storage_mod)

    resolver = CredentialResolver(ksm_config_path=cfg_path)
    with pytest.raises(CapabilityError) as list_exc:
        resolver.list_records()
    assert isinstance(list_exc.value.__cause__, RuntimeError)
    assert canary_secret not in str(list_exc.value)

    with pytest.raises(CapabilityError) as res_exc:
        resolver.resolve(parse_ref("RecUid1234567890abcdef:password"))
    assert isinstance(res_exc.value.__cause__, RuntimeError)
    assert canary_secret not in str(res_exc.value)

    # EnvRef missing-var error still preserves non-secret variable name.
    monkeypatch.delenv("KM_MISSING_SECRET_VAR_TEST", raising=False)
    with pytest.raises(CapabilityError) as env_exc:
        resolver.resolve(EnvRef(var_name="KM_MISSING_SECRET_VAR_TEST"))
    assert "KM_MISSING_SECRET_VAR_TEST" in str(env_exc.value)


@pytest.mark.parametrize("mode", ["default_probe", "env_var", "explicit_path"])
def test_c1b_03_credential_resolver_scrubs_autodiscovered_env_and_explicit_ksm_secrets(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    mode: str,
) -> None:
    import json
    from types import SimpleNamespace

    from keeper_manifest.core.credential_refs import CredentialResolver, parse_ref
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.secrets import ksm as ksm_mod

    low_entropy_pk = "synthetic-low-entropy-secret-for-offline-review"  # pragma: allowlist secret
    high_entropy_pk = (
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSyntheticKey99"  # pragma: allowlist secret
    )

    cfg_path = tmp_path / f"ksm-{mode}.json"
    cfg_path.write_text(
        json.dumps(
            {
                "hostname": "keepersecurity.example.test",
                "privateKey": low_entropy_pk,
                "clientKey": high_entropy_pk,
            }
        ),
        encoding="utf-8",
    )

    for env_key in ("KEEPER_MANIFEST_KSM_CONFIG", "KSM_CONFIG", "KSM_CONFIG_BASE64"):
        monkeypatch.delenv(env_key, raising=False)

    if mode == "default_probe":
        monkeypatch.setattr(ksm_mod, "DEFAULT_CONFIG_PROBES", (cfg_path,))
        resolver = CredentialResolver()
    elif mode == "env_var":
        monkeypatch.setattr(ksm_mod, "DEFAULT_CONFIG_PROBES", ())
        monkeypatch.setenv("KEEPER_MANIFEST_KSM_CONFIG", str(cfg_path))
        resolver = CredentialResolver()
    else:
        monkeypatch.setattr(ksm_mod, "DEFAULT_CONFIG_PROBES", ())
        resolver = CredentialResolver(ksm_config_path=str(cfg_path))

    class FailingSdk:
        def __init__(self, **_kwargs: object) -> None:
            pass

        def get_secrets(self, *_args: object) -> list[object]:
            raise RuntimeError(
                f"configuration key rejected: {low_entropy_pk} and {high_entropy_pk}"
            )

    monkeypatch.setattr(
        ksm_mod,
        "_import_ksm_core",
        lambda: (SimpleNamespace(SecretsManager=FailingSdk), lambda path: path),
    )

    with pytest.raises(CapabilityError) as list_exc_info:
        resolver.list_records()

    list_exc = list_exc_info.value
    assert resolver._store._resolved_config_path == cfg_path
    assert isinstance(list_exc.__cause__, RuntimeError)
    for secret in (low_entropy_pk, high_entropy_pk):
        assert secret not in list_exc.reason
        assert secret not in json.dumps(list_exc.context, default=str)
        assert secret not in (list_exc.next_action or "")
        assert secret not in str(list_exc)

    with pytest.raises(CapabilityError) as resolve_exc_info:
        resolver.resolve(parse_ref("AbCdEfGhIjKlMnOpQrStUv:password"))

    resolve_exc = resolve_exc_info.value
    assert isinstance(resolve_exc.__cause__, RuntimeError)
    for secret in (low_entropy_pk, high_entropy_pk):
        assert secret not in resolve_exc.reason
        assert secret not in json.dumps(resolve_exc.context, default=str)
        assert secret not in (resolve_exc.next_action or "")
        assert secret not in str(resolve_exc)


def test_env_ref_blocks_sensitive_prefixes_by_default_and_allows_opt_in(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_synthetic_value_12345")
    monkeypatch.delenv("KEEPER_MANIFEST_ALLOWED_ENV_PREFIXES", raising=False)
    resolver = CredentialResolver()

    with pytest.raises(CapabilityError, match="restricted sensitive prefix"):
        resolver.resolve(EnvRef("GITHUB_TOKEN"))

    monkeypatch.setenv("KEEPER_MANIFEST_ALLOWED_ENV_PREFIXES", "GITHUB_")
    assert resolver.resolve(EnvRef("GITHUB_TOKEN")) == "ghp_synthetic_value_12345"


def test_value_env_ref_rejects_unlabelled_non_secret_field_type(monkeypatch) -> None:
    monkeypatch.setenv("CUSTOM_APP_SECRET", "synthetic-secret")
    resolver = CredentialResolver()
    doc = {"records": [{"fields": [{"type": "url", "value_env_ref": "CUSTOM_APP_SECRET"}]}]}

    with pytest.raises(CapabilityError, match="non-secret field type"):
        resolve_manifest_credentials(doc, resolver)

    labelled = {
        "records": [
            {"fields": [{"type": "text", "label": "api_key", "value_env_ref": "CUSTOM_APP_SECRET"}]}
        ]
    }
    out = resolve_manifest_credentials(labelled, resolver)
    assert out["records"][0]["fields"][0]["value"] == ["synthetic-secret"]
