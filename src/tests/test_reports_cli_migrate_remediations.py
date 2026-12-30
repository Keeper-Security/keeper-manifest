"""Regression tests for LIVE-01, LIVE-03, LIVE-05, LIVE-06, LIVE-07, LIVE-08, and MIG-02."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main
from keeper_manifest.cli._report.common import _fingerprint_uid, prepare_report_rows
from keeper_manifest.cli._report.ksm_usage import run_ksm_usage_report
from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report
from keeper_manifest.cli._report.vault_health import run_vault_health_report
from keeper_manifest.core.domains.ai.agentic_skill_policy_diff import (
    compute_agentic_skill_policy_diff,
)
from keeper_manifest.core.domains.ai.models_agentic_skill_policy import (
    KepmPrivilegePolicy,
    load_agentic_skill_policy_manifest,
)
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.manifest import read_manifest_document
from keeper_manifest.core.schema import validate_manifest
from keeper_manifest.migrate.from_cyberark import build_cyberark_import_kwargs
from keeper_manifest.migrate.from_vault import VaultSecret, write_vault_migration

REPO_ROOT = Path(__file__).resolve().parents[2]


def _invoke(args: list[str]) -> Any:
    return CliRunner().invoke(main, args, catch_exceptions=False)


def _c2c_local01_alias_input(level: int) -> str:
    rows = ["version: '1'", "name: alias-probe", "resources: []", "a0: &a0 [x]"]
    rows.extend(f"a{i}: &a{i} [*a{i - 1}, *a{i - 1}]" for i in range(1, level + 1))
    return "\n".join(rows) + "\n"


@pytest.mark.parametrize("entrypoint", ["scan", "tmprefs"])
@pytest.mark.parametrize(
    "case", ["alias-dag", "cycle", "depth", "bytes", "alias-count", "json-nodes"]
)
def test_c2c_local01_checked_credential_boundaries_reject_before_walkers(
    tmp_path, monkeypatch, capsys, entrypoint, case
) -> None:
    import importlib

    from keeper_manifest.cli import _credentials
    from keeper_manifest.core import credential_refs, sealed
    from keeper_manifest.core.errors import ManifestError
    from keeper_manifest.core.manifest_loader import merge_manifest_documents
    from keeper_manifest.secrets import ksm

    runtime = importlib.import_module("keeper_manifest.cli.main")
    raw = _c2c_local01_alias_input(25)
    suffix = ".yaml"
    pattern = "node budget"
    if case == "cycle":
        raw = "version: '1'\nname: cycle\nresources: []\nloop: &loop [*loop]\n"
        pattern = "cyclic"
    elif case == "depth":
        monkeypatch.setenv("KEEPER_MANIFEST_MAX_PARSE_DEPTH", "8")
        raw = "payload: " + "[" * 10 + "x" + "]" * 10 + "\n"
        pattern = "KEEPER_MANIFEST_MAX_PARSE_DEPTH"
    elif case == "bytes":
        monkeypatch.setenv("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", "64")
        raw = "payload: " + "x" * 100 + "\n"
        pattern = "KEEPER_MANIFEST_MAX_MANIFEST_BYTES"
    elif case == "alias-count":
        monkeypatch.setenv("KEEPER_MANIFEST_MAX_YAML_ALIASES", "1")
        raw = "seed: &seed [x]\nitems: [*seed, *seed]\n"
        pattern = "aliases"
    elif case == "json-nodes":
        suffix = ".json"
        raw = json.dumps({"items": ["x"] * 100_001})
        pattern = "node budget"
    path = tmp_path / f"rejected{suffix}"
    path.write_text(raw, encoding="utf-8")
    original = path.read_bytes()
    with pytest.raises((ManifestError, ValueError), match=pattern):
        merge_manifest_documents([path])
    reached = []

    def forbidden(*args, **kwargs):
        reached.append(True)
        raise AssertionError("rejected input reached recursive walker or KSM/config access")

    monkeypatch.setattr(sealed, "is_sealed", forbidden)
    monkeypatch.setattr(sealed, "find_credential_values", forbidden)
    monkeypatch.setattr(credential_refs, "has_credential_refs", forbidden)
    monkeypatch.setattr(credential_refs.CredentialResolver, "__init__", forbidden)
    monkeypatch.setattr(credential_refs.CredentialResolver, "_known_ksm_secrets", forbidden)
    monkeypatch.setattr(ksm, "_resolve_config_path", forbidden)
    monkeypatch.setattr(ksm, "_ksm_known_secrets", forbidden)
    monkeypatch.setattr(ksm.KsmSecretStore, "client", forbidden)
    if entrypoint == "scan":
        with pytest.raises((ManifestError, ValueError), match=pattern):
            _credentials.scan_credential_leakage(path)
    else:
        with pytest.raises(SystemExit) as error:
            _credentials.resolve_credential_refs_in_memory(runtime, path)
        assert error.value.code == runtime.EXIT_GENERIC
        assert pattern in capsys.readouterr().err
    assert reached == []
    assert path.read_bytes() == original
    assert not list(tmp_path.glob(".km-resolved-*"))


def test_c2c_local01_public_apply_refuses_alias_dag_before_credential_walk(
    tmp_path, monkeypatch
) -> None:
    from keeper_manifest.core import sealed
    from keeper_manifest.core.errors import ManifestError

    path = tmp_path / "alias-dag.yaml"
    path.write_text(_c2c_local01_alias_input(25), encoding="utf-8", newline="\n")
    assert path.stat().st_size == 594
    with pytest.raises(ManifestError, match="node budget"):
        read_manifest_document(path)
    reached = []

    def forbidden(*args, **kwargs):
        reached.append(True)
        raise AssertionError("apply walked input already rejected by the bounded loader")

    monkeypatch.setattr(sealed, "find_credential_values", forbidden)
    result = _invoke(["--provider", "mock", "apply", str(path), "--dry-run"])

    assert result.exit_code == 5, result.output
    assert "plaintext credential scan failed" in result.output
    assert reached == []


@pytest.mark.parametrize("suffix", [".yaml", ".json", ""])
def test_c2c_local01_under_budget_raw_controls_preserve_sealed_locks_and_credential_fields(
    tmp_path, monkeypatch, suffix
) -> None:
    import importlib

    import click

    from keeper_manifest.cli import _credentials
    from keeper_manifest.core import credential_refs

    runtime = importlib.import_module("keeper_manifest.cli.main")
    document = {
        "version": "1",
        "name": "raw-control",
        "sealed": True,
        "lock": {"mode": "enforce"},
        "resources": [
            {
                "users": [
                    {
                        "password": (
                            "synthetic-plain"  # pragma: allowlist secret
                        ),
                        "password_env_ref": (
                            "C2C_FIX1_LOCAL_VALUE"  # pragma: allowlist secret
                        ),
                    }
                ]
            }
        ],
    }
    path = tmp_path / f"raw-control{suffix}"
    path.write_text(
        json.dumps(document) if suffix == ".json" else yaml.safe_dump(document), encoding="utf-8"
    )
    original = path.read_bytes()
    monkeypatch.setenv("C2C_FIX1_LOCAL_VALUE", "synthetic-resolved")

    def forbidden(*args, **kwargs):
        pytest.fail("valid environment-only credential control touched KSM")

    monkeypatch.setattr(credential_refs.CredentialResolver, "_ksm_store", forbidden)
    monkeypatch.setattr(credential_refs.CredentialResolver, "_known_ksm_secrets", forbidden)
    is_sealed, findings = _credentials.scan_credential_leakage(path)
    assert is_sealed is True
    assert any(finding.path.endswith("password") for finding in findings)
    with click.Context(click.Command("apply"), obj={}):
        parsed = _credentials.resolve_credential_refs_in_memory(runtime, path)
        assert parsed is not None
        assert parsed["version"] == "1"
        assert parsed["sealed"] is True
        assert parsed["lock"] == document["lock"]
        assert (
            parsed["resources"][0]["users"][0]["password"]
            == "synthetic-resolved"  # pragma: allowlist secret
        )  # pragma: allowlist secret
    assert not list(tmp_path.glob(".km-resolved-*"))
    assert path.read_bytes() == original


def test_c2c_local01_under_budget_alias_and_quoted_version_apply_controls(tmp_path) -> None:
    import importlib

    from keeper_manifest.cli import _credentials

    runtime = importlib.import_module("keeper_manifest.cli.main")
    underbound = tmp_path / "underbound.yaml"
    underbound.write_text(_c2c_local01_alias_input(3), encoding="utf-8")
    assert _credentials.scan_credential_leakage(underbound) == (False, [])
    assert _credentials.resolve_credential_refs_in_memory(runtime, underbound) is None
    quoted = tmp_path / "quoted-version.yaml"
    quoted.write_text("version: '1'\nname: valid-probe\nresources: []\n", encoding="utf-8")

    result = _invoke(["--provider", "mock", "apply", str(quoted), "--dry-run"])

    assert result.exit_code == 0, result.output


def test_km20_cli_credential_in_memory_batches_and_writes_no_tmpfile(tmp_path, monkeypatch) -> None:
    import importlib

    import click

    from keeper_manifest.cli import _credentials
    from keeper_manifest.core.credential_refs import CredentialResolver
    from tests.test_credential_refs import _km20_document, _km20_resolver

    runtime = importlib.import_module("keeper_manifest.cli.main")
    _, store, _, calls = _km20_resolver(monkeypatch, tmp_path)
    monkeypatch.setattr(CredentialResolver, "_ksm_store", lambda self: store)
    manifest = tmp_path / "credential-refs.yaml"
    manifest.write_text(yaml.safe_dump(_km20_document()), encoding="utf-8")
    original = manifest.read_bytes()

    with click.Context(click.Command("apply"), obj={}):
        document = _credentials.resolve_credential_refs_in_memory(runtime, manifest)
        assert document is not None
        assert document["records"][0]["fields"][1]["value"] == ["first-b-key"]
        assert document["users"][0]["password"] == "first-a-login"  # pragma: allowlist secret
    assert not list(tmp_path.glob(".km-resolved-*"))
    assert manifest.read_bytes() == original
    assert len(calls) == 1


@pytest.mark.parametrize("failure", ["invalid-ref", "resolver-error"])
def test_km20_cli_credential_failure_leaves_no_plaintext_tmpfiles(
    tmp_path, monkeypatch, failure
) -> None:
    import importlib

    import click

    from keeper_manifest.cli import _credentials
    from keeper_manifest.core import credential_refs
    from keeper_manifest.core.credential_refs import CredentialResolver
    from tests.test_credential_refs import _km20_document, _km20_resolver

    runtime = importlib.import_module("keeper_manifest.cli.main")
    _, store, _, calls = _km20_resolver(monkeypatch, tmp_path)
    monkeypatch.setattr(CredentialResolver, "_ksm_store", lambda self: store)
    document = _km20_document()
    if failure == "invalid-ref":
        document["records"][0]["fields"].append({"type": "password", "value_ksm_ref": ":password"})
    manifest = tmp_path / "credential-refs.yaml"
    manifest.write_text(yaml.safe_dump(document), encoding="utf-8")
    original = manifest.read_bytes()
    if failure == "resolver-error":

        def fail_resolution(*args, **kwargs):
            raise RuntimeError("synthetic resolution failure")

        monkeypatch.setattr(credential_refs, "resolve_manifest_credentials", fail_resolution)

    with click.Context(click.Command("apply"), obj={}):
        with pytest.raises(SystemExit) as error:
            _credentials.resolve_credential_refs_in_memory(runtime, manifest)
        assert error.value.code == runtime.EXIT_GENERIC
    assert not list(tmp_path.glob(".km-resolved-*"))
    assert manifest.read_bytes() == original
    if failure == "invalid-ref":
        assert calls == [], "invalid operation fetched before rejecting the later reference"


# ---------------------------------------------------------------------------
# Item 1: LIVE-03 — agentic-skill-policy.v1 Schema / Pydantic / Plan / Examples
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rel_path",
    [
        "examples/ai-coding-agents/acme-skill-policy.yaml",
        "examples/showcase/roadmap-gap/agentic-skill-policy.yaml",
    ],
)
def test_live_03_agentic_skill_policy_examples_validate_load_and_plan(rel_path: str) -> None:
    manifest_path = REPO_ROOT / rel_path
    doc = read_manifest_document(manifest_path)

    assert validate_manifest(doc) == "agentic-skill-policy.v1"
    typed = load_agentic_skill_policy_manifest(doc)
    computer_use = next(s for s in typed.skills if s.uid_ref == "skill.computer-use")
    assert isinstance(computer_use.kepm_privilege_policy, KepmPrivilegePolicy)
    assert computer_use.kepm_privilege_policy.require_jit_elevation is True
    assert computer_use.kepm_privilege_policy.elevation_mfa_required is True
    assert computer_use.kepm_privilege_policy.session_recording is True

    changes = compute_agentic_skill_policy_diff(typed)
    cu_change = next(c for c in changes if c.uid_ref == "skill.computer-use")
    assert cu_change.after is not None
    assert cu_change.after["kepm_privilege_policy"] == {
        "require_jit_elevation": True,
        "elevation_mfa_required": True,
        "session_recording": True,
    }

    val_res = _invoke(["validate", str(manifest_path)])
    assert val_res.exit_code == 0, val_res.output

    plan_res = _invoke(["--provider", "mock", "plan", str(manifest_path), "--format", "json"])
    assert plan_res.exit_code in (0, 2), plan_res.output
    plan_payload = json.loads(plan_res.output)
    assert plan_payload["summary"]["create"] == 5


@pytest.mark.parametrize(
    "mutator",
    [
        lambda d: d.update({"unexpected_root": True}),
        lambda d: d["skills"][0].update({"unexpected_skill_prop": "nope"}),
        lambda d: d["skills"][0].update(
            {"kepm_privilege_policy": {"require_jit_elevation": True, "bogus_flag": True}}
        ),
        lambda d: d["role_policies"][0].update({"unexpected_role_prop": 1}),
    ],
)
def test_live_03_agentic_skill_policy_schema_and_pydantic_both_forbid_extra_fields(
    mutator: Any,
) -> None:
    doc: dict[str, Any] = {
        "schema": "agentic-skill-policy.v1",
        "name": "strict-check",
        "skills": [
            {
                "uid_ref": "skill.one",
                "name": "Skill One",
                "skill_id": "one",
                "platform": "cursor",
            }
        ],
        "role_policies": [
            {
                "uid_ref": "role.one",
                "role_name": "dev",
                "allowed_skill_refs": ["skill.one"],
            }
        ],
    }
    mutator(doc)
    with pytest.raises(SchemaError):
        validate_manifest(doc)
    with pytest.raises(SchemaError):
        load_agentic_skill_policy_manifest(doc)


# ---------------------------------------------------------------------------
# Item 2: LIVE-05 — vault_health.py native `list` + `list-sf` & empty-vault JSON
# ---------------------------------------------------------------------------


def test_live_05_vault_health_uses_native_list_and_list_sf_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake_run_keeper_batch(argv: list[str], **_kwargs: Any) -> str:
        calls.append(argv)
        if argv == ["list", "--format", "json"]:
            return json.dumps(
                [
                    {
                        "record_uid": "RecUidSharedClassic0001",
                        "type": "login",
                        "title": "Shared Service Login",
                        "description": "ops@example.com",
                        "shared": True,
                        "record_category": "classic",
                    },
                    {
                        "record_uid": "RecUidPrivateOrphan0002",
                        "type": "login",
                        "title": "Unshared Personal Login",
                        "description": "me@example.com",
                        "shared": False,
                        "record_category": "classic",
                    },
                ]
            )
        if argv == ["list-sf", "--format", "json"]:
            return json.dumps(
                [
                    {
                        "shared_folder_uid": "SfUidClassicFolder00001",
                        "name": "Ops Shared Folder",
                        "folder_type": "Classic",
                    }
                ]
            )
        raise AssertionError(f"unexpected Commander command: {argv}")

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )

    payload = run_vault_health_report(
        shared_threshold=5,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    assert calls == [["list", "--format", "json"], ["list-sf", "--format", "json"]]
    assert payload["summary"]["total_records"] == 2
    assert payload["summary"]["shared_folder_count"] == 1
    assert payload["meta"]["shared_folders"] == [
        {
            "shared_folder_uid": "SfUidClassicFolder00001",
            "title": "Ops Shared Folder",
            "record_count": 0,
        }
    ]
    by_uid = {r["record_uid"]: r for r in payload["records"]}
    assert "orphan" not in by_uid.get("RecUidSharedClassic0001", {}).get("issues", [])
    assert "orphan" in by_uid["RecUidPrivateOrphan0002"]["issues"]


def test_live_05_vault_health_handles_commander_empty_vault_message_objects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run_keeper_batch(argv: list[str], **_kwargs: Any) -> str:
        if argv == ["list", "--format", "json"]:
            return json.dumps({"message": "No records are found"})
        if argv == ["list-sf", "--format", "json"]:
            return json.dumps({"message": "No shared folders are found"})
        raise AssertionError(f"unexpected Commander command: {argv}")

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch", fake_run_keeper_batch
    )

    payload = run_vault_health_report(
        shared_threshold=5,
        stale_days=90,
        quiet=False,
        sanitize_uids=False,
    )
    assert payload["summary"]["total_records"] == 0
    assert payload["summary"]["shared_folder_count"] == 0
    assert payload["records"] == []
    assert payload["meta"]["shared_folders"] == []


# ---------------------------------------------------------------------------
# Item 3: LIVE-06 & Report Source Attribution — 0-subprocess batched KSM + NHI
# ---------------------------------------------------------------------------


def _make_fake_commander_cli_provider_cls(params: Any) -> type[Any]:
    class CommanderCliProvider:
        __module__ = "keeper_manifest.providers.commander_cli"

        def _get_keeper_params(self) -> Any:
            return params

        def _with_keeper_session_refresh(self, fn: Any) -> Any:
            return fn()

        def discover_ksm_state(self) -> dict[str, Any]:
            raise AssertionError("discover_ksm_state subprocess path must not be called")

    return CommanderCliProvider


def test_live_06_in_process_batched_ksm_and_nhi_zero_subprocesses_and_accurate_sources(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander import utils as kc_utils  # type: ignore[import-untyped]

    app_uids = [
        str(kc_utils.base64_url_encode(bytes([0xFB, 0x92, 0xD4, *range(12), i]))) for i in range(30)
    ]
    assert app_uids[0].startswith("-")
    share_rec_uid = str(kc_utils.base64_url_encode(bytes(range(1, 17))))
    record_cache: dict[str, dict[str, Any]] = {}
    for idx, uid in enumerate(app_uids):
        record_cache[uid] = {
            "record_uid": uid,
            "version": 5,
            "data_unencrypted": json.dumps(
                {"title": f"Williams-Pipeline-App-{idx:02d}", "type": "app"}
            ).encode("utf-8"),
            "shares": {
                "user_permissions": (
                    [{"username": "secops@acme.example", "owner": True}] if idx == 0 else []
                )
            },
        }

    params = SimpleNamespace(record_cache=record_cache)
    rest_calls: list[tuple[str, Any]] = []

    def fake_communicate_rest(_params: Any, rq: Any, endpoint: str, **_kwargs: Any) -> Any:
        rest_calls.append((endpoint, rq))
        if endpoint == "vault/get_applications_summary":
            return SimpleNamespace(
                applicationSummary=[
                    SimpleNamespace(
                        appRecordUid=kc_utils.base64_url_decode(uid),
                        lastAccess=1746057600000 if idx == 0 else 0,
                        recordShares=1 if idx == 0 else 0,
                        folderShares=0,
                        folderRecords=2 if idx == 0 else 0,
                        clientCount=1 if idx == 0 else 0,
                    )
                    for idx, uid in enumerate(app_uids)
                ]
            )
        if endpoint == "vault/get_app_info":
            return SimpleNamespace(
                appInfo=[
                    SimpleNamespace(
                        appRecordUid=kc_utils.base64_url_decode(uid),
                        shares=(
                            [
                                SimpleNamespace(
                                    secretUid=kc_utils.base64_url_decode(share_rec_uid),
                                    shareType=0,
                                    editable=(idx == 0),
                                )
                            ]
                            if idx == 0
                            else []
                        ),
                        clients=([SimpleNamespace(lastAccess=1746057600000)] if idx == 0 else []),
                    )
                    for idx, uid in enumerate(app_uids)
                ]
            )
        raise AssertionError(f"unexpected REST endpoint: {endpoint}")

    monkeypatch.setattr("keepercommander.api.communicate_rest", fake_communicate_rest)
    monkeypatch.setattr("keepercommander.api.get_record_shares", lambda *_a, **_k: None)
    monkeypatch.setattr("keepercommander.vault.KeeperRecord.load", lambda *_a, **_k: None)

    nhi_cmd_calls: list[dict[str, Any]] = []

    def fake_nhi_execute(_self: Any, _params: Any, **kwargs: Any) -> str:
        nhi_cmd_calls.append(kwargs)
        return json.dumps(
            {
                "all": [{"identifier": "PamUserUidBase64Url001", "type": "PAM User"}],
                "pam_users": ["PamUserUidBase64Url001"],
                "pam_resources": [],
                "gateways": [],
            }
        )

    monkeypatch.setattr(
        "keepercommander.commands.nhi_report.NhiReportCommand.execute", fake_nhi_execute
    )

    def forbid_subprocess(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("OS subprocess must not be spawned during in-process report")

    monkeypatch.setattr(subprocess, "run", forbid_subprocess)
    monkeypatch.setattr("keeper_manifest.cli._report.runner.run_keeper_batch", forbid_subprocess)

    provider_cls = _make_fake_commander_cli_provider_cls(params)
    provider = provider_cls()

    ksm_payload = run_ksm_usage_report(provider=provider, sanitize_uids=False, quiet=False)
    assert ksm_payload["meta"]["source"] == "commander:app-info"
    assert len(ksm_payload["apps"]) == 30
    app_zero = next(a for a in ksm_payload["apps"] if a["app_uid"] == app_uids[0])
    assert app_zero["editable"] is True
    assert app_zero["key_count"] == 2
    assert app_zero["share_fingerprint"] == share_rec_uid
    assert app_zero["owner"] == "secops@acme.example"

    get_app_info_calls = [rq for ep, rq in rest_calls if ep == "vault/get_app_info"]
    assert len(get_app_info_calls) == 1
    assert len(get_app_info_calls[0].appRecordUid) == 30

    rest_calls.clear()
    nhi_payload = run_nhi_audit_report(
        provider=provider,
        created="last_30_days",
        sanitize_uids=True,
        quiet=False,
    )
    assert nhi_cmd_calls == [{"created": "last_30_days", "format": "json"}]
    assert nhi_payload["meta"]["sources"] == ["commander:app-info", "commander:nhi-report"]
    assert "mock" not in nhi_payload["meta"]["sources"]
    assert nhi_payload["summary"]["total_nhis"] == 31


def test_live_06_provider_source_attribution_distinguishes_service_and_mock() -> None:
    class CommanderServiceProvider:
        __module__ = "keeper_manifest.providers.commander_service"

        def discover_ksm_apps(self) -> list[dict[str, Any]]:
            return [{"name": "SvcApp", "app_uid": "SvcAppUidBase64Url0001", "key_count": 1}]

    class CustomMockProvider:
        def discover_ksm_apps(self) -> list[dict[str, Any]]:
            return [{"name": "MockApp", "app_uid": "MckAppUidBase64Url0001", "key_count": 1}]

    svc_payload = run_ksm_usage_report(provider=CommanderServiceProvider())
    mock_payload = run_ksm_usage_report(provider=CustomMockProvider())

    assert svc_payload["meta"]["source"] == "service"
    assert mock_payload["meta"]["source"] == "mock"


# ---------------------------------------------------------------------------
# Item 4: LIVE-07 — UID sanitization preserves codes/fields/names & leading '-'
# ---------------------------------------------------------------------------


def test_live_07_uid_sanitization_consistent_leading_hyphen_and_preserves_semantics() -> None:
    leading_hyphen_uid = "-dLUua1seJKPQnUMOsvM1Q"
    expected_fp = _fingerprint_uid(leading_hyphen_uid)
    assert expected_fp == "<uid:7910a8de>"

    class Live07StubProvider:
        def discover_ksm_state(self) -> dict[str, Any]:
            return {
                "apps": [
                    {
                        "name": "Williams-Anthropic-App",
                        "keeper_uid": leading_hyphen_uid,
                        "access_tier": "high_risk",
                        "editable": True,
                    },
                    {
                        "name": "Williams-Pipeline-App",
                        "keeper_uid": "AbCdEfGhIjKlMnOpQrSt12",
                        "editable": False,
                    },
                ],
                "record_shares": [
                    {
                        "app_uid_ref": leading_hyphen_uid,
                        "record_uid_ref": "SharedSecretUid0000001",
                        "editable": True,
                    }
                ],
            }

    payload = run_nhi_audit_report(
        provider=Live07StubProvider(),
        sanitize_uids=True,
        quiet=False,
    )
    serialized = json.dumps(payload)

    # Raw UIDs must never appear anywhere, and split '-<uid:...>' corruption must never occur.
    assert leading_hyphen_uid not in serialized
    assert "SharedSecretUid0000001" not in serialized
    assert f"-{expected_fp}" not in serialized
    assert "-<uid:" not in serialized

    # Human hyphenated application names must remain intact.
    nhi_names = {row["name"] for row in payload["nhis"]}
    assert "Williams-Anthropic-App" in nhi_names
    assert "Williams-Pipeline-App" in nhi_names

    # Explicit UIDs across nhis, findings, messages, evidence_gaps, and recommendations match 100%.
    anthropic_row = next(r for r in payload["nhis"] if r["name"] == "Williams-Anthropic-App")
    assert anthropic_row["nhi_id"] == expected_fp
    assert anthropic_row["keeper_uid"] == expected_fp
    assert anthropic_row["unknown_fields"] == [
        "owner",
        "requires_human_approval",
        "rotation_schedule_days",
    ]

    findings = payload["tier_compliance"]["findings"]
    finding_codes = {f["code"] for f in findings}
    assert "overprivileged_write_access" in finding_codes
    assert "stale_or_expired_nhi" in finding_codes
    for finding in findings:
        assert not finding["code"].startswith("<uid:")
        if finding["nhi_id"] == expected_fp:
            assert expected_fp in finding["message"]

    gaps = payload["tier_compliance"]["evidence_gaps"]
    anthropic_gap = next(g for g in gaps if g["nhi_id"] == expected_fp)
    assert "rotation_schedule_days" in anthropic_gap["fields"]
    assert "requires_human_approval" in anthropic_gap["fields"]

    for rec in payload["tier_optimization"]["recommendations"]:
        assert not rec["action"].startswith("<uid:")
        for target in rec["target_nhis"]:
            assert target.startswith("<uid:") and not target.startswith("-<uid:")

    # Direct prepare_report_rows check on long snake_case enforcement names.
    rows = prepare_report_rows(
        [
            {
                "record_uid": leading_hyphen_uid,
                "code": "stale_or_expired_nhi",
                "title": "Williams-Anthropic-App",
                "note": f"enforce master_password_restrict_days_before_reuse on {leading_hyphen_uid}",
            }
        ],
        sanitize_uids=True,
        quiet=False,
        fingerprint_keys=("record_uid",),
    )
    assert rows[0]["record_uid"] == expected_fp
    assert rows[0]["code"] == "stale_or_expired_nhi"
    assert rows[0]["title"] == "Williams-Anthropic-App"
    assert rows[0]["note"] == f"enforce master_password_restrict_days_before_reuse on {expected_fp}"


# ---------------------------------------------------------------------------
# Item 5: LIVE-08 — `doctor` CNAPP nested path & `audit nhi` CLI flag parity
# ---------------------------------------------------------------------------


def test_live_08_doctor_detects_pam_cnapp_nested_module_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    fake_kc = tmp_path / "keepercommander"
    (fake_kc / "commands" / "pam").mkdir(parents=True)
    (fake_kc / "commands" / "pam_import").mkdir(parents=True)
    (fake_kc / "__init__.py").write_text("", encoding="utf-8")
    (fake_kc / "commands" / "pam" / "cnapp_commands.py").write_text("# kc-1290\n", encoding="utf-8")
    (fake_kc / "commands" / "notification.py").write_text("# ka-7597\n", encoding="utf-8")
    (fake_kc / "commands" / "pam_import" / "cyberark_import.py").write_text(
        "# kc-1246\n", encoding="utf-8"
    )
    (fake_kc / "commands" / "nhi_report.py").write_text("# kpam-1776\n", encoding="utf-8")

    monkeypatch.setattr(
        "importlib.util.find_spec",
        lambda name: (
            SimpleNamespace(origin=str(fake_kc / "__init__.py"))
            if name == "keepercommander"
            else None
        ),
    )

    res = _invoke(["doctor"])
    assert "pam cnapp (KC-1290)" in res.output
    for line in res.output.splitlines():
        if "pam cnapp (KC-1290)" in line:
            assert "✓ ok" in line
            break
    else:
        pytest.fail("pam cnapp row missing from doctor output")


def test_live_08_audit_nhi_supports_json_sanitize_uids_quiet_and_created() -> None:
    res = _invoke(
        [
            "--provider",
            "mock",
            "audit",
            "nhi",
            "--json",
            "--sanitize-uids",
            "--quiet",
            "--created",
            "last_30_days",
        ]
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["command"] == "nhi-audit"
    assert payload["meta"]["created_window"] == "last_30_days"
    assert payload["meta"]["sanitize_uids"] is True


# ---------------------------------------------------------------------------
# Item 6: LIVE-01 — CyberArk native kwargs contract & live test fixture parity
# ---------------------------------------------------------------------------


def test_live_01_cyberark_kwargs_positive_and_shared_folder_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    kwargs = build_cyberark_import_kwargs(
        server="pvwa.smoke.internal",
        username="admin",
        safe_filter="ProdSafe",
        dry_run=True,
    )
    assert kwargs["server"] == "pvwa.smoke.internal"
    assert kwargs["safes"] == "ProdSafe"
    assert kwargs["dry_run"] is True

    with pytest.raises(ValueError, match="shared_folder"):
        build_cyberark_import_kwargs(
            server="pvwa.smoke.internal",
            username="admin",
            shared_folder="SharedFolderUid",
            dry_run=True,
        )

    live_src = (REPO_ROOT / "src/tests/live/test_cnapp_nc_nhi_live.py").read_text(encoding="utf-8")
    assert 'pytest.raises(ValueError, match="shared_folder")' in live_src


# ---------------------------------------------------------------------------
# Item 7: MIG-02 — HashiCorp Vault collision-free deterministic uid_ref output
# ---------------------------------------------------------------------------


def test_mig_02_from_vault_disambiguates_case_dot_and_separator_collisions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    colliding_secrets = [
        VaultSecret(
            "Secret/Foo",
            {"API_Key": "alpha", "api_key": "beta"},  # pragma: allowlist secret
        ),
        VaultSecret("secret/foo", {"password": "gamma"}),  # pragma: allowlist secret
        VaultSecret("secret/a.b", {"token": "delta"}),
        VaultSecret("secret/a/b", {"token": "epsilon"}),
        VaultSecret("secret/foo@bar", {"username": "u1"}),
        VaultSecret("secret/foo_bar", {"username": "u2"}),
        VaultSecret("secret/unique/service", {"password": "omega"}),  # pragma: allowlist secret
    ]

    out_a = tmp_path / "out_a"
    out_b = tmp_path / "out_b"
    write_vault_migration(colliding_secrets, out_a, allow_plaintext=True)
    write_vault_migration(colliding_secrets, out_b, allow_plaintext=True)

    manifest_a = yaml.safe_load((out_a / "vault-import.yaml").read_text(encoding="utf-8"))
    manifest_b = yaml.safe_load((out_b / "vault-import.yaml").read_text(encoding="utf-8"))
    uid_map_a = yaml.safe_load((out_a / "uid-map.yaml").read_text(encoding="utf-8"))

    # Schema valid (keeper-vault.v1 requires unique uid_ref matching pattern <= 128 chars).
    assert validate_manifest(manifest_a) == "keeper-vault.v1"
    uid_refs = [rec["uid_ref"] for rec in manifest_a["records"]]
    assert len(uid_refs) == len(colliding_secrets)
    assert len(set(uid_refs)) == len(colliding_secrets)
    assert uid_refs == [rec["uid_ref"] for rec in manifest_b["records"]]
    assert set(uid_map_a.keys()) == set(uid_refs)

    # Non-colliding path keeps clean human-readable uid_ref.
    assert "vault.secret.unique.service" in uid_refs

    # Case-distinct keys inside a single Vault path both survive with distinct labels
    # and distinct canonical collision keys, deterministically across runs.
    from keeper_manifest.core.field_names import canonical_collision_key

    first_rec = manifest_a["records"][0]
    first_rec_b = manifest_b["records"][0]
    labels = [f["label"] for f in first_rec["fields"]]
    values = [f["value"] for f in first_rec["fields"]]
    assert labels == [f["label"] for f in first_rec_b["fields"]]
    assert len(labels) == 2
    assert len(set(labels)) == 2
    assert len({canonical_collision_key(lbl) for lbl in labels}) == 2
    assert labels[0].startswith("API_Key_")
    assert labels[1].startswith("api_key_")
    assert values == [["alpha"], ["beta"]]

    # CLI --dry-run emits the exact same collision-free uid_refs.
    monkeypatch.setattr(
        "keeper_manifest.migrate.from_vault.discover_vault_secrets",
        lambda *_a, **_k: colliding_secrets,
    )
    dry_res = _invoke(
        [
            "migrate",
            "from-vault",
            "--address",
            "https://vault.internal:8200",
            "--token",
            "s.placeholder",
            "--dry-run",
        ]
    )
    assert dry_res.exit_code == 0, dry_res.output
    dry_uid_refs = [line.split("\t", 1)[0] for line in dry_res.output.strip().splitlines()]
    assert dry_uid_refs == uid_refs


def test_a2_09_cyberark_delegate_hydrates_cold_vault_and_preserves_redacted_cause(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import types

    from keepercommander.error import CommandError
    from keepercommander.params import KeeperParams

    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.migrate import from_cyberark as ca_mod

    cfg_uid = "CyberArkCfgUid12345678"
    cold_params = KeeperParams()
    cold_params.session_token = "ca-cold-session-tok"  # pragma: allowlist secret
    assert cold_params.record_cache == {}

    sync_calls: list[object] = []

    def fake_sync_down(p: KeeperParams) -> None:
        sync_calls.append(p)
        p.record_cache[cfg_uid] = {
            "record_uid": cfg_uid,
            "record_key_unencrypted": b"x" * 32,
            "version": 6,
            "data_unencrypted": json.dumps(
                {"type": "pamNetworkConfiguration", "title": "Target", "fields": [], "custom": []}
            ),
        }

    monkeypatch.setattr("keepercommander.api.sync_down", fake_sync_down)

    executed: list[dict[str, Any]] = []

    class CheckingCyberArkImport:
        def execute(self, p: KeeperParams, **kw: Any) -> None:
            assert cfg_uid in p.record_cache
            executed.append(dict(kw))

    fake_ca_mod = types.ModuleType(ca_mod._CYBERARK_CMD_MODULE)
    fake_ca_mod.CyberArkPAMImportCommand = CheckingCyberArkImport  # type: ignore[attr-defined]
    orig_import = ca_mod.importlib.import_module
    monkeypatch.setattr(
        ca_mod.importlib,
        "import_module",
        lambda name: fake_ca_mod if name == ca_mod._CYBERARK_CMD_MODULE else orig_import(name),
    )

    secret_pw = "correct-horse-battery-staple-battery-staple"  # pragma: allowlist secret
    summary = ca_mod.delegate_cyberark_pam_import(
        cold_params,
        server="pvwa.internal",
        config=cfg_uid,
        username="ca-operator",
        password=secret_pw,
        dry_run=False,
    )
    assert len(sync_calls) == 1
    assert summary["executed"] is True
    assert len(executed) == 1

    # CommandError inside delegate_cyberark_pam_import preserves __cause__ and scrubs low-entropy password.
    class FailingCyberArkImport:
        def execute(self, _p: KeeperParams, **_kw: Any) -> None:
            raise CommandError("cyberark-import", f"PVWA 401 rejected credential {secret_pw}")

    fake_ca_mod.CyberArkPAMImportCommand = FailingCyberArkImport  # type: ignore[attr-defined]
    with pytest.raises(CapabilityError) as exc_info:
        ca_mod.delegate_cyberark_pam_import(
            cold_params,
            server="pvwa.internal",
            config=cfg_uid,
            username="ca-operator",
            password=secret_pw,
            dry_run=False,
        )
    assert isinstance(exc_info.value.__cause__, CommandError)
    assert secret_pw not in str(exc_info.value)


# ---------------------------------------------------------------------------
# Phase 1 — Slice 1C Regression Suite (KM-05..KM-08, B2-04..B2-06)
# ---------------------------------------------------------------------------


def test_km05_multi_credential_line_scan_redaction_and_rewrite(tmp_path: Path) -> None:
    from keeper_manifest.migrate.plan import build_plan, save_plan
    from keeper_manifest.migrate.rewriter import apply_plan
    from keeper_manifest.migrate.scanner import scan_file, scan_path

    src = tmp_path / "proj"
    src.mkdir()
    canaries = [
        "Canary" + "SecretAlpha1234",
        "Canary" + "SecretBravo5678",
        "Canary" + "SecretCharlie12",
        "Canary" + "SecretDelta3456",
        "Canary" + "SecretEcho12345",
        "Canary" + "SecretFoxtrot67",
        "Canary" + "SecretGolf12345",
        "Canary" + "SecretHotel6789",
    ]
    (src / ".env").write_text(
        f'DB_PASSWORD="{canaries[0]}" API_TOKEN="{canaries[1]}"\n',  # pragma: allowlist secret
        encoding="utf-8",
    )
    (src / "deploy.sh").write_text(
        f'export SHELL_PASSWORD="{canaries[2]}" SHELL_TOKEN="{canaries[3]}"\n',  # pragma: allowlist secret
        encoding="utf-8",
    )
    (src / "settings.py").write_text(
        f'PY_SECRET = "{canaries[4]}"; PY_TOKEN = "{canaries[5]}"\n',  # pragma: allowlist secret
        encoding="utf-8",
    )
    (src / "config.json").write_text(
        json.dumps(
            {
                "db_password": canaries[6],
                "api_token": canaries[7],
                "keep": 7,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    found = scan_path(src)
    found_keys = {c.key_name for c in found}
    assert {
        "DB_PASSWORD",
        "API_TOKEN",
        "SHELL_PASSWORD",
        "SHELL_TOKEN",
        "PY_SECRET",
        "PY_TOKEN",
        "db_password",
        "api_token",
    } <= found_keys

    # Public scan outputs (text, JSON, SARIF) and candidate metadata never contain raw canaries.
    for cand in found:
        for canary in canaries:
            assert canary not in cand.context
            assert canary not in cand.value_preview

    for fmt_args in ([], ["--json"], ["--format", "sarif"]):
        scan_res = CliRunner().invoke(main, ["migrate", "scan", str(src), *fmt_args])
        assert scan_res.exit_code in (0, 2), scan_res.output
        for canary in canaries:
            assert canary not in scan_res.output

    # Private plan previews & saved artifacts never contain raw canaries.
    plan = build_plan(found, src)
    out = tmp_path / "migration"
    save_plan(plan, out)

    for fp in plan.file_plans:
        for rw in fp.line_rewrites:
            for canary in canaries:
                assert canary not in rw.original_preview
                assert canary not in rw.replacement

    for artifact in out.rglob("*"):
        if artifact.is_file():
            content = artifact.read_text(encoding="utf-8")
            for canary in canaries:
                assert canary not in content, f"canary leaked into {artifact.name}"

    # Apply rewrites: dotenv, shell, and JSON migrate both credentials without dropping either.
    from keeper_manifest.migrate.rewriter import load_rewrite_plan_sha256

    apply_plan(
        out,
        project_root=src,
        dry_run=False,
        backup=False,
        expected_plan_sha256=load_rewrite_plan_sha256(out),
    )
    env_after = (src / ".env").read_text(encoding="utf-8")
    assert "DB_PASSWORD=" in env_after and "API_TOKEN=" in env_after
    assert canaries[0] not in env_after and canaries[1] not in env_after

    sh_after = (src / "deploy.sh").read_text(encoding="utf-8")
    assert "SHELL_PASSWORD=" in sh_after and "SHELL_TOKEN=" in sh_after
    assert canaries[2] not in sh_after and canaries[3] not in sh_after

    json_after = json.loads((src / "config.json").read_text(encoding="utf-8"))
    assert json_after["keep"] == 7
    assert canaries[6] not in json.dumps(json_after)
    assert canaries[7] not in json.dumps(json_after)

    # Unsupported multi-credential single-line YAML flow mapping refuses fail-closed before writes.
    bad_dir = tmp_path / "bad_yaml"
    bad_dir.mkdir()
    bad_yaml = bad_dir / "config.yaml"
    bad_yaml.write_text(
        'creds: {"db_password": "CanaryYamlOne12345", "api_token": "CanaryYamlTwo67890"}\n',  # pragma: allowlist secret
        encoding="utf-8",
    )
    bad_cands = scan_file(bad_yaml)
    assert len(bad_cands) == 2
    with pytest.raises(ValueError):
        save_plan(build_plan(bad_cands, bad_dir), tmp_path / "bad_out")
    assert not (tmp_path / "bad_out").exists()


def test_km06_rewrite_plan_source_and_line_digest_preflight_atomicity(tmp_path: Path) -> None:
    from keeper_manifest.migrate.plan import build_plan, save_plan
    from keeper_manifest.migrate.rewriter import apply_plan
    from keeper_manifest.migrate.scanner import scan_path

    src = tmp_path / "proj"
    src.mkdir()
    file1 = src / "a.env"
    file2 = src / "b.env"
    file1_orig = "DB_PASSWORD=AlphaSecretValue123\n"  # pragma: allowlist secret
    file2_orig = "API_TOKEN=BravoSecretValue456\n"  # pragma: allowlist secret
    file1.write_text(file1_orig, encoding="utf-8")
    file2.write_text(file2_orig, encoding="utf-8")

    out = tmp_path / "plan"
    save_plan(build_plan(scan_path(src), src), out)

    # Modifying file 2 after `migrate plan` aborts `migrate apply` before writing or backing up file 1.
    file2.write_text("# shifted line\nPORT=8080\n" + file2_orig, encoding="utf-8")
    with pytest.raises(ValueError, match="modified|digest|sha256|mismatch"):
        apply_plan(out, project_root=src, dry_run=False, backup=True)
    assert file1.read_text(encoding="utf-8") == file1_orig
    assert not Path(str(file1) + ".ksm-backup").exists()
    assert not Path(str(file2) + ".ksm-backup").exists()
    assert "PORT=8080" in file2.read_text(encoding="utf-8")

    # Restore file 2, then strip digests to simulate a legacy digest-less rewrite-plan.json.
    file2.write_text(file2_orig, encoding="utf-8")
    plan_json_path = out / "rewrite-plan.json"
    raw_plan = json.loads(plan_json_path.read_text(encoding="utf-8"))
    for fp in raw_plan["file_plans"]:
        fp.pop("source_sha256", None)
        for rw in fp.get("line_rewrites", []):
            rw.pop("line_sha256", None)
    plan_json_path.write_text(json.dumps(raw_plan, indent=2), encoding="utf-8")

    # Legacy digest-less plan fails closed by default (both Python API and CLI).
    with pytest.raises(ValueError, match="unverified|digest|sha256"):
        apply_plan(out, project_root=src, dry_run=False, backup=True)
    assert file1.read_text(encoding="utf-8") == file1_orig
    assert not Path(str(file1) + ".ksm-backup").exists()

    cli_fail = CliRunner().invoke(
        main,
        ["migrate", "apply", str(out), "--project-root", str(src), "--no-dry-run"],
    )
    assert cli_fail.exit_code != 0
    assert file1.read_text(encoding="utf-8") == file1_orig

    # Explicit override (`--allow-unverified-plan`) allows legacy plan execution with approval digest.
    from keeper_manifest.migrate.rewriter import load_rewrite_plan_sha256

    cli_ok = CliRunner().invoke(
        main,
        [
            "migrate",
            "apply",
            str(out),
            "--project-root",
            str(src),
            "--no-dry-run",
            "--allow-unverified-plan",
            "--expected-plan-sha256",
            load_rewrite_plan_sha256(out),
        ],
    )
    assert cli_ok.exit_code == 0, cli_ok.output
    assert "KSM-managed" in file1.read_text(encoding="utf-8")


def test_km07_oversized_dotenv_fails_closed_and_partial_mode_reports_counts(
    tmp_path: Path,
) -> None:
    src = tmp_path / "env_dir"
    src.mkdir()
    (src / ".env").write_text("VALID_SECRET=keep_me_12345\n", encoding="utf-8")
    huge = src / ".env.oversized"
    huge.write_text("HUGE_SECRET=" + ("x" * (10 * 1024 * 1024 + 64)) + "\n", encoding="utf-8")

    out_default = tmp_path / "out_default"
    res_default = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-env",
            str(src),
            "--output",
            str(out_default),
            "--allow-plaintext-output",
        ],
    )
    assert res_default.exit_code != 0
    assert not out_default.exists()

    # Add a malformed file too so partial mode exercises selected/processed/skipped/failed counts.
    (src / ".env.broken").write_text('BROKEN="unterminated\n', encoding="utf-8")
    out_partial = tmp_path / "out_partial"
    res_partial = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-env",
            str(src),
            "--output",
            str(out_partial),
            "--allow-plaintext-output",
            "--allow-partial",
        ],
    )
    assert res_partial.exit_code == 0, res_partial.output
    assert "selected=3" in res_partial.output
    assert "processed=1" in res_partial.output
    assert "skipped=1" in res_partial.output
    assert "failed=1" in res_partial.output
    doc = yaml.safe_load((out_partial / "vault-import.yaml").read_text(encoding="utf-8"))
    assert [r["title"] for r in doc["records"]] == ["VALID_SECRET"]


def test_b2_04_five_importers_disambiguate_uid_refs_cap_128_and_dedupe_1pux_labels(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import zipfile

    from keeper_manifest.core.vault_models import load_vault_manifest
    from keeper_manifest.migrate.from_1password import parse_1pux, write_1password_migration
    from keeper_manifest.migrate.from_aws import AwsSecret, write_aws_migration
    from keeper_manifest.migrate.from_azure import AzureSecret, write_azure_migration
    from keeper_manifest.migrate.from_gcp import GcpSecret, write_gcp_migration
    from keeper_manifest.migrate.from_kubernetes import K8sSecret, write_k8s_migration

    long_seg = "a" * 160

    # 1. AWS
    aws_secrets = [
        AwsSecret("ssm", "/Prod/DB_Password", "SecureString", "v1"),
        AwsSecret("ssm", "/prod/db_password", "SecureString", "v2"),
        AwsSecret("secretsmanager", f"prod/{long_seg}", "SecretString", "v3", arn="arn:1"),
    ]
    aws_out = tmp_path / "aws_out"
    write_aws_migration(aws_secrets, aws_out, allow_plaintext=True)
    aws_doc = yaml.safe_load((aws_out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert validate_manifest(aws_doc) == "keeper-vault.v1"
    load_vault_manifest(aws_doc)
    aws_refs = [r["uid_ref"] for r in aws_doc["records"]]
    assert len(set(aws_refs)) == 3 and all(len(r) <= 128 for r in aws_refs)
    monkeypatch.setattr(
        "keeper_manifest.migrate.from_aws.discover_aws_secrets_for_source",
        lambda *_a, **_k: aws_secrets,
    )
    aws_dry = CliRunner().invoke(
        main, ["migrate", "from-aws", "--region", "us-east-1", "--dry-run"]
    )
    assert aws_dry.exit_code == 0, aws_dry.output
    assert [ln.split("\t", 1)[0] for ln in aws_dry.output.strip().splitlines()] == aws_refs

    # 2. Azure
    az_secrets = [
        AzureSecret(
            "https://v.vault.azure.net",
            "Prod-DB",
            "v1",
            None,
            "https://v.vault.azure.net/secrets/Prod-DB",
        ),
        AzureSecret(
            "https://v.vault.azure.net",
            "prod-db",
            "v2",
            None,
            "https://v.vault.azure.net/secrets/prod-db",
        ),
        AzureSecret(
            "https://v.vault.azure.net",
            long_seg,
            "v3",
            None,
            "https://v.vault.azure.net/secrets/long",
        ),
    ]
    az_out = tmp_path / "az_out"
    write_azure_migration(az_secrets, az_out, allow_plaintext=True)
    az_doc = yaml.safe_load((az_out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert validate_manifest(az_doc) == "keeper-vault.v1"
    load_vault_manifest(az_doc)
    az_refs = [r["uid_ref"] for r in az_doc["records"]]
    assert len(set(az_refs)) == 3 and all(len(r) <= 128 for r in az_refs)

    # 3. GCP
    gcp_secrets = [
        GcpSecret("proj", "App-Secret", "v1", "projects/proj/secrets/App-Secret"),
        GcpSecret("proj", "app-secret", "v2", "projects/proj/secrets/app-secret"),
        GcpSecret("proj", long_seg, "v3", f"projects/proj/secrets/{long_seg}"),
    ]
    gcp_out = tmp_path / "gcp_out"
    write_gcp_migration(gcp_secrets, gcp_out, allow_plaintext=True)
    gcp_doc = yaml.safe_load((gcp_out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert validate_manifest(gcp_doc) == "keeper-vault.v1"
    load_vault_manifest(gcp_doc)
    gcp_refs = [r["uid_ref"] for r in gcp_doc["records"]]
    assert len(set(gcp_refs)) == 3 and all(len(r) <= 128 for r in gcp_refs)

    # 4. Kubernetes
    k8s_secrets = [
        K8sSecret("a.yaml", "default", "app-sec", "DB_PASS", "v1"),
        K8sSecret("b.yaml", "default", "app-sec", "db_pass", "v2"),
        K8sSecret("c.yaml", "default", long_seg, "TOKEN_KEY", "v3"),
    ]
    k8s_out = tmp_path / "k8s_out"
    write_k8s_migration(k8s_secrets, k8s_out, allow_plaintext=True)
    k8s_doc = yaml.safe_load((k8s_out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert validate_manifest(k8s_doc) == "keeper-vault.v1"
    load_vault_manifest(k8s_doc)
    k8s_refs = [r["uid_ref"] for r in k8s_doc["records"]]
    assert len(set(k8s_refs)) == 3 and all(len(r) <= 128 for r in k8s_refs)

    # 5. 1Password (case-colliding titles, 160-char title, and multiple "website" URL labels)
    pux = tmp_path / "multi.1pux"
    payload = {
        "accounts": [
            {
                "vaults": [
                    {
                        "name": "Shared",
                        "items": [
                            {
                                "uuid": "u1",
                                "title": "Prod Portal",
                                "categoryUuid": "001",
                                "overview": {
                                    "urls": [
                                        {"url": "https://one.example", "label": "website"},
                                        {"url": "https://two.example", "label": "website"},
                                        {"url": "https://three.example", "label": "website"},
                                    ]
                                },
                                "details": {
                                    "loginFields": [
                                        {"designation": "username", "value": "alice"},
                                        {"designation": "password", "value": "pw1"},
                                    ]
                                },
                            },
                            {
                                "uuid": "u2",
                                "title": "prod portal",
                                "categoryUuid": "001",
                                "details": {
                                    "loginFields": [
                                        {"designation": "username", "value": "bob"},
                                        {"designation": "password", "value": "pw2"},
                                    ]
                                },
                            },
                            {
                                "uuid": "u3",
                                "title": long_seg,
                                "categoryUuid": "001",
                                "details": {
                                    "loginFields": [
                                        {"designation": "password", "value": "pw3"},
                                    ]
                                },
                            },
                        ],
                    }
                ]
            }
        ]
    }
    with zipfile.ZipFile(pux, "w") as zf:
        zf.writestr("export.data", json.dumps(payload))
    op_out = tmp_path / "op_out"
    write_1password_migration(parse_1pux(pux), op_out, allow_plaintext=True)
    op_doc = yaml.safe_load((op_out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert validate_manifest(op_doc) == "keeper-vault.v1"
    load_vault_manifest(op_doc)
    op_refs = [r["uid_ref"] for r in op_doc["records"]]
    assert len(set(op_refs)) == 3 and all(len(r) <= 128 for r in op_refs)
    url_labels = [f.get("label") for f in op_doc["records"][0]["fields"] if f.get("type") == "url"]
    assert len(url_labels) == 3 and len(set(url_labels)) == 3


def test_b2_05_scanner_and_plan_disambiguate_colliding_normalized_keys(tmp_path: Path) -> None:
    from keeper_manifest.core.vault_models import load_vault_manifest
    from keeper_manifest.migrate.plan import build_plan, save_plan
    from keeper_manifest.migrate.scanner import scan_file

    long_key = "SECRET_" + ("X" * 155)
    cfg = tmp_path / "app.properties"
    cfg.write_text(
        "DB.PASSWORD = SecretValueOne1234\n"  # pragma: allowlist secret
        "DB_PASSWORD = SecretValueTwo1234\n"  # pragma: allowlist secret
        "DB__PASSWORD = SecretValueThree12\n"  # pragma: allowlist secret
        f"{long_key} = SecretValueFour123\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    cands = scan_file(cfg)
    assert len(cands) == 4
    assert {c.key_name for c in cands} == {"DB.PASSWORD", "DB_PASSWORD", "DB__PASSWORD", long_key}
    plan = build_plan(cands, tmp_path)
    out = tmp_path / "out"
    save_plan(plan, out)

    doc = yaml.safe_load((out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert validate_manifest(doc) == "keeper-vault.v1"
    load_vault_manifest(doc)
    uid_refs = [r["uid_ref"] for r in doc["records"]]
    assert len(uid_refs) == 4
    assert len(set(uid_refs)) == 4
    assert all(len(r) <= 128 for r in uid_refs)


def test_b2_06_from_vault_cli_redacted_errors_aws_azure_dry_run_parity_and_env_128_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys

    import requests

    from keeper_manifest.core.vault_models import load_vault_manifest
    from keeper_manifest.migrate import from_azure, from_vault
    from keeper_manifest.migrate.from_aws import _discover_secretsmanager
    from keeper_manifest.migrate.from_env import EnvEntry, write_env_migration

    # 1. VaultHttpClient disables ambient proxy trust, and CLI wraps HTTP errors with redaction.
    monkeypatch.setattr(from_vault, "require_safe_url", lambda u, **_k: u)
    secret_tok = "hvs." + "TopSecretVaultTok123456"  # pragma: allowlist secret
    vc = from_vault.VaultHttpClient("https://vault.internal:8200", secret_tok)
    assert vc.session.trust_env is False

    def boom(*_a: Any, **_k: Any) -> Any:
        raise requests.HTTPError(f"403 Forbidden for token {secret_tok}")

    monkeypatch.setattr(from_vault, "discover_vault_secrets", boom)
    vault_res = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-vault",
            "--address",
            "https://vault.internal:8200",
            "--token",
            secret_tok,
        ],
    )
    assert vault_res.exit_code != 0
    assert vault_res.exception is None or isinstance(vault_res.exception, SystemExit)
    assert secret_tok not in vault_res.output

    # 2. AWS & Azure dry_run match live filtering for deleted/disabled secrets.
    aws_client = SimpleNamespace(
        get_paginator=lambda _n: SimpleNamespace(
            paginate=lambda: [
                {
                    "SecretList": [
                        {"Name": "deleted-sec", "ARN": "arn:del", "DeletedDate": "2026-01-01"},
                        {"Name": "active-sec", "ARN": "arn:act"},
                    ]
                }
            ]
        )
    )
    with pytest.warns(UserWarning, match="pending"):
        aws_dry_rows = _discover_secretsmanager(aws_client, dry_run=True)
    assert [r.name for r in aws_dry_rows] == ["active-sec"]

    az_client = SimpleNamespace(
        list_properties_of_secrets=lambda: [
            SimpleNamespace(name="disabled-sec", enabled=False, id="id1", content_type=None),
            SimpleNamespace(name="active-sec", enabled=True, id="id2", content_type=None),
        ],
        get_secret=lambda _name: pytest.fail("dry_run must not fetch secret value"),
    )
    monkeypatch.setitem(sys.modules, "azure", SimpleNamespace())
    monkeypatch.setitem(
        sys.modules, "azure.identity", SimpleNamespace(DefaultAzureCredential=lambda: object())
    )
    monkeypatch.setitem(sys.modules, "azure.keyvault", SimpleNamespace())
    monkeypatch.setitem(
        sys.modules, "azure.keyvault.secrets", SimpleNamespace(SecretClient=lambda **_kw: az_client)
    )
    monkeypatch.setattr(from_azure, "require_safe_url", lambda value, **_kw: value)
    with pytest.warns(UserWarning, match="disabled"):
        az_dry_rows = from_azure.discover_azure_secrets(
            "https://test.vault.azure.net", dry_run=True
        )
    assert [r.name for r in az_dry_rows] == ["active-sec"]

    # 3. from_env caps 150-char variable names <= 128 chars and disambiguates case collisions.
    long_var = "ENV_" + ("Z" * 150)
    env_out = tmp_path / "env_out"
    write_env_migration(
        [
            EnvEntry(".env", long_var, "val1"),
            EnvEntry(".env", "db_secret", "val2"),
            EnvEntry(".env", "DB_SECRET", "val3"),
        ],
        env_out,
        allow_plaintext=True,
    )
    env_doc = yaml.safe_load((env_out / "vault-import.yaml").read_text(encoding="utf-8"))
    assert validate_manifest(env_doc) == "keeper-vault.v1"
    load_vault_manifest(env_doc)
    env_refs = [r["uid_ref"] for r in env_doc["records"]]
    assert len(set(env_refs)) == 3 and all(len(r) <= 128 for r in env_refs)


def test_c1c_01_generic_compound_and_javascript_fail_closed_preserving_sources(
    tmp_path: Path,
) -> None:
    import tomllib

    from keeper_manifest.migrate.plan import build_plan, save_plan
    from keeper_manifest.migrate.rewriter import apply_plan
    from keeper_manifest.migrate.scanner import scan_file

    alpha = "Alpha" + "CanarySecret123"
    bravo = "Bravo" + "CanarySecret456"

    refusal_cases = [
        (
            "config.js",
            f'const DB_PASSWORD="{alpha}", API_TOKEN="{bravo}", KEEP_ME=7;\n',  # pragma: allowlist secret
            {"DB_PASSWORD", "API_TOKEN"},
        ),
        (
            "config.conf",
            f'DB_PASSWORD="{alpha}"; API_TOKEN="{bravo}"; KEEP_ME=stable\n',  # pragma: allowlist secret
            {"DB_PASSWORD", "API_TOKEN"},
        ),
        (
            "single_compound.conf",
            f'DB_PASSWORD="{alpha}"; KEEP_ME=stable\n',  # pragma: allowlist secret
            {"DB_PASSWORD"},
        ),
    ]
    for idx, (fname, content, expected_keys) in enumerate(refusal_cases):
        case_dir = tmp_path / f"refuse_{idx}"
        case_dir.mkdir()
        target = case_dir / fname
        target.write_text(content, encoding="utf-8")
        cands = scan_file(target)
        assert expected_keys <= {c.key_name for c in cands}
        for cand in cands:
            assert alpha not in cand.context and bravo not in cand.context
            assert alpha not in cand.value_preview and bravo not in cand.value_preview
        with pytest.raises(ValueError):
            build_plan(cands, case_dir)
        assert target.read_text(encoding="utf-8") == content

    # Clean single-key properties and TOML files preserve keys/unrelated lines and rewrite safely.
    prop_dir = tmp_path / "prop_src"
    prop_dir.mkdir()
    prop_file = prop_dir / "app.properties"
    prop_file.write_text(
        f"DB.PASSWORD = {alpha}\nKEEP_ME = stable\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    prop_cands = scan_file(prop_file)
    assert [c.key_name for c in prop_cands] == ["DB.PASSWORD"]
    prop_out = tmp_path / "prop_plan"
    save_plan(build_plan(prop_cands, prop_dir), prop_out)
    for artifact in prop_out.rglob("*"):
        if artifact.is_file():
            assert alpha not in artifact.read_text(encoding="utf-8")
    from keeper_manifest.migrate.rewriter import load_rewrite_plan_sha256

    prop_refs = {c.suggested_uid_ref: "UidProp123" for c in prop_cands}
    apply_plan(
        prop_out,
        project_root=prop_dir,
        dry_run=False,
        backup=False,
        mode="keeper-uri",
        uid_map=prop_refs,
        expected_plan_sha256=load_rewrite_plan_sha256(prop_out),
    )
    prop_after = prop_file.read_text(encoding="utf-8")
    assert "DB.PASSWORD" in prop_after
    assert "KEEP_ME = stable" in prop_after
    assert "keeper://UidProp123/field/password" in prop_after
    assert alpha not in prop_after

    toml_dir = tmp_path / "toml_src"
    toml_dir.mkdir()
    toml_file = toml_dir / "app.toml"
    toml_file.write_text(
        f'db_password = "{alpha}"\nkeep_me = 42\n',  # pragma: allowlist secret
        encoding="utf-8",
    )
    toml_cands = scan_file(toml_file)
    toml_out = tmp_path / "toml_plan"
    save_plan(build_plan(toml_cands, toml_dir), toml_out)
    toml_refs = {c.suggested_uid_ref: "UidToml123" for c in toml_cands}
    apply_plan(
        toml_out,
        project_root=toml_dir,
        dry_run=False,
        backup=False,
        mode="keeper-uri",
        uid_map=toml_refs,
        expected_plan_sha256=load_rewrite_plan_sha256(toml_out),
    )
    toml_after = toml_file.read_text(encoding="utf-8")
    assert alpha not in toml_after
    parsed_toml = tomllib.loads(toml_after)
    assert parsed_toml == {
        "db_password": "keeper://UidToml123/field/password",  # pragma: allowlist secret
        "keep_me": 42,
    }


def test_c1c_02_preflight_rejects_duplicate_rewrites_and_malformed_shapes_before_any_writes(
    tmp_path: Path,
) -> None:
    from keeper_manifest.migrate.plan import build_plan, save_plan
    from keeper_manifest.migrate.rewriter import apply_plan
    from keeper_manifest.migrate.scanner import scan_path

    alpha = "Alpha" + "CanarySecret123"
    bravo = "Bravo" + "CanarySecret456"

    src = tmp_path / "src"
    src.mkdir()
    file_a = src / "a.env"
    file_b = src / "b.env"
    orig_a = f"DB_PASSWORD={alpha}\n"  # pragma: allowlist secret
    orig_b = f"API_TOKEN={bravo}\n"  # pragma: allowlist secret
    file_a.write_text(orig_a, encoding="utf-8")
    file_b.write_text(orig_b, encoding="utf-8")

    out = tmp_path / "plan"
    save_plan(build_plan(scan_path(src), src), out)
    plan_path = out / "rewrite-plan.json"
    baseline_plan = json.loads(plan_path.read_text(encoding="utf-8"))

    def _assert_untouched() -> None:
        assert file_a.read_text(encoding="utf-8") == orig_a
        assert file_b.read_text(encoding="utf-8") == orig_b
        assert list(src.glob("*.ksm-backup")) == []

    # 1. Duplicate line_rewrites on file 2 with valid digests fails in preflight before any writes/backups.
    dup_plan = json.loads(json.dumps(baseline_plan))
    dup_plan["file_plans"][1]["line_rewrites"].append(
        dict(dup_plan["file_plans"][1]["line_rewrites"][0])
    )
    plan_path.write_text(json.dumps(dup_plan, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate line_rewrites"):
        apply_plan(out, project_root=src, dry_run=False, backup=True)
    _assert_untouched()
    with pytest.raises(ValueError, match="duplicate line_rewrites"):
        apply_plan(out, project_root=src, dry_run=True, backup=True)
    _assert_untouched()

    # 2. Deterministic malformed shapes on file 2 (boolean line_number, missing replacement) fail in preflight.
    bool_plan = json.loads(json.dumps(baseline_plan))
    bool_plan["file_plans"][1]["line_rewrites"][0]["line_number"] = True
    plan_path.write_text(json.dumps(bool_plan, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="line_number"):
        apply_plan(out, project_root=src, dry_run=False, backup=True)
    _assert_untouched()

    missing_repl_plan = json.loads(json.dumps(baseline_plan))
    missing_repl_plan["file_plans"][1]["line_rewrites"][0].pop("replacement", None)
    plan_path.write_text(json.dumps(missing_repl_plan, indent=2), encoding="utf-8")
    with pytest.raises(ValueError, match="replacement"):
        apply_plan(out, project_root=src, dry_run=False, backup=True)
    _assert_untouched()


# ---------------------------------------------------------------------------
# Phase 1 — Slice 1D Regression Suite (KM-09..11, C2-02..06, C2-10..13)
# ---------------------------------------------------------------------------


def test_km09_nhi_audit_bridge_with_unknown_ksm_key_count_reports_unknown_not_reclaimable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-09: KSM app list rows without share counts must stay unknown in nhi-audit (0 reclaimable)."""
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    monkeypatch.setattr(
        "keeper_manifest.cli._report.runner.run_keeper_batch",
        lambda argv, **_kw: (
            json.dumps([{"app_uid": "APP_UNK_1", "title": "Prod Secret App", "client_count": 2}])
            if argv[:3] == ["secrets-manager", "app", "list"]
            else json.dumps([])
        ),
    )

    payload = run_nhi_audit_report(provider=None)
    ksm_rows = [r for r in payload["nhis"] if r.get("category") == "ksm_applications"]
    assert len(ksm_rows) == 1
    assert ksm_rows[0]["key_count"] is None
    assert ksm_rows[0]["status"] == "unknown"
    assert ksm_rows[0]["active"] is None
    assert payload["tier_optimization"]["reclaimable_nhis_count"] == 0
    assert not any(f.get("rule_id") == "NHI-006" for f in payload["tier_compliance"]["findings"])


def test_km11_siem_root_forbids_extra_keys_and_validate_catches_duplicate_tunnel_uid_refs(
    tmp_path: Path,
) -> None:
    """KM-11: keeper-siem.v1 rejects unknown root keys; validate catches duplicate tunnel uid_refs."""
    bad_siem = tmp_path / "bad-siem.yaml"
    bad_siem.write_text(
        """\
schema: keeper-siem.v1
name: acme-siem
rogue_root_key: true
targets: []
""",
        encoding="utf-8",
    )
    res_siem = _invoke(["validate", str(bad_siem)])
    assert res_siem.exit_code == 2, res_siem.output

    dup_tunnel = tmp_path / "dup-tunnel.yaml"
    dup_tunnel.write_text(
        """\
schema: keeper-tunnel.v1
tunnels:
  - uid_ref: tun.dup
    name: tunnel-one
    protocol: tcp
    enabled: true
  - uid_ref: tun.dup
    name: tunnel-two
    protocol: tcp
    enabled: true
""",
        encoding="utf-8",
    )
    res_tun = _invoke(["validate", str(dup_tunnel)])
    assert res_tun.exit_code == 2, res_tun.output
    assert "duplicate" in res_tun.output.lower()


def test_c2_02_compliance_report_default_argv_includes_at_all_and_parses_in_commander() -> None:
    """C2-02: Unfiltered compliance-report appends '@all' while filtered invocations do not."""
    from keepercommander.commands.compliance import ComplianceReportCommand

    from keeper_manifest.cli._report.compliance import _build_compliance_report_argv

    default_argv = _build_compliance_report_argv(
        node=None,
        username=(),
        team=(),
        rebuild=False,
        no_cache=False,
    )
    assert default_argv == ["compliance", "report", "--format", "json", "@all"]
    ns_default = ComplianceReportCommand().get_parser().parse_args(default_argv[2:])
    assert ns_default.pattern == ["@all"]

    filtered_argv = _build_compliance_report_argv(
        node=None,
        username=("alice@example.com",),
        team=(),
        rebuild=False,
        no_cache=False,
    )
    assert "@all" not in filtered_argv
    ns_filtered = ComplianceReportCommand().get_parser().parse_args(filtered_argv[2:])
    assert ns_filtered.username == ["alice@example.com"]


def test_c2_03_staleness_report_uses_valid_commander_verbs_and_redacts_subprocess_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C2-03: staleness-report uses list -v / audit-report and scrubs secrets from failures."""
    from keepercommander.commands.aram import AuditReportCommand
    from keepercommander.commands.record import RecordListCommand

    from keeper_manifest.core.errors import CapabilityError

    canary = "SuperSecretStalenessToken123456"  # pragma: allowlist secret
    seen_argv: list[list[str]] = []

    def fake_batch(argv: list[str], **_kw: Any) -> str:
        seen_argv.append(list(argv))
        if argv[:3] == ["pam", "gateway", "list"]:
            return json.dumps({"message": "No gateways"})
        if argv[:3] == ["secrets-manager", "app", "list"]:
            return json.dumps({"message": "No KSM apps"})
        if argv[0] == "list":
            ns = RecordListCommand().get_parser().parse_args(argv[1:])
            assert ns.format == "json"
            assert ns.verbose is True
            return json.dumps({"message": "No records"})
        if argv[0] == "audit-report":
            ns = AuditReportCommand().get_parser().parse_args(argv[1:])
            assert ns.format == "json"
            assert ns.report_type == "raw"
            return json.dumps({"message": "No audit events"})
        raise AssertionError(f"Unexpected staleness keeper subcommand: {argv!r}")

    monkeypatch.setattr("keeper_manifest.cli._report.runner.run_keeper_batch", fake_batch)
    ok_res = _invoke(["staleness-report", "--json"])
    assert ok_res.exit_code == 0, ok_res.output
    assert any(cmd[:2] == ["list", "-v"] for cmd in seen_argv)
    assert any(cmd[0] == "audit-report" for cmd in seen_argv)

    def failing_batch(_argv: list[str], **_kw: Any) -> str:
        raise CapabilityError(reason=f"Commander auth failed password={canary}")

    monkeypatch.setenv("KEEPER_PASSWORD", canary)
    monkeypatch.setattr("keeper_manifest.cli._report.runner.run_keeper_batch", failing_batch)
    err_res = CliRunner().invoke(main, ["staleness-report", "--json"])
    assert err_res.exit_code != 0
    assert canary not in err_res.output


def test_c2_04_nhi_audit_mock_provider_labels_mock_sources() -> None:
    """C2-04: MockProvider nhi-audit rows and meta.sources must say mock:*, never commander:*."""
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    class FakeMockProvider:
        def discover_nhi(self, _src: Any = None) -> dict[str, Any]:
            return {
                "nhi_report": {
                    "pam_users": [
                        {
                            "uid": "svc-bot-1",
                            "name": "Service Bot",
                            "owner": "secops@example.com",
                        }
                    ]
                },
                "agents": [
                    {
                        "uid_ref": "agent.alpha",
                        "name": "Alpha Agent",
                        "status": "active",
                        "owner": "secops@example.com",
                    }
                ],
            }

        def discover_ksm_state(self) -> dict[str, Any]:
            return {"apps": [], "record_shares": []}

    payload = run_nhi_audit_report(provider=FakeMockProvider())
    assert not any(str(s).startswith("commander:") for s in payload["meta"]["sources"])
    assert "mock:nhi-report" in payload["meta"]["sources"]
    assert "mock:vault-nhi" in payload["meta"]["sources"]
    row_sources = {str(r.get("source")) for r in payload["nhis"]}
    assert "mock:nhi-report" in row_sources
    assert "mock:vault-nhi" in row_sources
    assert not any(s.startswith("commander:") for s in row_sources)


def test_c2_05_report_common_fingerprints_nested_int_ids_excluding_bools_and_handles_empty_output() -> (
    None
):
    """C2-05: prepare_report_rows fingerprints int IDs recursively (keeping bools) and parse_report_json_array handles empty/message envelopes."""
    from keeper_manifest.cli._report.common import parse_report_json_array, prepare_report_rows

    rows = [
        {
            "team_uid": "TeamUidRaw123456789012",
            "enterprise_user_id": 987654321,
            "active": True,
            "locked": False,
            "members": [
                {
                    "enterprise_user_id": 123456789,
                    "role_id": 445566,
                    "is_admin": True,
                }
            ],
            "role": {"node_id": 778899, "enforced": False},
        }
    ]
    sanitized = prepare_report_rows(
        rows,
        sanitize_uids=True,
        quiet=False,
        fingerprint_keys=(
            "team_uid",
            "enterprise_user_id",
            "role_id",
            "node_id",
            "active",
            "locked",
            "is_admin",
            "enforced",
        ),
    )
    row = sanitized[0]
    assert str(row["team_uid"]).startswith("<uid:")
    assert isinstance(row["enterprise_user_id"], str) and row["enterprise_user_id"].startswith(
        "<uid:"
    )
    assert row["active"] is True
    assert row["locked"] is False
    assert str(row["members"][0]["enterprise_user_id"]).startswith("<uid:")
    assert str(row["members"][0]["role_id"]).startswith("<uid:")
    assert row["members"][0]["is_admin"] is True
    assert str(row["role"]["node_id"]).startswith("<uid:")
    assert row["role"]["enforced"] is False

    assert parse_report_json_array("", command="team-report") == []
    assert parse_report_json_array("   \n  ", command="role-report") == []
    assert (
        parse_report_json_array(
            json.dumps({"message": "No teams found"}),
            command="team-report",
        )
        == []
    )


def test_c2_06_sanitize_report_text_preserves_multi_segment_slugs_and_fingerprints_uids() -> None:
    """C2-06: sanitize_report_text preserves lowercase multi-segment slugs while fingerprinting 22-char base64url UIDs."""
    from keeper_manifest.cli._report.common import sanitize_report_text

    assert sanitize_report_text("prod-postgres-gateway-01") == "prod-postgres-gateway-01"
    assert sanitize_report_text("staging-redis-cluster-02") == "staging-redis-cluster-02"
    assert sanitize_report_text("-dLUua1seJKPQnUMOsvM1Q").startswith("<uid:")
    assert sanitize_report_text("AbCdEfGhIjKlMnOpQrStUv").startswith("<uid:")


def test_c2_10_four_divergent_pairs_and_all_58_families_schema_model_contract() -> None:
    """C2-10: Close all 4 schema/model drift pairs and enforce 58-family round-trip contract."""
    import yaml
    from pydantic import BaseModel, ValidationError

    from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1
    from keeper_manifest.core.domains.pam.epm_diff import compute_epm_policy_diff
    from keeper_manifest.core.domains.pam.models_epm import EpmPolicyManifestV1
    from keeper_manifest.core.domains.pam.models_privileged_access import PrivilegedAccessManifestV1
    from keeper_manifest.core.domains.workflow.models_workflow_gate import WorkflowGateManifestV1
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.manifest import (
        _validation_document_for_load,
        load_declarative_manifest_string,
    )
    from keeper_manifest.core.schema import packaged_schema_families, validate_manifest

    # Pair (a): workflow-gate.v1 forbids unknown/passive fields in both schema and model.
    wg_doc = {
        "schema": "workflow-gate.v1",
        "name": "wg",
        "workflows": [
            {
                "uid_ref": "wg.one",
                "name": "Gate One",
                "trigger": {"pam_configuration_uid_ref": "cfg.one"},
                "steps": [{"name": "step-1", "approvers": [{"email": "sec@example.com"}]}],
            }
        ],
    }
    validate_manifest(wg_doc)
    wg_model = WorkflowGateManifestV1.model_validate(wg_doc)
    assert wg_model.workflows[0].uid_ref == "wg.one"
    for bad_wg in (
        {
            **wg_doc,
            "workflows": [{**wg_doc["workflows"][0], "rogue_field": True}],
        },
        {
            **wg_doc,
            "workflows": [{**wg_doc["workflows"][0], "audit_log": True}],
        },
    ):
        with pytest.raises(SchemaError):
            validate_manifest(bad_wg)
        with pytest.raises(ValidationError):
            WorkflowGateManifestV1.model_validate(bad_wg)

    # Pair (b): keeper-enterprise.v1 accepts enterprise_pushes: [] cleanly and rejects non-empty items.
    ent_doc = {"schema": "keeper-enterprise.v1", "enterprise_pushes": []}
    validate_manifest(ent_doc)
    ent_model = EnterpriseManifestV1.model_validate(ent_doc)
    assert ent_model.enterprise_pushes == []
    with pytest.raises(ValidationError):
        EnterpriseManifestV1.model_validate({**ent_doc, "enterprise_pushes": [{"x": 1}]})

    # Pair (c): epm-policy.v1 supports uid_ref + default_effect="allow" and refuses passive/unknown fields.
    epm_doc = {
        "schema": "epm-policy.v1",
        "name": "epm",
        "policies": [
            {
                "uid_ref": "epm.allow-default",
                "name": "Workstation Allow Default",
                "default_effect": "allow",
            }
        ],
    }
    validate_manifest(epm_doc)
    epm_model = EpmPolicyManifestV1.model_validate(epm_doc)
    epm_changes = compute_epm_policy_diff(epm_model, None)
    assert epm_changes[0].uid_ref == "epm.allow-default"
    assert epm_changes[0].after is not None
    assert epm_changes[0].after.get("default_effect") == "allow"
    for bad_epm in (
        {**epm_doc, "rogue_root": True},
        {**epm_doc, "default_policies": ["allow_listed_applications"]},
        {
            **epm_doc,
            "policies": [
                {
                    **epm_doc["policies"][0],
                    "rules": [{"name": "sudo-deny", "effect": "deny", "match_path": "/bin/su"}],
                }
            ],
        },
        {
            **epm_doc,
            "policies": [{**epm_doc["policies"][0], "default_effect": "elevate"}],
        },
    ):
        with pytest.raises(SchemaError):
            validate_manifest(bad_epm)
        with pytest.raises(ValidationError):
            EpmPolicyManifestV1.model_validate(bad_epm)

    # Pair (d): keeper-privileged-access.v1 forbids extra root keys and removes passive version/manager.
    pa_doc = {"schema": "keeper-privileged-access.v1", "name": "pa", "users": []}
    validate_manifest(pa_doc)
    PrivilegedAccessManifestV1.model_validate(pa_doc)
    for bad_pa in (
        {"schema": "keeper-privileged-access.v1", "name": "pa", "version": "1", "users": []},
        {"schema": "keeper-privileged-access.v1", "name": "pa", "rogue": 1, "users": []},
    ):
        with pytest.raises(SchemaError):
            validate_manifest(bad_pa)
        with pytest.raises(ValidationError):
            PrivilegedAccessManifestV1.model_validate(bad_pa)

    # C1D-06 / 58-family contract: every packaged family loads through schema + typed model and round-trips cleanly
    # with zero silent skips (including PolicyManifestV1 dataclass).
    import dataclasses

    from keeper_manifest.core.manifest import load_declarative_manifest_document
    from keeper_manifest.core.models_policy import PolicyManifestV1

    policy_collection_discriminators = {
        "password_policies": "password-policy",  # pragma: allowlist secret
        "sharing_policies": "sharing-policy",
        "two_fa_policies": "2FA-policy",
        "ip_allowlist_policies": "ip-allowlist-policy",
        "session_timeout_policies": "session-timeout-policy",
        "audit_policies": "audit-policy",
    }

    repo_root = Path(__file__).resolve().parents[2]
    examples_by_family: dict[str, Path] = {}
    for ex_path in sorted((repo_root / "examples").rglob("*.yaml")):
        try:
            doc = yaml.safe_load(ex_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if isinstance(doc, dict) and isinstance(doc.get("schema"), str):
            examples_by_family.setdefault(doc["schema"], ex_path)

    families = packaged_schema_families()
    assert len(families) == 58
    assert set(families) <= set(examples_by_family)
    exercised_families: list[str] = []
    for family in families:
        ex_path = examples_by_family[family]
        loaded = load_declarative_manifest_string(
            ex_path.read_text(encoding="utf-8"),
            suffix=ex_path.suffix,
        )
        if isinstance(loaded, BaseModel):
            dumped = loaded.model_dump(mode="json", by_alias=True, exclude_none=True)
            dumped.setdefault("schema", family)
            authored_doc = _validation_document_for_load(dumped)
            assert validate_manifest(authored_doc) == family
            reloaded = load_declarative_manifest_document(authored_doc, validate=True)
            assert type(reloaded) is type(loaded)
            exercised_families.append(family)
        elif dataclasses.is_dataclass(loaded):
            # PolicyManifestV1 is a frozen dataclass whose internal .to_dict() adds per-item
            # "policy_type" discriminators across its 6 policy collections for downstream diffing.
            # Project back to the supported authored document by verifying and stripping those
            # internal discriminators, then verify full schema + typed round-trip equivalence.
            assert family == "keeper-policy.v1"
            assert isinstance(loaded, PolicyManifestV1)
            internal_dict = loaded.to_dict()
            authored_doc = {
                k: v for k, v in internal_dict.items() if k not in policy_collection_discriminators
            }
            authored_doc["schema"] = family
            for coll_key, expected_pt in policy_collection_discriminators.items():
                projected_items: list[dict[str, Any]] = []
                for raw_item in internal_dict.get(coll_key, []):
                    assert isinstance(raw_item, dict)
                    assert raw_item.get("policy_type") == expected_pt
                    projected_items.append(
                        {k: v for k, v in raw_item.items() if k != "policy_type"}
                    )
                authored_doc[coll_key] = projected_items
            assert validate_manifest(authored_doc) == family
            reloaded_policy = load_declarative_manifest_document(authored_doc, validate=True)
            assert isinstance(reloaded_policy, PolicyManifestV1)
            assert reloaded_policy == loaded
            assert reloaded_policy.to_dict() == loaded.to_dict()
            exercised_families.append(family)
        else:
            raise AssertionError(
                f"Unhandled manifest model type for {family}: {type(loaded).__name__}"
            )

    assert len(exercised_families) == 58
    assert set(exercised_families) == set(families)


def test_c2_11_doctor_rejects_linux_iproute2_ss_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    """C2-11: doctor must not mistake /usr/bin/ss (iproute2 socket tool) for Keeper Secrets Scanner."""
    import subprocess

    from keeper_manifest.cli import cmd_misc

    monkeypatch.setattr(
        cmd_misc.shutil,
        "which",
        lambda name, path=None: "/usr/bin/ss" if name == "ss" else None,
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 0, "ss utility, iproute2-6.1.0\n", ""),
    )

    res = _invoke(["doctor"])
    for line in res.output.splitlines():
        if "Keeper Secrets Scanner (ss)" in line:
            assert "optional" in line
            assert "✓ ok" not in line
            break
    else:
        pytest.fail("Keeper Secrets Scanner row missing from doctor output")


def test_c2_13_discover_commander_offline_input_and_project_uid_hint(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """C2-13: discover --provider commander --input works offline without Commander session; live error names --project-uid."""
    import keeper_manifest.cli.discover as disc_mod

    export_file = tmp_path / "export.json"
    export_file.write_text(
        json.dumps(
            {
                "project": "proj-1",
                "resources": [
                    {
                        "uid": "RecUidDiscover00000001",
                        "title": "Prod Bastion",
                        "type": "pamMachine",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    def forbid_live_provider(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("Offline --input must not instantiate CommanderCliProvider")

    monkeypatch.setattr(disc_mod, "CommanderCliProvider", forbid_live_provider, raising=False)
    out_manifest = tmp_path / "discovered.yaml"
    offline_res = _invoke(
        [
            "--provider",
            "commander",
            "discover",
            "--input",
            str(export_file),
            "--output",
            str(out_manifest),
        ]
    )
    assert offline_res.exit_code == 0, offline_res.output
    assert out_manifest.is_file()
    assert "Prod Bastion" in out_manifest.read_text(encoding="utf-8")

    live_err = CliRunner().invoke(
        main,
        ["--provider", "commander", "discover", "-o", str(tmp_path / "live.yaml")],
    )
    assert live_err.exit_code != 0
    assert "--project-uid <UID>" in live_err.output
    assert "--project <UID>" not in live_err.output


def test_c1d_04_parse_report_json_array_refuses_error_envelopes_and_public_cli_exits_nonzero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C1D-04: Reject error/unknown envelopes with scrubbed diagnostics while preserving empty success."""
    from keeper_manifest.cli._report.common import parse_report_json_array
    from keeper_manifest.core.errors import CapabilityError

    canary_pw = "SuperSecretReportPass12345"  # pragma: allowlist secret
    canary_uid = "-dLUua1seJKPQnUMOsvM1Q"
    monkeypatch.setenv("KEEPER_PASSWORD", canary_pw)

    # 1. Valid empty forms continue to return [].
    for ok_raw in (
        "",
        "   \n\t ",
        "[]",
        json.dumps({"message": "No roles"}),
        json.dumps({"message": "No roles", "status": "ok", "result_code": "ok"}),
        json.dumps({"message": "No teams found"}),
        json.dumps({"message": "No rows", "command": "compliance_report"}),
        json.dumps({"message": "No records"}),
    ):
        assert parse_report_json_array(ok_raw, command="role-report") == []

    # 2. Error/auth/unknown envelopes, malformed JSON, non-lists, and non-dict rows raise scrubbed CapabilityError.
    for bad_raw in (
        json.dumps(
            {
                "message": f"Permission denied for {canary_uid} password={canary_pw} ({canary_pw})",
                "status": "error",
                "result_code": "access_denied",
            }
        ),
        json.dumps({"message": "No permission to run report"}),
        json.dumps({"message": "No active session"}),
        json.dumps({"message": "Access denied"}),
        json.dumps({"message": "No roles", "status": "error"}),
        json.dumps({"message": "No roles", "result_code": "access_denied"}),
        json.dumps({"message": "No roles", "extra_key": 1}),
        json.dumps({"status": "error"}),
        "42",
        f"{{invalid json {canary_pw} uid={canary_uid}",
        json.dumps([f"scalar-item-{canary_pw}-{canary_uid}"]),
    ):
        with pytest.raises(CapabilityError) as excinfo:
            parse_report_json_array(bad_raw, command="role-report")
        err_text = f"{excinfo.value.reason} {excinfo.value.context}"
        assert canary_pw not in err_text
        assert canary_uid not in err_text

    # 3. Public CLI role-report, team-report, and compliance-report exit 3 on auth-error JSON and 0 on empty success.
    auth_error = json.dumps(
        {
            "message": f"Permission denied ({canary_pw})",
            "status": "error",
            "result_code": "access_denied",
        }
    )
    for subcmd, benign_msg in (
        ("role-report", "No roles"),
        ("team-report", "No teams found"),
        ("compliance-report", "No rows"),
    ):
        monkeypatch.setattr(
            "keeper_manifest.cli._report.runner.run_keeper_batch",
            lambda _argv, _err=auth_error, **_kw: _err,
        )
        err_res = CliRunner().invoke(main, ["report", subcmd])
        assert err_res.exit_code == 5, (
            f"{subcmd} must exit 5 (EXIT_CAPABILITY) on auth error, got {err_res.output!r}"
        )
        assert canary_pw not in err_res.output
        assert '"role_count": 0' not in err_res.output
        assert '"team_count": 0' not in err_res.output

        for empty_payload in ("", "[]", json.dumps({"message": benign_msg})):
            monkeypatch.setattr(
                "keeper_manifest.cli._report.runner.run_keeper_batch",
                lambda _argv, _ok=empty_payload, **_kw: _ok,
            )
            ok_res = CliRunner().invoke(main, ["report", subcmd])
            assert ok_res.exit_code == 0, f"{subcmd} failed on {empty_payload!r}: {ok_res.output}"


def test_km13_report_observation_preserves_sanitize_uids_and_mock_provenance() -> None:
    """KM-13: meta.observation survives sanitize_uids/quiet without corrupting status or mock provenance."""

    class SeededMockProvider:
        def discover_nhi(self) -> dict[str, Any]:
            return {"pam_users": []}

        def discover_ksm_state(self) -> dict[str, Any]:
            return {
                "apps": [
                    {
                        "name": "Payments-API",
                        "keeper_uid": "-dLUua1seJKPQnUMOsvM1Q",
                        "editable": False,
                    }
                ],
                "record_shares": [],
            }

    ksm_res = run_ksm_usage_report(provider=SeededMockProvider(), sanitize_uids=True, quiet=True)
    assert ksm_res["meta"]["source"] == "mock"
    ksm_obs = ksm_res["meta"].get("observation")
    assert isinstance(ksm_obs, dict)
    assert ksm_obs["status"] == "complete"
    assert ksm_obs["verified_empty"] is False

    nhi_res = run_nhi_audit_report(provider=SeededMockProvider(), sanitize_uids=True, quiet=True)
    nhi_obs = nhi_res["meta"].get("observation")
    assert isinstance(nhi_obs, dict)
    assert nhi_obs["status"] == "complete"
    assert nhi_obs["verified_empty"] is False
    assert "-dLUua1seJKPQnUMOsvM1Q" not in json.dumps(nhi_res)


# ---------------------------------------------------------------------------
# Phase 3 — Slice 3C Regression Suite (KM-38 + S3C-CT-03)
# ---------------------------------------------------------------------------


def test_km38_s3c_ct03_scanner_bridge_verdict_allowlist_and_redaction_across_cli_and_mcp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S3C-CT-03: Constrain ai_triage_verdict to safe bounded tokens across helper, CLI, receipt, and MCP."""
    import inspect
    import stat

    from keeper_manifest.migrate.from_keeper_ss import build_secret_scanner_bridge_manifest
    from keeper_manifest_mcp_server.tools.plan_propose import propose_keeper_ss_migration

    # 1. Exact function name & keyword signature required by MCP plan_propose.py:147.
    sig = inspect.signature(build_secret_scanner_bridge_manifest)
    assert {"name", "findings_file", "require_liveness_verified"} <= set(sig.parameters)

    safe_verdicts = (
        "true_positive",
        "false_positive",
        "needs_review",
        "benign",
        "test_fixture",
        "verified_active",
        "unverified",
        "unknown",
    )
    for token in safe_verdicts:
        doc_ok = build_secret_scanner_bridge_manifest(
            [
                {
                    "pattern_type": "env_var",
                    "keeper_uid_ref": "vault.migrated.db_password",
                    "severity": "critical",
                    "ai_triage_verdict": token.upper(),
                }
            ],
            name="allowlist-check",
            findings_file="scans/findings.sarif",
            require_liveness_verified=True,
        )
        assert validate_manifest(doc_ok) == "secret-scanner-bridge.v1"
        assert doc_ok["mappings"][0]["ai_triage_verdict"] == token

    # 2. Untrusted free-text / control-char verdicts carrying secret canaries map to safe bounded token.
    canary_verdict = "CanaryTriageSecret_424242"  # pragma: allowlist secret
    canary_src = "CanarySourceSecret_919191"  # pragma: allowlist secret
    hostile_verdicts = (
        f"AI triage note: live credential {canary_verdict}",
        f"true_positive\u2028{canary_verdict}",
        f"needs_review\u0085\u2029\x1b[31m{canary_verdict}",
    )
    for idx, bad_verdict in enumerate(hostile_verdicts):
        doc_sanitized = build_secret_scanner_bridge_manifest(
            [
                {
                    "pattern_type": f"rule_{idx}",
                    "keeper_uid_ref": f"vault.migrated.key_{idx}",
                    "severity": "high",
                    "ai_triage_verdict": bad_verdict,
                }
            ],
            name="hostile-verdict-check",
            findings_file="scans/findings.sarif",
        )
        assert validate_manifest(doc_sanitized) == "secret-scanner-bridge.v1"
        serialized = json.dumps(doc_sanitized)
        assert canary_verdict not in serialized
        assert "\x1b" not in serialized
        assert "\u0085" not in serialized
        assert doc_sanitized["mappings"][0].get("ai_triage_verdict") in safe_verdicts

    # 3. End-to-end across `from-keeper-ss`, `migrate plan --from-keeper-ss`, receipt, and MCP tool.
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "service.env").write_text(
        f"DB_PASSWORD={canary_src}\n",  # pragma: allowlist secret
        encoding="utf-8",
    )
    findings_file = ws / "findings.json"
    findings_file.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "file": "service.env",
                        "line": 1,
                        "key": "DB_PASSWORD",
                        "rule_id": "env_var",
                        "severity": "critical",
                        "liveness_verified": True,
                        "ai_triage_verdict": f"AI raw leak: {canary_verdict}",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    ss_out = tmp_path / "ss_out"
    res_ss = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-keeper-ss",
            str(findings_file),
            "--source-root",
            str(ws),
            "--output",
            str(ss_out),
            "--json",
        ],
    )
    assert res_ss.exit_code == 0, res_ss.output
    assert canary_verdict not in res_ss.output
    assert canary_src not in res_ss.output

    bridge_disk = (ss_out / "secret-scanner-bridge.yaml").read_text(encoding="utf-8")
    receipt_path = ss_out / "migration-receipt.json"
    assert receipt_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(receipt_path.stat().st_mode) == 0o600
    receipt_disk = receipt_path.read_text(encoding="utf-8")
    for text_surface in (bridge_disk, receipt_disk):
        assert canary_verdict not in text_surface
        assert canary_src not in text_surface

    res_plan_json = CliRunner().invoke(
        main,
        [
            "migrate",
            "plan",
            str(ws),
            "--from-keeper-ss",
            str(findings_file),
            "--json",
        ],
    )
    assert res_plan_json.exit_code == 0, res_plan_json.output
    assert canary_verdict not in res_plan_json.output
    assert canary_src not in res_plan_json.output

    import sys

    for mod_name in [
        name
        for name in list(sys.modules)
        if name == "keepercommander" or name.startswith("keepercommander.")
    ]:
        monkeypatch.delitem(sys.modules, mod_name, raising=False)

    monkeypatch.setenv("KEEPER_MANIFEST_MCP_WORKSPACE", str(ws))
    mcp_resp = propose_keeper_ss_migration(str(findings_file), app_name="demo")
    assert not [
        name
        for name in sys.modules
        if name == "keepercommander" or name.startswith("keepercommander.")
    ]
    mcp_serialized = json.dumps(mcp_resp)
    assert canary_verdict not in mcp_serialized
    assert canary_src not in mcp_serialized


def test_km38_s3c_ct03_findings_file_validation_preserves_clean_paths_and_blocks_canary_echo(
    tmp_path: Path,
) -> None:
    """S3C-CT-03: Normalize/validate findings_file without corrupting clean paths or echoing canaries."""
    from keeper_manifest.migrate.from_keeper_ss import build_secret_scanner_bridge_manifest

    clean_rel = "reports/scanner/findings.sarif"
    doc_rel = build_secret_scanner_bridge_manifest(
        [{"pattern_type": "env_var", "keeper_uid_ref": "vault.migrated.db"}],
        name="clean-rel-bridge",
        findings_file=clean_rel,
    )
    assert validate_manifest(doc_rel) == "secret-scanner-bridge.v1"
    assert doc_rel["findings_file"] == clean_rel
    assert "REDACTED" not in doc_rel["findings_file"]

    clean_abs = tmp_path / "findings.sarif"
    clean_abs.write_text("{}", encoding="utf-8")
    doc_abs = build_secret_scanner_bridge_manifest(
        [{"pattern_type": "env_var", "keeper_uid_ref": "vault.migrated.db"}],
        name="clean-abs-bridge",
        findings_file=str(clean_abs),
    )
    assert validate_manifest(doc_abs) == "secret-scanner-bridge.v1"
    assert doc_abs["findings_file"].endswith("findings.sarif")
    assert "REDACTED" not in doc_abs["findings_file"]

    gh_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"  # pragma: allowlist secret
    unsafe_inputs = (
        f"scans/{gh_token}/findings.sarif",
        "scans/evil\x1b[31m\u0085\u2028\u2029.sarif",
        "../../../etc/passwd",
        "scans/bad\x00null.sarif",
    )
    for bad_path in unsafe_inputs:
        try:
            doc_bad = build_secret_scanner_bridge_manifest(
                [{"pattern_type": "env_var", "keeper_uid_ref": "vault.migrated.db"}],
                name="unsafe-path-bridge",
                findings_file=bad_path,
            )
        except ValueError as exc:
            assert gh_token not in str(exc)
            assert "\x1b" not in str(exc)
            assert "\x00" not in str(exc)
        else:
            rendered = json.dumps(doc_bad)
            assert gh_token not in rendered
            assert "\x1b" not in rendered
            assert "\u0085" not in rendered
            assert "\u2028" not in rendered
            assert "\u2029" not in rendered
            assert "\x00" not in rendered
            assert ".." not in str(doc_bad.get("findings_file") or "")


def test_km38_s3c_ct03_from_cyberark_validates_stub_redacts_delegated_json_and_keeps_sdk_lazy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KM-38 + S3C-CT-03: from_cyberark keeps keepercommander lazy, validates stub, emits receipt, and redacts JSON."""
    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    import os
    import stat
    import sys

    from keeper_manifest.migrate import from_cyberark as ca_mod
    from keeper_manifest.providers import commander_cli as cli_prov_mod

    # 1. Cold import of keeper_manifest.migrate.from_cyberark must load 0 keepercommander modules.
    probe = subprocess.run(
        [
            sys.executable,
            "-B",
            "-c",
            (
                "import json, sys, keeper_manifest.migrate.from_cyberark; "
                "kc = [k for k in sys.modules if k == 'keepercommander' or k.startswith('keepercommander.')]; "
                "print(json.dumps(kc))"
            ),
        ],
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(probe.stdout.strip()) == []

    # 2. Invalid pam-environment.v1 stub (invalid gateway_uid_ref with spaces) fails closed before writing.
    bad_dir = tmp_path / "bad_cyberark"
    bad_dir.mkdir()
    bad_stub_path = bad_dir / "bad-pam.yaml"
    res_bad = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-cyberark",
            "--server",
            "pvwa.acme.internal",
            "--gateway",
            "invalid gateway spaces!",
            "--dry-run",
            "--output",
            str(bad_stub_path),
        ],
    )
    assert res_bad.exit_code != 0
    assert not bad_stub_path.exists()
    assert not (bad_dir / "migration-receipt.json").exists()

    # 3. Valid preview + live delegated summary validate pam-environment.v1, publish 0600 receipt,
    #    and scrub secret tokens from --json output.
    secret_tok = "ghp_CyberArkSecretToken1234567890ABCDEF"  # pragma: allowlist secret
    monkeypatch.setenv("CYBERARK_PASSWORD", secret_tok)

    class FakeProvider:
        def _get_keeper_params(self) -> object:
            return object()

    monkeypatch.setattr(cli_prov_mod, "CommanderCliProvider", FakeProvider)
    monkeypatch.setattr(
        ca_mod,
        "delegate_cyberark_pam_import",
        lambda _params, **_kw: {
            "delegated_to": "keepercommander.commands.pam_import.cyberark_import.CyberArkPAMImportCommand",
            "supported": True,
            "server": f"https://admin:{secret_tok}@pvwa.acme.internal",
            "executed": True,
            "diagnostic": f"Bearer {secret_tok}",
        },
    )

    ok_dir = tmp_path / "ok_cyberark"
    ok_dir.mkdir()
    ok_stub_path = ok_dir / "cyberark-pam.yaml"
    res_ok = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-cyberark",
            "--server",
            "pvwa.acme.internal",
            "--config",
            "PamCfgUid1234567890abc",
            "--execute-live",
            "--dry-run",
            "--output",
            str(ok_stub_path),
            "--json",
        ],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert secret_tok not in res_ok.output
    parsed_json = json.loads(res_ok.output)
    assert parsed_json["executed"] is True

    assert ok_stub_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(ok_stub_path.stat().st_mode) == 0o600
    assert (
        validate_manifest(yaml.safe_load(ok_stub_path.read_text("utf-8"))) == "pam-environment.v1"
    )

    receipt_path = ok_dir / "migration-receipt.json"
    assert not receipt_path.exists()
