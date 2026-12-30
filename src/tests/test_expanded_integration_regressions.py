"""Reproductions for independently validated report/CLI/importer findings."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest
from click.testing import CliRunner


def test_ksm_inventory_never_counts_monthly_usage_events_as_apps(monkeypatch) -> None:
    from keeper_manifest.cli._report import ksm_usage

    commands = []

    def run(argv, **_kwargs):
        commands.append(argv)
        if "usage" in argv:
            return json.dumps([{"Email": "operator@example.test", "API Usage per Month": 10000}])
        return json.dumps([{"app_uid": "APP", "name": "Inventory app", "key_count": 2}])

    monkeypatch.setattr(ksm_usage.keeper_runner, "run_keeper_batch", run)
    report = ksm_usage.run_ksm_usage_report()
    assert [a["name"] for a in report["apps"]] == ["Inventory app"]
    assert report["total_keys"] == 2
    assert commands[0][:3] == ["secrets-manager", "app", "list"]


def _ksm_provider():
    return SimpleNamespace(
        discover_nhi=lambda *_a: {"nhi_report": {}},
        discover_ksm_state=lambda: {
            "apps": [
                {
                    "uid_ref": "app-one",
                    "keeper_uid": "AaBbCcDdEeFfGgHhIiJjKk",
                    "name": "One",
                    "owner": "",
                },
                {
                    "uid_ref": "app-two",
                    "keeper_uid": "ZzYyXxWwVvUuTtSsRrQqPp",
                    "name": "Two",
                    "owner": "",
                },
            ],
            "record_shares": [
                {"app_uid_ref": "app-one", "record_uid_ref": "record.db", "editable": True},
                {"app_uid_ref": "app-two", "record_uid_ref": "record.db", "editable": False},
            ],
        },
    )


def test_nhi_hybrid_deduplicates_manifest_handles_and_live_uids() -> None:
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    report = run_nhi_audit_report(
        provider=_ksm_provider(),
        manifest_documents=[
            (
                "manifest:m",
                {
                    "schema": "ksm.v1",
                    "apps": [{"uid_ref": "app-one", "name": "One"}],
                },
            )
        ],
    )
    assert report["summary"]["total_nhis"] == 2


def test_nhi_live_owner_privilege_and_scope_metadata_are_not_fabricated() -> None:
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    report = run_nhi_audit_report(provider=_ksm_provider())
    assert any(r["editable"] for r in report["nhis"])
    assert all(not r["owner"] for r in report["nhis"])
    assert {f["rule_id"] for f in report["tier_compliance"]["findings"]} >= {"NHI-001", "NHI-004"}
    assert "consolidate_duplicate_ksm_apps" in {
        r["action"] for r in report["tier_optimization"]["recommendations"]
    }


def test_nhi_over_largest_tier_does_not_invent_a_compliant_limit() -> None:
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    report = run_nhi_audit_report(
        manifest_documents=[
            (
                "manifest:large",
                {
                    "schema": "ksm.v1",
                    "apps": [
                        {"uid_ref": f"app-{i}", "key_count": 1, "owner": "owner"}
                        for i in range(2501)
                    ],
                },
            )
        ]
    )
    assert report["tier_optimization"]["tier_limit"] is None
    assert report["tier_optimization"]["over_limit_by"] is None
    assert report["tier_optimization"]["tier_compliant"] is None
    assert report["tier_optimization"]["entitlement_source"] == "unknown"


def test_unobserved_live_metadata_produces_evidence_gaps_not_safe_defaults() -> None:
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    source = SimpleNamespace(
        discover_nhi=lambda *_a: {},
        discover_ksm_apps=lambda: [
            {"app_uid": "APP", "name": "Only inventory fields", "record_count": 1}
        ],
    )
    report = run_nhi_audit_report(provider=source)
    assert report["nhis"][0]["owner"] is None
    assert report["nhis"][0]["editable"] is None
    assert report["tier_compliance"]["unknown_nhis"] == 1
    assert report["tier_compliance"]["compliance_score_pct"] is None
    assert not any(
        f["rule_id"] in {"NHI-001", "NHI-004"} for f in report["tier_compliance"]["findings"]
    )


@pytest.mark.parametrize("flag", ["quiet", "sanitize_uids"])
def test_nhi_identity_scrubbing_covers_messages_and_recommendation_targets(flag: str) -> None:
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    report = run_nhi_audit_report(
        provider=_ksm_provider(),
        manifest_documents=[
            (
                "manifest:m",
                {
                    "schema": "ksm.v1",
                    "apps": [{"uid_ref": "app-one"}, {"uid_ref": "app-two"}],
                },
            )
        ],
        **{flag: True},
    )
    rendered = json.dumps(report)
    for identity in ("AaBbCcDdEeFfGgHhIiJjKk", "ZzYyXxWwVvUuTtSsRrQqPp", "app-one", "app-two"):
        assert identity not in rendered


@pytest.mark.parametrize("key", ["strength", "password_strength", "passwordStrength"])
def test_vault_health_strong_numeric_password_score_is_not_weak(key: str) -> None:
    from keeper_manifest.cli._report.vault_health import _has_weak_password_indicator

    assert not _has_weak_password_indicator({key: 85})
    assert _has_weak_password_indicator({key: 15})


@pytest.mark.parametrize("key", ["folders", "shared_folders"])
def test_vault_health_plural_folder_links_are_not_orphans(key: str) -> None:
    from keeper_manifest.cli._report.vault_health import _is_orphan_record

    assert not _is_orphan_record({key: [{"uid": "FOLDER"}]})


def test_env_import_preserves_export_and_distinct_same_key_files(tmp_path) -> None:
    from keeper_manifest.migrate.from_env import _build_manifest, discover_env_entries

    (tmp_path / ".env.one").write_text("export API_KEY=one\n")
    (tmp_path / ".env.two").write_text("API_KEY=two\n")
    entries = discover_env_entries(tmp_path)
    assert [e.key for e in entries] == ["API_KEY", "API_KEY"]
    records = _build_manifest(entries)["records"]
    assert len(records) == 2 and len({r["uid_ref"] for r in records}) == 2


def test_never_observed_rotation_is_not_silently_omitted() -> None:
    from keeper_manifest.cli.cmd_staleness import build_staleness_rows

    rows = build_staleness_rows(
        [], [{"resource_uid": "UNKNOWN", "name": "No history"}], overdue_days=90
    )
    assert len(rows) == 1
    assert rows[0]["status"] == "UNKNOWN"
    assert rows[0]["last_rotated"] is None


@pytest.mark.parametrize("args", [["--json"], ["--format", "sarif"]])
def test_migrate_critical_scan_exit_status_matches_human_output(tmp_path, args) -> None:
    from keeper_manifest.cli.main import main

    path = tmp_path / ".env"
    path.write_text("AWS_SECRET_ACCESS_KEY=0123456789012345678901234567890123456789\n")
    result = CliRunner().invoke(main, ["migrate", "scan", str(path), *args])
    assert result.exit_code == 2, result.output


def test_ksm_ref_json_scan_exits_nonzero_for_plaintext(tmp_path) -> None:
    from keeper_manifest.cli.main import main

    path = tmp_path / "vault.yaml"
    path.write_text(
        "schema: keeper-vault.v1\nrecords:\n- uid_ref: login\n  type: login\n  title: Login\n  password: plaintext\n"
    )
    result = CliRunner().invoke(main, ["ksm-ref", "scan", str(path), "--json"])
    assert result.exit_code == 2, result.output


def test_aws_dry_run_lists_metadata_without_decrypting(monkeypatch) -> None:
    import sys

    from keeper_manifest.migrate.from_aws import discover_aws_secrets

    class Client:
        def get_paginator(self, name):
            return SimpleNamespace(
                paginate=lambda **_kw: (
                    [{"Parameters": [{"Name": "/app/password", "Type": "SecureString"}]}]
                    if name == "describe_parameters"
                    else [{"SecretList": [{"Name": "password", "ARN": "arn:secret"}]}]
                )
            )

        def get_parameters(self, **_kw):
            pytest.fail("dry-run decrypted SSM values")

        def get_secret_value(self, **_kw):
            pytest.fail("dry-run fetched secret plaintext")

    monkeypatch.setitem(
        sys.modules,
        "boto3",
        SimpleNamespace(Session=lambda **_kw: SimpleNamespace(client=lambda _n: Client())),
    )
    rows = discover_aws_secrets("eu-west-1", dry_run=True)
    assert len(rows) == 2 and all(r.value is None for r in rows)


def test_aws_binary_secret_manifest_preserves_all_bytes() -> None:
    import base64

    from keeper_manifest.migrate.from_aws import AwsSecret, _record_for_secret

    raw = b"\x00\xffbinary\n"
    record = _record_for_secret(AwsSecret("secretsmanager", "binary", "SecretBinary", raw))
    encoded = record["fields"][0]["value"][0]
    assert base64.b64decode(encoded) == raw
    assert any(
        f.get("label") == "content_encoding" and f["value"] == ["base64"] for f in record["custom"]
    )


def test_aws_pending_secret_does_not_abort_other_secrets() -> None:
    from keeper_manifest.migrate.from_aws import _discover_secretsmanager

    class Client:
        def get_paginator(self, _name):
            return SimpleNamespace(
                paginate=lambda: [
                    {
                        "SecretList": [
                            {"Name": "pending", "ARN": "bad", "DeletedDate": "2026-01-01"},
                            {"Name": "active", "ARN": "good"},
                        ]
                    }
                ]
            )

        def get_secret_value(self, *, SecretId):
            # pragma: allowlist nextline secret - Assertion diagnostic text; not a credential.
            assert SecretId == "good", "pending deletion must not be fetched"
            # pragma: allowlist nextline secret - Synthetic secret value returned by fake AWS client.
            return {"SecretString": "active-value"}

    with pytest.warns(UserWarning, match="pending"):
        rows = _discover_secretsmanager(Client())
    assert [r.name for r in rows] == ["active"]


def test_azure_dry_run_and_disabled_secret_do_not_fetch_values(monkeypatch) -> None:
    import sys

    from keeper_manifest.migrate import from_azure

    calls = []
    client = SimpleNamespace(
        list_properties_of_secrets=lambda: [
            SimpleNamespace(name="disabled", enabled=False, id="disabled", content_type=None),
            SimpleNamespace(name="active", enabled=True, id="active", content_type=None),
        ],
        get_secret=lambda name: calls.append(name) or SimpleNamespace(value="value", id=name),
    )
    monkeypatch.setitem(sys.modules, "azure", SimpleNamespace())
    monkeypatch.setitem(
        sys.modules, "azure.identity", SimpleNamespace(DefaultAzureCredential=lambda: object())
    )
    monkeypatch.setitem(sys.modules, "azure.keyvault", SimpleNamespace())
    monkeypatch.setitem(
        sys.modules, "azure.keyvault.secrets", SimpleNamespace(SecretClient=lambda **_kw: client)
    )
    monkeypatch.setattr(from_azure, "require_safe_url", lambda value, **_kw: value)
    rows = from_azure.discover_azure_secrets("https://test.vault.azure.net", dry_run=True)
    assert not calls and all(r.value is None for r in rows)
    with pytest.warns(UserWarning, match="disabled"):
        rows = from_azure.discover_azure_secrets("https://test.vault.azure.net")
    assert calls == ["active"] and len(rows) == 1


def test_gcp_dry_run_does_not_access_secret_payloads(monkeypatch) -> None:
    import sys

    from keeper_manifest.migrate.from_gcp import discover_gcp_secrets

    client = SimpleNamespace(
        list_secrets=lambda **_kw: [SimpleNamespace(name="projects/p/secrets/s")],
        access_secret_version=lambda **_kw: pytest.fail("dry-run fetched plaintext"),
    )
    monkeypatch.setitem(
        sys.modules,
        "google.cloud.secretmanager",
        SimpleNamespace(SecretManagerServiceClient=lambda: client),
    )
    monkeypatch.setitem(
        sys.modules,
        "google.cloud",
        SimpleNamespace(secretmanager=sys.modules["google.cloud.secretmanager"]),
    )
    rows = discover_gcp_secrets("p", dry_run=True)
    assert len(rows) == 1 and rows[0].value is None


@pytest.mark.parametrize("failure", ["timeout", "exit"])
def test_report_runner_scrubs_secret_argv_and_echoed_diagnostics(monkeypatch, failure):
    import subprocess

    from keeper_manifest.cli._report import runner
    from keeper_manifest.core.errors import CapabilityError

    monkeypatch.setattr(runner, "resolve_safe_keeper_executable", lambda _: "/keeper")
    # pragma: allowlist nextline secret - Synthetic argv echo canary for redaction test.
    secret = "unique multiword credential"

    def run(*_a, **_kw):
        if failure == "timeout":
            raise subprocess.TimeoutExpired(
                ["keeper", "--client-secret", secret], 60, output=secret
            )
        return subprocess.CompletedProcess([], 1, secret, "echo " + secret)

    monkeypatch.setattr(runner, "_run_bounded", run)
    with pytest.raises(CapabilityError) as caught:
        runner.run_keeper_batch(
            ["cloud", "--client-secret", secret], keeper_bin=None, config_file=None, password=None
        )
    assert secret not in str(caught.value)
    assert secret not in repr(caught.value.context)
    assert caught.value.__cause__ is None


def test_env_reveal_stdout_is_sourceable_and_warning_is_stderr(tmp_path, monkeypatch):
    import keeper_manifest.cli.cmd_env as env
    from keeper_manifest.cli.main import main

    path = tmp_path / "env.yaml"
    path.write_text(
        "schema: ai-token.v1\nenv:\n  - name: API_TOKEN\n    value_ksm_ref: AbCdEfGhIjKlMnOpQrStUv\n"
    )
    monkeypatch.setattr(env, "resolve_ksm_value", lambda _: "some value")
    result = CliRunner().invoke(
        main, ["--provider", "commander", "env", "--manifest", str(path), "--reveal", "--export"]
    )
    assert result.exit_code == 0, result.output
    assert result.stdout == "export API_TOKEN='some value'\n"
    assert "WARNING:" in result.stderr


@pytest.mark.parametrize(
    "module_name,cls,args",
    [
        ("aws", "AwsSecret", ("ssm", "one", "String", None)),
        (
            "azure",
            "AzureSecret",
            ("vault", "one", None, None, "https://vault.vault.azure.net/secrets/one"),
        ),
        ("gcp", "GcpSecret", ("p", "one", None, "projects/p/secrets/one")),
    ],
)
def test_metadata_only_inventory_cannot_generate_secret_artifacts(tmp_path, module_name, cls, args):
    import importlib

    mod = importlib.import_module("keeper_manifest.migrate.from_" + module_name)
    with pytest.raises(ValueError, match="metadata-only"):
        getattr(mod, "write_" + module_name + "_migration")(
            [getattr(mod, cls)(*args)], tmp_path / "out", allow_plaintext=True
        )
    assert not (tmp_path / "out").exists()


def test_cyberark_rejects_imds_but_preserves_explicit_onprem_host():
    from keeper_manifest.migrate.from_cyberark import build_cyberark_import_kwargs

    assert build_cyberark_import_kwargs(server="10.20.30.40")["server"] == "10.20.30.40"
    with pytest.raises(ValueError, match="IMDS|link-local"):
        build_cyberark_import_kwargs(server="https://169.254.169.254")


def test_vault_operator_configured_local_target_is_preserved():
    from keeper_manifest.migrate.from_vault import VaultHttpClient

    assert VaultHttpClient("http://127.0.0.1:8200", "unused").address == "http://127.0.0.1:8200"
    with pytest.raises(ValueError, match="IMDS|link-local"):
        VaultHttpClient("https://169.254.169.254", "unused")


def test_live_write_evidence_cannot_be_hidden_by_manifest_read_only_tier():
    from keeper_manifest.cli._report.nhi_audit import _normalize_access_tier

    assert _normalize_access_tier("read_only", editable=True) == "modifies"


@pytest.mark.parametrize(
    "flag,extra,module,cls",
    [
        ("--from-aws", ["--cloud-region", "us-east-1"], "aws_import", "AwsSecretsImportCommand"),
        ("--from-azure", ["--azure-vault", "vault"], "azure_import", "AzureSecretsImportCommand"),
        ("--from-gcp", ["--gcp-project", "project"], "gcp_import", "GcpSecretsImportCommand"),
    ],
)
def test_native_import_preview_contacts_nothing_and_explicit_approval_executes(
    monkeypatch, flag, extra, module, cls
):
    import importlib

    from keeper_manifest.cli.main import main

    plan = importlib.import_module("keeper_manifest.cli.cmd_plan")
    calls = []
    params = object()
    fake = SimpleNamespace(
        **{cls: lambda: SimpleNamespace(execute=lambda p, **kw: calls.append((p, kw)))}
    )
    real_import = importlib.import_module
    monkeypatch.setattr(
        plan.importlib,
        "import_module",
        lambda name: fake if name == "keepercommander.commands." + module else real_import(name),
    )
    monkeypatch.setattr(
        plan,
        "_make_provider",
        lambda *_a, **_kw: SimpleNamespace(_get_keeper_params=lambda: params),
    )
    runner = CliRunner()
    preview = runner.invoke(main, ["import", flag, *extra])
    assert preview.exit_code == 0, preview.output
    assert json.loads(preview.stdout)["executed"] is False
    assert not calls
    executed = runner.invoke(
        main,
        [
            "--provider",
            "commander",
            "--folder-uid",
            "FOLDER",
            "import",
            flag,
            *extra,
            "--auto-approve",
        ],
    )
    assert executed.exit_code == 0, executed.output
    assert json.loads(executed.stdout)["executed"] is True
    assert len(calls) == 1 and calls[0][0] is params
    assert (calls[0][1].get("folder") or calls[0][1].get("shared_folder")) == "FOLDER"


def test_native_import_requires_real_provider_and_folder_before_auth(monkeypatch):
    import importlib

    from keeper_manifest.cli.main import main

    plan = importlib.import_module("keeper_manifest.cli.cmd_plan")
    monkeypatch.setattr(
        plan, "_make_provider", lambda *_a, **_kw: pytest.fail("must reject before authentication")
    )
    for args in (
        ["import", "--from-aws", "--auto-approve"],
        ["--provider", "commander", "import", "--from-aws", "--auto-approve"],
    ):
        result = CliRunner().invoke(main, args)
        assert result.exit_code != 0


def test_cyberark_export_converts_actual_accounts_not_empty_pam_stub(tmp_path):
    import yaml

    from keeper_manifest.cli.main import main

    source = tmp_path / "accounts.json"
    source.write_text(
        json.dumps(
            {
                "value": [
                    {
                        "id": "42",
                        "name": "database",
                        "address": "db.internal",
                        "userName": "operator",
                        "platformId": "PostgreSQL",
                        "safeName": "Operations",
                    }
                ]
            }
        )
    )
    target = tmp_path / "accounts.yaml"
    result = CliRunner().invoke(main, ["import", "--cyberark-json", str(source), "-o", str(target)])
    assert result.exit_code == 0, result.output
    doc = yaml.safe_load(target.read_text())
    assert doc["schema"] == "keeper-vault.v1" and len(doc["records"]) == 1
    assert doc["records"][0]["fields"][0]["value"] == ["operator"]
    if os.name != "nt":
        assert target.stat().st_mode & 0o777 == 0o600


def test_snapshot_filters_ownership_markers_and_uses_configured_provider(monkeypatch):
    import importlib

    from keeper_manifest.cli.main import main
    from keeper_manifest.core.interfaces import LiveRecord
    from keeper_manifest.core.metadata import encode_marker

    plan = importlib.import_module("keeper_manifest.cli.cmd_plan")
    import subprocess

    monkeypatch.setattr(
        subprocess, "run", lambda *_a, **_kw: subprocess.CompletedProcess([], 0, "[]", "")
    )
    rows = [
        LiveRecord(
            "OWN",
            "Managed",
            "pamMachine",
            marker=encode_marker(uid_ref="a", manifest="m", resource_type="pamMachine"),
        ),
        LiveRecord("UNOWN", "Unmanaged", "pamMachine"),
    ]
    monkeypatch.setattr(
        plan.cli_main, "_make_provider", lambda *_a, **_kw: SimpleNamespace(discover=lambda: rows)
    )
    result = CliRunner().invoke(
        main, ["--provider", "commander", "--folder-uid", "F", "snapshot", "--format", "json"]
    )
    assert result.exit_code == 2, result.output
    payload = json.loads(result.stdout)
    assert payload["summary"]["total_unmanaged"] == 1
    assert payload["unmanaged_resources"]["machine"][0]["uid"] == "UNOWN"


def test_snapshot_discovery_failure_never_claims_clean_evidence(monkeypatch):
    import importlib

    from keeper_manifest.cli.main import main
    from keeper_manifest.core.errors import CapabilityError

    plan = importlib.import_module("keeper_manifest.cli.cmd_plan")
    import subprocess

    monkeypatch.setattr(
        subprocess, "run", lambda *_a, **_kw: subprocess.CompletedProcess([], 0, "[]", "")
    )

    def fail():
        raise CapabilityError(reason="inaccessible scope")

    monkeypatch.setattr(
        plan.cli_main, "_make_provider", lambda *_a, **_kw: SimpleNamespace(discover=fail)
    )
    result = CliRunner().invoke(
        main, ["--provider", "commander", "--folder-uid", "F", "snapshot", "--format", "json"]
    )
    assert result.exit_code == 1 and "inaccessible scope" in result.output


def test_hybrid_known_metadata_is_not_lost_to_live_evidence_gaps():
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    provider = SimpleNamespace(
        discover_nhi=lambda *_a: {},
        discover_ksm_apps=lambda: [
            {"app_uid": "ACTUAL", "uid_ref": "declared", "name": "One", "records": 1}
        ],
    )
    report = run_nhi_audit_report(
        provider=provider,
        manifest_documents=[
            (
                "manifest:m",
                {
                    "schema": "ksm.v1",
                    "apps": [
                        {
                            "uid_ref": "declared",
                            "name": "One",
                            "owner": "operator",
                            "key_count": 1,
                            "rotation_schedule_days": 30,
                            "requires_human_approval": True,
                        }
                    ],
                },
            )
        ],
    )
    assert report["summary"]["total_nhis"] == 1
    assert report["tier_compliance"]["unknown_nhis"] == 0


def test_title_only_hybrid_overlap_is_flagged_without_guessing_identity():
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    provider = SimpleNamespace(
        discover_nhi=lambda *_a: {},
        discover_ksm_apps=lambda: [{"app_uid": "ACTUAL", "name": "One", "records": 1}],
    )
    report = run_nhi_audit_report(
        provider=provider,
        manifest_documents=[
            (
                "manifest:m",
                {
                    "schema": "ksm.v1",
                    "apps": [{"uid_ref": "declared", "name": "One", "key_count": 1}],
                },
            )
        ],
        tier_limit=1,
    )
    assert report["summary"]["total_nhis"] == 2
    assert report["summary"]["identity_count_status"] == "possible_overlap"
    assert report["tier_optimization"]["tier_compliant"] is None


def test_report_runner_masks_known_environment_password_in_failure(monkeypatch):
    import subprocess

    from keeper_manifest.cli._report import runner
    from keeper_manifest.core.errors import CapabilityError

    monkeypatch.setattr(runner, "resolve_safe_keeper_executable", lambda _: "/keeper")
    # pragma: allowlist nextline secret - Synthetic environment-password redaction canary.
    secret = "unique keeper session credential"
    monkeypatch.setattr(
        runner,
        "_run_bounded",
        lambda *_a, **_kw: subprocess.CompletedProcess([], 1, secret, secret),
    )
    with pytest.raises(CapabilityError) as caught:
        runner.run_keeper_batch(["report"], keeper_bin=None, config_file=None, password=secret)
    assert secret not in repr(caught.value.context)
