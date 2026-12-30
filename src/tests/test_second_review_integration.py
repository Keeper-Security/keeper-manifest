"""Second independent-review counterexamples, with offline native boundaries."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]


def test_gcp_non_utf8_payload_preserves_every_byte(monkeypatch):
    import types

    from keeper_manifest.migrate import from_gcp as mod

    raw = b"\xff\x00x"
    client = SimpleNamespace(
        list_secrets=lambda **kw: [SimpleNamespace(name="projects/p/secrets/binary")],
        access_secret_version=lambda **kw: SimpleNamespace(payload=SimpleNamespace(data=raw)),
    )
    monkeypatch.setitem(
        sys.modules,
        "google.cloud.secretmanager",
        SimpleNamespace(SecretManagerServiceClient=lambda: client),
    )
    cloud = types.ModuleType("google.cloud")
    cloud.secretmanager = sys.modules["google.cloud.secretmanager"]
    monkeypatch.setitem(sys.modules, "google.cloud", cloud)
    secrets = mod.discover_gcp_secrets("p")
    record = mod._record_for_secret(secrets[0])
    assert base64.b64decode(record["fields"][0]["value"][0]) == raw
    assert any(
        f["label"] == "content_encoding" and f["value"] == ["base64"] for f in record["custom"]
    )


def test_env_quotes_multiline_empty_and_literals_preserved(tmp_path, monkeypatch):
    from keeper_manifest.migrate.from_env import discover_env_entries

    monkeypatch.setenv("HOST_SECRET", "ambient-secret-must-not-be-read")
    source = tmp_path / ".env"
    source.write_text(
        'A="\'s3cr3t\'"\nB=\'"quoted"\'\nC="first\nsecond"\nEMPTY=\nLITERAL=prefix-${HOST_SECRET}\n',
        encoding="utf-8",
        newline="\n",
    )
    values = {e.key: e.value for e in discover_env_entries(source)}
    assert values == {
        "A": "'s3cr3t'",
        "B": '"quoted"',
        "C": "first\nsecond",
        "EMPTY": "",
        "LITERAL": "prefix-${HOST_SECRET}",
    }


@pytest.mark.parametrize(
    "text",
    [
        'GOOD=one\nBROKEN="unclosed',
        'GOOD=one\nBAD="value"suffix\n',
        "GOOD=one\ncommand without assignment\n",
    ],
)
def test_env_unsupported_syntax_fails_before_artifacts(tmp_path, text):
    from keeper_manifest.migrate.from_env import discover_env_entries

    source = tmp_path / ".env"
    source.write_text(text, encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="syntax|quote"):
        discover_env_entries(source)


@pytest.mark.parametrize("name", ["aws", "azure", "gcp"])
def test_cloud_empty_string_is_value_not_generation(name):
    import importlib

    mod = importlib.import_module("keeper_manifest.migrate.from_" + name)
    assert mod._field("password", "", label=None) == {"type": "password", "value": [""]}
    with pytest.raises(ValueError, match="missing|unavailable|metadata"):
        mod._field("password", None, label=None)


def test_aws_missing_response_value_is_not_invented_as_empty():
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.migrate.from_aws import _discover_secretsmanager

    client = SimpleNamespace(
        get_paginator=lambda _: SimpleNamespace(
            paginate=lambda: [{"SecretList": [{"Name": "one"}]}]
        ),
        get_secret_value=lambda **kw: {},
    )
    with pytest.raises(CapabilityError, match="missing|unavailable|malformed"):
        _discover_secretsmanager(client)


@pytest.mark.parametrize("control", [False, True, None, "false", "true", 0, 1, "invalid"])
def test_nhi_live_control_metadata_is_truthful_tristate(control):
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    agent = {
        "uid": "ONE",
        "name": "One",
        "agent_type": "mcp_server",
        "access_tier": "high_risk",
        "owner": "operator",
        "rotation_schedule_days": 30,
        "requires_human_approval": control,
        "pinned": control,
        "active": True,
    }
    provider = SimpleNamespace(
        discover_nhi=lambda *_a: {"agents": [agent]}, discover_ksm_apps=lambda: []
    )
    report = run_nhi_audit_report(provider=provider, tier_limit=25)
    expected = (
        True
        if control is True or control == 1 or control == "true"
        else False
        if control is False or control == 0 or control == "false"
        else None
    )
    row = report["nhis"][0]
    assert row["requires_human_approval"] is expected and row["pinned"] is expected
    rules = {f["rule_id"] for f in report["tier_compliance"]["findings"]}
    if expected is False:
        assert {"NHI-002", "NHI-005"} <= rules
    elif expected is True:
        assert not rules
    else:
        assert report["tier_compliance"]["compliance_score_pct"] is None
        assert report["tier_compliance"]["evidence_complete"] is False
        assert report["tier_optimization"]["tier_compliant"] is None
        assert report["tier_optimization"]["capacity_compliant"] is True


def test_nhi_invalid_control_and_unknown_access_cannot_be_safe():
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    provider = SimpleNamespace(
        discover_nhi=lambda *_a: {
            "agents": [
                {
                    "uid": "ONE",
                    "owner": "operator",
                    "rotation_schedule_days": 30,
                    "requires_human_approval": "perhaps",
                    "pinned": "false",
                }
            ]
        },
        discover_ksm_apps=lambda: [],
    )
    report = run_nhi_audit_report(provider=provider, tier_limit=25)
    assert report["tier_compliance"]["compliance_score_pct"] is None
    assert report["tier_optimization"]["tier_compliant"] is None
    assert "access_tier" in report["nhis"][0]["unknown_fields"]


def test_ksm_quiet_recursively_scrubs_shared_record_identity():
    from keeper_manifest.cli._report.ksm_usage import run_ksm_usage_report

    uid = "AbCdEfGhIjKlMnOpQrStUv"
    provider = SimpleNamespace(
        discover_ksm_state=lambda: {
            "apps": [{"uid_ref": "app", "keeper_uid": "ZzYyXxWwVvUuTtSsRrQqPp", "name": "One"}],
            "record_shares": [{"app_uid_ref": "app", "record_uid_ref": uid, "editable": False}],
        }
    )
    assert uid not in json.dumps(run_ksm_usage_report(provider=provider, quiet=True))


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes cut_release.sh via bash and #!/usr/bin/env python3 stub",
)
@pytest.mark.parametrize("release_version", ["0.2.1", "0.3.0"])
def test_release_stages_all_modified_version_files_without_real_git(tmp_path, release_version):
    import shutil

    # Real script, task-only file tree; git boundary records staging and refuses
    # the commit. No repository, commits, tags, fetches or pushes are created.
    for f in [
        "scripts/release/cut_release.sh",
        "pyproject.toml",
        "src/keeper-manifest-mcp-server/pyproject.toml",
        "src/keeper-manifest-drift-watch/pyproject.toml",
        "src/keeper_manifest/__init__.py",
        "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/__init__.py",
    ]:
        target = tmp_path / f
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / f, target)
    fakebin = tmp_path / "bin"
    fakebin.mkdir()
    log = tmp_path / "git-calls.jsonl"
    fakebin.joinpath("git").write_text(
        "#!/usr/bin/env python3\nimport json,os,sys\nwith open(os.environ['FAKE_GIT_LOG'],'a') as f:f.write(json.dumps(sys.argv[1:])+'\\n')\nif sys.argv[1:]==['branch','--show-current']:print('main')\nif sys.argv[1]=='commit':sys.exit(73)\n"
    )
    fakebin.joinpath("git").chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = str(fakebin) + os.pathsep + env["PATH"]
    env["FAKE_GIT_LOG"] = str(log)
    result = subprocess.run(
        ["bash", str(tmp_path / "scripts/release/cut_release.sh"), release_version],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 73, result.stderr
    calls = [json.loads(line) for line in log.read_text().splitlines()]
    staged = next(call[1:] for call in calls if call[0] == "add")
    assert "src/keeper_manifest/__init__.py" in staged
    assert "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/__init__.py" in staged
    assert not any(call[0] in {"tag", "push"} for call in calls)
    import tomllib

    from packaging.requirements import Requirement

    projects = [
        tomllib.loads((tmp_path / path).read_text())["project"]
        for path in (
            "pyproject.toml",
            "src/keeper-manifest-mcp-server/pyproject.toml",
            "src/keeper-manifest-drift-watch/pyproject.toml",
        )
    ]
    versions = {project["name"]: project["version"] for project in projects}
    assert set(versions.values()) == {release_version + "rc1"}
    for project in projects:
        deps = list(project.get("dependencies", []))
        for extra in project.get("optional-dependencies", {}).values():
            deps.extend(extra)
        for text in deps:
            requirement = Requirement(text)
            if requirement.name in versions and requirement.specifier:
                assert versions[requirement.name] in requirement.specifier, text
    for path in (
        "src/keeper_manifest/__init__.py",
        "src/keeper-manifest-mcp-server/keeper_manifest_mcp_server/__init__.py",
    ):
        assert 'return "' + release_version + 'rc1"' in (tmp_path / path).read_text()


def test_unknown_activity_is_not_fabricated_as_dormant_or_reclaimable():
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    provider = SimpleNamespace(
        discover_nhi=lambda *_a: {"agents": [{"uid": "ONE", "owner": "operator"}]},
        discover_ksm_apps=lambda: [],
    )
    report = run_nhi_audit_report(provider=provider, tier_limit=25)
    assert report["summary"]["dormant_or_orphan_nhis"] == 0
    assert report["tier_optimization"]["reclaimable_nhis_count"] == 0
    assert not report["tier_compliance"]["findings"]
    assert report["tier_optimization"]["tier_compliant"] is None


def test_ksm_string_false_never_becomes_write_access():
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    provider = SimpleNamespace(
        discover_nhi=lambda *_a: {},
        discover_ksm_state=lambda: {
            "apps": [{"uid_ref": "app", "owner": "operator"}],
            "record_shares": [{"app_uid_ref": "app", "record_uid_ref": "one", "editable": "false"}],
        },
    )
    report = run_nhi_audit_report(provider=provider, tier_limit=25)
    assert report["nhis"][0]["editable"] is False
    assert report["nhis"][0]["access_tier"] == "read_only"
    assert not any(f["rule_id"] == "NHI-004" for f in report["tier_compliance"]["findings"])


def test_top_cyberark_refuses_unrepresentable_folder_before_auth(monkeypatch):
    import importlib

    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    from click.testing import CliRunner

    from keeper_manifest.cli.main import main

    plan = importlib.import_module("keeper_manifest.cli.cmd_plan")
    monkeypatch.setattr(
        plan,
        "_make_provider",
        lambda *_a, **_kw: pytest.fail("unsupported scope must fail before authentication"),
    )
    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "commander",
            "--folder-uid",
            "FOLDER",
            "import",
            "--from-cyberark",
            "--pvwa-host",
            "pvwa.internal",
            "--auto-approve",
        ],
    )
    assert result.exit_code == 2 and "folder" in result.output.lower()


def test_cyberark_builder_maps_native_layout_and_rejects_ignored_controls(monkeypatch):
    monkeypatch.setattr(
        "socket.getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("93.184.216.34", 443))]
    )
    from keeper_manifest.migrate.from_cyberark import build_cyberark_import_kwargs

    assert (
        build_cyberark_import_kwargs(
            server="pvwa.internal", folder_mode="per_safe", safe_filter="Ops*"
        )["folder_mode"]
        == "safe"
    )
    assert (
        build_cyberark_import_kwargs(server="pvwa.internal", folder_mode="single")["folder_mode"]
        == "flat"
    )
    kwargs = build_cyberark_import_kwargs(server="pvwa.internal", resources_only=True)
    assert kwargs["skip_users"] is True and "resources_only" not in kwargs
    for options in [
        {"shared_folder": "FOLDER"},
        {"users_only": True},
        {"platform_filter": "Windows*"},
        # pragma: allowlist nextline secret - Synthetic API-key placeholder for rejection test.
        {"api_key": "synthetic-key"},
        {"folder_mode": "per_platform"},
        {"skip_machines": True},
    ]:
        with pytest.raises(ValueError, match="unsupported|does not support"):
            build_cyberark_import_kwargs(server="pvwa.internal", **options)


def test_real_cyberark_native_auth_error_is_protected_and_credentials_scoped():
    code = (
        r"""
import json,os
from types import SimpleNamespace
from click.testing import CliRunner
from keepercommander.params import KeeperParams
from keepercommander.commands.pam_import import cyberark_import
from keepercommander.importer.cyberark.pam.client import CyberArkPVWAClient
# Keep native host validation real, with only the synthetic DNS boundary faked.
# The final offline audit hook raises OSError for external DNS; the upstream
# client catches only socket.gaierror, so an unstubbed hostname stops before
# this test reaches its fake PVWA HTTP response.
import socket
dns_hosts=[]
original_getaddrinfo=socket.getaddrinfo
def fixture_getaddrinfo(host,*args,**kwargs):
    if host=='cyberark.internal':
        dns_hosts.append(host)
        return [(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',('93.184.216.34',0))]
    return original_getaddrinfo(host,*args,**kwargs)
socket.getaddrinfo=fixture_getaddrinfo
from keeper_manifest.migrate import from_cyberark as mod
from keeper_manifest.providers import commander_cli
uid='ConfigUid1234567890abcd'
p=KeeperParams()
p.record_cache[uid]={'record_uid':uid,'record_key_unencrypted':b'x'*32,'version':6,'data_unencrypted':json.dumps({'type':'pamNetworkConfiguration','title':'Target','fields':[],'custom':[]})}
commander_cli.CommanderCliProvider=lambda:SimpleNamespace(_get_keeper_params=lambda:p)
mod.supports_pam_project_cyberark_import=lambda:True
seen=[]
def request(self,*a,**kw):
    seen.append(kw['json'])
    return SimpleNamespace(status_code=401,text='password=SYNTHETIC_KNOWN_CREDENTIAL')
CyberArkPVWAClient._pvwa_request=request
CyberArkPVWAClient._maybe_configure_client_cert=lambda self:True
os.environ['KEEPER_CYBERARK_USERNAME']='ambient-wrong-user'
"""
        # pragma: allowlist nextline secret - Synthetic ambient account credential in isolated child.
        "os.environ['KEEPER_CYBERARK_PASSWORD']='ambient-wrong-password'\n"
        r"""os.environ['KEEPER_CYBERARK_LOGON_TYPE']='Cyberark'
"""
        # pragma: allowlist nextline secret - Synthetic selected credential for fake PVWA response.
        "os.environ['CYBERARK_PASSWORD']='SYNTHETIC_KNOWN_CREDENTIAL'\n"
        r"""original={k:v for k,v in os.environ.items() if k.startswith(('KEEPER_CYBERARK_','_CYBERARK_'))}
result=CliRunner().invoke(mod.from_cyberark_cmd,['--server','cyberark.internal','--username','selected-user','--config',uid,'--execute-live','--json'])
assert result.exit_code==1,(result.exit_code,result.output)
assert 'SYNTHETIC_KNOWN_CREDENTIAL' not in result.output
assert 'SYNTHETIC_KNOWN_CREDENTIAL' not in str(result.exception)
"""
        # pragma: allowlist nextline secret - Synthetic selected credential for fake PVWA response.
        "assert seen==[{'username':'selected-user','password':'SYNTHETIC_KNOWN_CREDENTIAL'}],seen\n"
        r"""assert dns_hosts, 'real native host validation must still run'
assert original=={k:v for k,v in os.environ.items() if k.startswith(('KEEPER_CYBERARK_','_CYBERARK_'))}
print(json.dumps({'native_source':cyberark_import.__file__,'calls':len(seen),'protected':True}))
"""
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("KEEPER_", "CYBERARK_", "KSM_", "_CYBERARK_"))
    }
    result = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    payload = json.loads(result.stdout)
    assert payload["calls"] == 1 and payload["protected"] is True
    assert (
        Path(payload["native_source"]).as_posix().endswith("commands/pam_import/cyberark_import.py")
    )


def test_cyberark_live_requires_explicit_valid_config_before_native(monkeypatch):
    from click.testing import CliRunner

    from keeper_manifest.migrate import from_cyberark as mod
    from keeper_manifest.providers import commander_cli

    monkeypatch.setattr(
        commander_cli,
        "CommanderCliProvider",
        lambda: pytest.fail("missing target must refuse before login"),
    )
    result = CliRunner().invoke(
        mod.from_cyberark_cmd, ["--server", "pvwa.internal", "--execute-live"]
    )
    assert result.exit_code == 2 and "config" in result.output.lower()


def test_cyberark_never_mixes_partial_ambient_account_sources(monkeypatch):
    from keeper_manifest.migrate import from_cyberark as mod

    delegate_cyberark_pam_import = mod.delegate_cyberark_pam_import
    monkeypatch.setattr(
        mod.importlib,
        "import_module",
        lambda *_a: pytest.fail("credential mismatch must refuse before native execution"),
    )
    for name in list(os.environ):
        if name.startswith(("KEEPER_CYBERARK_", "_CYBERARK_")):
            monkeypatch.delenv(name)
    monkeypatch.setenv("KEEPER_CYBERARK_USERNAME", "account-one")
    monkeypatch.setenv("_CYBERARK_USERNAME", "account-two")
    monkeypatch.setenv("_CYBERARK_PASSWORD", "other-account-password")
    with pytest.raises(ValueError, match="pair|account|partial"):
        delegate_cyberark_pam_import(
            object(), server="pvwa.internal", folder_mode="safe", dry_run=True
        )


def test_cyberark_shared_capture_drops_native_result_and_restores_side_effects(monkeypatch, capsys):
    import logging

    from keeper_manifest.migrate import from_cyberark as mod

    # pragma: allowlist nextline secret - Synthetic native-result redaction canary.
    secret = "synthetic-native-result-credential"
    name = "KEEPER_CYBERARK_CLIENT_CERT_PASSWORD"
    old = os.environ.get(name)

    def execute(*a, **kw):
        print(secret)
        logging.error(secret)
        os.environ[name] = secret
        return {"password": secret, "unlabelled": secret}

    monkeypatch.setattr(
        mod.importlib,
        "import_module",
        lambda *_a: SimpleNamespace(
            CyberArkPAMImportCommand=lambda: SimpleNamespace(execute=execute)
        ),
    )
    result = mod.delegate_cyberark_pam_import(
        object(),
        server="pvwa.internal",
        folder_mode="safe",
        dry_run=True,
        username="selected",
        # pragma: allowlist nextline secret - Synthetic password passed to mocked native command.
        password="synthetic",
        yes=True,
    )
    assert secret not in str(result)
    assert os.environ.get(name) == old
    assert secret not in capsys.readouterr().out


@pytest.mark.parametrize(
    "schema,block,kind",
    [
        ("nhi-agent.v1", "agents", "mcp_server"),
        ("ai-agent.v1", "agents", "ai_agent"),
        ("mcp-server-allowlist.v1", "servers", "mcp_server"),
        ("agentic-skill-policy.v1", "skills", "agentic_skill"),
        ("pam-environment.v1", "records", "pamMachine"),
        ("enterprise-api-key.v1", "api_keys", "enterprise_api_key"),
    ],
)
def test_declared_control_false_is_not_overridden_or_truthy(schema, block, kind):
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    row = {
        "uid_ref": "one",
        "name": "One",
        "agent_type": kind,
        "type": kind,
        "access_tier": "high_risk",
        "owner": "operator",
        "rotation_schedule_days": 30,
        "requires_human_approval": "false",
        "pinned": "false",
        "active": True,
    }
    report = run_nhi_audit_report(
        manifest_documents=[("manifest:m", {"schema": schema, block: [row]})], tier_limit=25
    )
    assert len(report["nhis"]) == 1
    assert report["nhis"][0]["requires_human_approval"] is False
    assert report["nhis"][0]["pinned"] is False
    assert "NHI-002" in {f["rule_id"] for f in report["tier_compliance"]["findings"]}


def test_missing_declared_approval_and_rotation_cannot_invent_safe_controls():
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    report = run_nhi_audit_report(
        manifest_documents=[
            (
                "manifest:m",
                {
                    "schema": "pam-environment.v1",
                    "gateways": [{"uid_ref": "gw", "owner": "operator", "active": True}],
                },
            )
        ],
        tier_limit=25,
    )
    assert report["nhis"][0]["rotation_schedule_days"] is None
    assert report["nhis"][0]["requires_human_approval"] is None
    assert report["tier_compliance"]["evidence_complete"] is False
    assert report["tier_optimization"]["tier_compliant"] is None


def test_env_cli_rejects_invalid_syntax_before_any_artifact(tmp_path):
    from click.testing import CliRunner

    from keeper_manifest.migrate.from_env import from_env_cmd

    path = tmp_path / ".env"
    path.write_text('GOOD=synthetic-secret\nBROKEN="unterminated')
    output = tmp_path / "output"
    result = CliRunner().invoke(
        from_env_cmd, [str(path), "--output", str(output), "--allow-plaintext-output"]
    )
    assert result.exit_code != 0 and ".env" in result.output
    assert "synthetic-secret" not in result.output
    assert not output.exists()


def test_env_invalid_encoding_is_not_silently_dropped(tmp_path):
    from keeper_manifest.migrate.from_env import discover_env_entries

    path = tmp_path / ".env"
    path.write_bytes(b"SECRET=\xff")
    with pytest.raises(ValueError, match="encoding|read|syntax"):
        discover_env_entries(path)


def test_ksm_missing_count_does_not_prove_dormancy_or_pin_state():
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    provider = SimpleNamespace(
        discover_nhi=lambda *_a: {}, discover_ksm_apps=lambda: [{"app_uid": "ONE", "name": "One"}]
    )
    report = run_nhi_audit_report(provider=provider, tier_limit=25)
    row = report["nhis"][0]
    assert row["active"] is None and row["status"] == "unknown"
    assert row["pinned"] is None
    assert report["summary"]["dormant_or_orphan_nhis"] == 0
    assert report["tier_optimization"]["reclaimable_nhis_count"] == 0


def test_invalid_declared_owner_is_not_evidence_of_ownership():
    from keeper_manifest.cli._report.nhi_audit import run_nhi_audit_report

    report = run_nhi_audit_report(
        manifest_documents=[
            (
                "manifest:m",
                {
                    "schema": "nhi-agent.v1",
                    "agents": [
                        {
                            "uid_ref": "one",
                            "owner": ["not-an-owner-string"],
                            "access_tier": "read_only",
                            "status": "active",
                        }
                    ],
                },
            )
        ],
        tier_limit=25,
    )
    assert report["nhis"][0]["owner"] is None
    assert report["tier_compliance"]["evidence_complete"] is False
    assert report["tier_optimization"]["tier_compliant"] is None


def test_api_key_without_uid_ref_and_without_approval_defaults_to_none():
    from keeper_manifest.cli._report._nhi_collect import _extract_nhis_from_manifest_doc

    rows = _extract_nhis_from_manifest_doc(
        {
            "schema": "enterprise-api-key.v1",
            "api_keys": [{"name": "ci-key-no-uid-ref", "access_tier": "high_risk"}],
        },
        "manifest:api-keys",
    )
    assert len(rows) == 1
    assert rows[0]["requires_human_approval"] is None
