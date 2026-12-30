"""Behavioral regressions for imported findings and generated migration artifacts."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
import yaml

from keeper_manifest.migrate.from_keeper_ss import load_keeper_ss_findings
from keeper_manifest.migrate.plan import build_plan, save_plan
from keeper_manifest.migrate.rewriter import apply_plan, load_rewrite_plan_sha256
from keeper_manifest.migrate.scanner import CredentialCandidate
from keeper_manifest.migrate.transformers import get_transformer


def candidate(path: Path, *, key: str = "DB_PASSWORD", file_type: str = "dotenv", **kw):
    return CredentialCandidate(
        file=path,
        line_number=1,
        key_name=key,
        value_preview="syn***",
        confidence=1.0,
        pattern_type="env_var",
        file_type=file_type,
        context=f"{key}=***",
        severity="HIGH",
        **kw,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("suggested_env_var", "SAFE\nINJECTED=yes"),
        ("suggested_env_var", 'SAFE"; injected(); #'),
        ("suggested_uid_ref", "vault.safe; injected"),
        ("suggested_uid_ref", "-option"),
    ],
)
def test_explicit_generated_identifiers_cannot_be_executable_syntax(tmp_path, field, value):
    with pytest.raises(ValueError, match="identifier|reference|name"):
        candidate(tmp_path / ".env", **{field: value})


def test_valid_explicit_names_remain_exact_and_generated_names_are_valid(tmp_path):
    item = candidate(
        tmp_path / ".env", suggested_env_var="Mixed_case", suggested_uid_ref="vault.Keep_1"
    )
    assert item.suggested_env_var == "Mixed_case"
    assert item.suggested_uid_ref == "vault.Keep_1"
    generated = candidate(tmp_path / ".env", key="some.dotted-key")
    assert generated.suggested_env_var == "SOME_DOTTED_KEY"


@pytest.mark.parametrize(
    # pragma: allowlist nextline secret - Synthetic source canaries for scanner redaction.
    "source",
    # pragma: allowlist nextline secret - Synthetic scanner source fixtures.
    ['DB_PASSWORD="multi word synthetic-canary"\n', '"password": "synthetic-canary"\n'],
)
def test_scanner_context_never_contains_source_secret(tmp_path, source):
    (tmp_path / "source.env").write_text(source, encoding="utf-8")
    findings = tmp_path / "findings.json"
    findings.write_text(
        json.dumps({"findings": [{"file": "source.env", "line": 1, "key": "DB_PASSWORD"}]}),
        encoding="utf-8",
    )
    rows, _ = load_keeper_ss_findings(findings)
    assert "synthetic-canary" not in rows[0].context
    assert "multi word" not in rows[0].context


def test_compose_generated_reference_and_template_apply_are_valid(tmp_path):
    source = tmp_path / "compose.yaml"
    source.write_text(
        "services:\n  app:\n    environment:\n      - DB_PASSWORD=synthetic\n",
        encoding="utf-8",
    )
    item = candidate(source, file_type="docker_compose")
    item.line_number = 4
    plan = build_plan([item], tmp_path)
    assert "DB_PASSWORD=${DB_PASSWORD}" in plan.file_plans[0].line_rewrites[0].replacement
    out = tmp_path / "plan"
    save_plan(plan, out)
    apply_plan(
        out,
        project_root=tmp_path,
        dry_run=False,
        expected_plan_sha256=load_rewrite_plan_sha256(out),
    )
    assert (tmp_path / ".env.ksm-template").is_file()
    assert yaml.safe_load(source.read_text(encoding="utf-8"))["services"]["app"]["environment"] == [
        "DB_PASSWORD=${DB_PASSWORD}"
    ]


def test_json_rewrite_remains_json_and_preserves_other_keys(tmp_path):
    source = tmp_path / "config.json"
    # pragma: allowlist nextline secret - Synthetic JSON rewrite fixture.
    source.write_text('{"DB_PASSWORD": "synthetic", "unrelated": {"keep": 7}}\n', encoding="utf-8")
    item = candidate(source, file_type="json")
    plan = build_plan([item], tmp_path)
    out = tmp_path / "plan"
    save_plan(plan, out)
    apply_plan(
        out,
        project_root=tmp_path,
        dry_run=False,
        expected_plan_sha256=load_rewrite_plan_sha256(out),
    )
    result = json.loads(source.read_text(encoding="utf-8"))
    assert result == {"DB_PASSWORD": "${DB_PASSWORD}", "unrelated": {"keep": 7}}


def test_json_multiple_values_on_one_line_support_keeper_uri_mode(tmp_path):
    source = tmp_path / "config.json"
    # pragma: allowlist nextline secret - Synthetic multi-value JSON rewrite fixture.
    source.write_text('{"DB_PASSWORD":"one","API_TOKEN":"two","keep":7}\n', encoding="utf-8")
    rows = [
        candidate(source, file_type="json"),
        candidate(source, key="API_TOKEN", file_type="json"),
    ]
    out = tmp_path / "plan"
    save_plan(build_plan(rows, tmp_path), out)
    apply_plan(
        out,
        project_root=tmp_path,
        dry_run=False,
        mode="keeper-uri",
        expected_plan_sha256=load_rewrite_plan_sha256(out),
    )
    data = json.loads(source.read_text(encoding="utf-8"))
    # pragma: allowlist nextline secret - Expected Keeper URI; no credential value.
    assert data["DB_PASSWORD"] == "keeper://vault.migrated.db-password/field/password"
    assert data["API_TOKEN"] == "keeper://vault.migrated.api-token/field/password"
    assert data["keep"] == 7


def test_rewrite_backup_symlink_never_overwrites_target(tmp_path):
    source = tmp_path / ".env"
    source.write_text("DB_PASSWORD=synthetic\n", encoding="utf-8")
    canary = tmp_path / "unrelated.txt"
    canary.write_text("keep", encoding="utf-8")
    source.with_name(source.name + ".ksm-backup").symlink_to(canary)
    plan = build_plan([candidate(source)], tmp_path)
    out = tmp_path / "plan"
    save_plan(plan, out)
    with pytest.raises(ValueError, match="backup|symlink"):
        apply_plan(out, project_root=tmp_path, dry_run=False)
    assert canary.read_text(encoding="utf-8") == "keep"
    assert source.read_text(encoding="utf-8") == "DB_PASSWORD=synthetic\n"


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: checks POSIX stat.S_IMODE 0o600 permission bits on NTFS",
)
def test_saved_plan_artifacts_are_private(tmp_path):
    source = tmp_path / ".env"
    source.write_text("DB_PASSWORD=synthetic\n", encoding="utf-8")
    out = tmp_path / "plan"
    save_plan(build_plan([candidate(source)], tmp_path), out)
    assert stat.S_IMODE((out / "rewrite-plan.json").stat().st_mode) == 0o600
    assert stat.S_IMODE((out / "vault-import.yaml").stat().st_mode) == 0o600


def test_github_sync_uses_actual_exported_environment_name(tmp_path):
    source = tmp_path / "workflow.yaml"
    source.write_text(
        "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./deploy.sh\n        env:\n          DB_PASSWORD: synthetic\n"
    )
    row = candidate(source, file_type="github_actions")
    row.line_number = 9
    plan = build_plan([row], tmp_path)
    script = plan.file_plans[0].extra_files["scripts/rotate-github-secrets.sh"]
    assert "$KSM_DB_PASSWORD" not in script
    assert "DB_PASSWORD" in script


def test_kubernetes_bridge_validates_and_original_values_remain_strings(tmp_path):
    from keeper_manifest.core.models_k8s_eso import load_k8s_eso_manifest

    source = tmp_path / "credentials.yaml"
    source.write_text(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: application-secret\ndata:\n  DB_PASSWORD: c3ludGhldGlj\n"
    )
    # pragma: allowlist nextline secret - Synthetic 22-char native Keeper UID fixture (C321).
    item = candidate(
        source,
        file_type="kubernetes_secret",
        suggested_uid_ref="SyntheticKeeperUid001A",
    )
    item.line_number = 6
    plan = build_plan([item], tmp_path)
    manifest = yaml.safe_load(plan.file_plans[0].sdk_snippet)
    parsed = load_k8s_eso_manifest(manifest)
    # pragma: allowlist nextline secret - Kubernetes resource name; not a secret value.
    assert parsed.external_secrets[0].target_k8s_secret == "application-secret"
    assert parsed.external_secrets[0].data[0].remote_key == "DB_PASSWORD"
    out = tmp_path / "plan"
    save_plan(plan, out)
    apply_plan(
        out,
        project_root=tmp_path,
        dry_run=False,
        expected_plan_sha256=load_rewrite_plan_sha256(out),
    )
    assert isinstance(
        yaml.safe_load(source.read_text(encoding="utf-8"))["data"]["DB_PASSWORD"], str
    )


def test_kubernetes_bridge_alias_emits_staging_draft_rejected_by_loader(tmp_path):
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.models_k8s_eso import load_k8s_eso_manifest

    source = tmp_path / "credentials.yaml"
    source.write_text(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: application-secret\ndata:\n  DB_PASSWORD: c3ludGhldGlj\n"
    )
    item = candidate(source, file_type="kubernetes_secret")
    item.line_number = 6
    plan = build_plan([item], tmp_path)
    snippet = plan.file_plans[0].sdk_snippet
    assert "STAGING DRAFT (C321)" in snippet
    with pytest.raises(SchemaError, match="pattern|canonical native"):
        load_k8s_eso_manifest(yaml.safe_load(snippet))


@pytest.mark.parametrize(
    "raw",
    [
        "value: &value [*value]\n",
        "a: &a [1,1,1,1,1,1,1,1,1,1]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\n",
    ],
)
def test_yaml_rejects_cyclic_or_expansive_alias_graph(raw):
    from keeper_manifest.core.resource_limits import ResourceLimitError, yaml_loads_limited

    with pytest.raises(ResourceLimitError):
        yaml_loads_limited(
            raw,
            max_bytes=4096,
            max_depth=64,
            label="test",
            byte_limit_name="BYTES",
            depth_limit_name="DEPTH",
        )


def test_ordinary_yaml_alias_remains_supported():
    from keeper_manifest.core.resource_limits import yaml_loads_limited

    result = yaml_loads_limited(
        "a: &a [1,2]\nb: *a\n",
        max_bytes=4096,
        max_depth=64,
        label="test",
        byte_limit_name="BYTES",
        depth_limit_name="DEPTH",
    )
    assert result == {"a": [1, 2], "b": [1, 2]}


def test_1password_document_import_does_not_silently_drop_attachment(tmp_path):
    from keeper_manifest.migrate.from_1password import OnePasswordItem, write_1password_migration

    doc = OnePasswordItem(
        "Private",
        "Contract",
        "document",
        {"details": {"documentAttributes": {"documentId": "file-id", "fileName": "contract.pdf"}}},
    )
    output = tmp_path / "out"
    with pytest.raises(ValueError, match="document|attachment"):
        write_1password_migration([doc], output, allow_plaintext=True)
    assert not output.exists()


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: POSIX os.getuid() login-helper ownership trust",
)
def test_login_helper_rejects_untrusted_owner_before_execution(tmp_path, monkeypatch):
    import os

    from keeper_manifest.auth.helper import load_helper_from_path
    from keeper_manifest.core.errors import CapabilityError

    helper = tmp_path / "helper.py"
    helper.write_text(
        "def load_keeper_creds(): return {}\ndef keeper_login(*a, **k): return None\n"
    )
    real_stat = Path.stat
    real_fstat = os.fstat

    def alien(result):
        values = list(result)
        values[4] = os.getuid() + 1000
        return os.stat_result(values)

    monkeypatch.setattr(
        Path,
        "stat",
        lambda self, **kw: (
            alien(real_stat(self, **kw)) if self == helper else real_stat(self, **kw)
        ),
    )
    monkeypatch.setattr(os, "fstat", lambda fd: alien(real_fstat(fd)))
    with pytest.raises(CapabilityError, match="owner|owned"):
        load_helper_from_path(helper)


def test_1pux_does_not_decompress_unrelated_spoofed_members(tmp_path, monkeypatch):
    import io
    import struct
    import zipfile

    import click

    from keeper_manifest.migrate.from_1password import _load_1pux_json

    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for index in range(3):
            archive.writestr(f"blob{index}.json", "x" * 200_000)
    data = bytearray(output.getvalue())
    cursor = 0
    while (cursor := data.find(b"PK\x01\x02", cursor)) >= 0:
        struct.pack_into("<I", data, cursor + 16, 0)
        struct.pack_into("<I", data, cursor + 24, 0)
        cursor += 46
    path = tmp_path / "spoofed.1pux"
    path.write_bytes(data)
    real = zipfile._get_decompressor
    produced = []

    class Counted:
        def __init__(self, wrapped):
            self.wrapped = wrapped

        def decompress(self, *args):
            result = self.wrapped.decompress(*args)
            produced.append(len(result))
            return result

        def __getattr__(self, name):
            return getattr(self.wrapped, name)

    monkeypatch.setattr(zipfile, "_get_decompressor", lambda *a: Counted(real(*a)))
    with pytest.raises(click.ClickException):
        _load_1pux_json(path)
    assert sum(produced) == 0


def _checksummed_run(tmp_path):
    import hashlib

    for name in ("inventory.json", "manifest.csv", "records_import.json"):
        (tmp_path / name).write_text("{}", encoding="utf-8")
    lines = [
        hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() + "  " + name
        for name in ("inventory.json", "manifest.csv", "records_import.json")
    ]
    (tmp_path / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return lines


def test_checksum_verification_requires_consumed_record_exports(tmp_path):
    from rich.console import Console

    from keeper_manifest.core.adoption.integrity import _verify_sha256sums

    _checksummed_run(tmp_path)
    exports = tmp_path / "records_export"
    exports.mkdir()
    (exports / "SOURCE.json").write_text("{}", encoding="utf-8")
    assert not _verify_sha256sums(tmp_path, Console(), False)


def test_checksum_space_filename_is_verified_and_malformed_rows_fail(tmp_path):
    import hashlib

    from rich.console import Console

    from keeper_manifest.core.adoption.integrity import _iter_sha256sum_entries, _verify_sha256sums

    lines = _checksummed_run(tmp_path)
    path = tmp_path / "a safe name.json"
    path.write_text("original", encoding="utf-8")
    lines.append(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name)
    sums = tmp_path / "SHA256SUMS.txt"
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.write_text("tampered", encoding="utf-8")
    assert not _verify_sha256sums(tmp_path, Console(), False)
    sums.write_text("not-a-checksum\n", encoding="utf-8")
    with pytest.raises(ImportError):
        _iter_sha256sum_entries(tmp_path, sums)


def test_bundle_manifest_output_cannot_escape_but_explicit_override_can(tmp_path):
    from click.testing import CliRunner

    from keeper_manifest.cli.cmd_bundle import cmd_bundle

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    manifest = workspace / "bundle.yaml"
    manifest.write_text(
        yaml.safe_dump(
            {"schema": "compliance-bundle.v1", "output_dir": "../outside", "controls": []}
        )
    )
    result = CliRunner().invoke(cmd_bundle, [str(manifest)])
    assert result.exit_code != 0
    assert not (tmp_path / "outside").exists()
    result = CliRunner().invoke(
        cmd_bundle, [str(manifest), "--output-dir", str(tmp_path / "operator-output")]
    )
    assert result.exit_code == 0, result.output
    if os.name != "nt":
        assert (
            stat.S_IMODE((tmp_path / "operator-output" / "bundle-index.json").stat().st_mode)
            == 0o600
        )


def test_bundle_forwards_root_context_to_child_report(tmp_path, monkeypatch):
    import subprocess

    from click.testing import CliRunner

    from keeper_manifest.cli import cmd_bundle

    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, '{"ok":true}', "")

    monkeypatch.setattr(cmd_bundle.subprocess, "run", fake_run)
    manifest = tmp_path / "bundle.yaml"
    manifest.write_text(
        yaml.safe_dump(
            {
                "schema": "compliance-bundle.v1",
                "controls": [
                    {"control_id": "A", "report": "security-audit", "evidence_file": "a.json"}
                ],
            }
        )
    )
    result = CliRunner().invoke(
        cmd_bundle.cmd_bundle,
        [str(manifest)],
        obj={
            "provider": "service",
            "folder_uid": "FOLDER",
            "ksm_creds_record_uid": "CREDENTIAL_RECORD",
        },
    )
    assert result.exit_code == 0, result.output
    command = calls[0]
    assert command[5:11] == [
        "--provider",
        "service",
        "--folder-uid",
        "FOLDER",
        "--ksm-creds-record-uid",
        "CREDENTIAL_RECORD",
    ]
    if os.name != "nt":
        assert stat.S_IMODE((tmp_path / "compliance-evidence" / "a.json").stat().st_mode) == 0o600


def test_gha_fetch_and_consumption_share_persistent_environment(tmp_path):
    source = tmp_path / "workflow.yml"
    source.write_text(
        "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./deploy.sh\n        env:\n          DB_PASSWORD: synthetic\n"
    )
    row = candidate(source, file_type="github_actions")
    row.line_number = 9
    plan = get_transformer("github_actions").build_file_plan(source, [row], {}, {}, tmp_path)
    step = yaml.safe_load(plan.extra_files["ksm-action-step.yml"])[0]
    assert "vault.migrated.db-password/field/password > env:DB_PASSWORD" in step["with"]["secrets"]
    assert "${{ env.DB_PASSWORD }}" in plan.line_rewrites[0].replacement
    script = plan.extra_files["scripts/rotate-github-secrets.sh"]
    assert "./ksm-env.sh" not in script
    assert "DB_PASSWORD:?" in script


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes generated bash script ksm-env.sh",
)
def test_generated_shell_fetches_actual_values_and_emits_quoted_exports(tmp_path, monkeypatch):
    import os
    import subprocess
    import sys

    from keeper_manifest.migrate.transformers.dotenv import _render_ksm_env_sh

    stub = tmp_path / "stubs" / "keeper_manifest"
    (stub / "core" / "boundaries").mkdir(parents=True)
    (stub / "migrate").mkdir()
    for directory in (stub, stub / "core", stub / "core" / "boundaries", stub / "migrate"):
        (directory / "__init__.py").write_text("")
    (stub / "core" / "boundaries" / "env_export.py").write_text(
        "import shlex\n"
        "def render_posix_export_line(name, value, *, context='env export'):\n"
        "    return f'export {name}={shlex.quote(value)}'\n"
    )
    (stub / "core" / "credential_refs.py").write_text(
        "class KsmRef:\n def __init__(self,uid): self.uid=uid\nclass CredentialResolver:\n def __init__(self,ksm_config_path=None): pass\n def resolve(self,ref):\n  assert ref.uid=='REAL_UID'\n  return \"synthetic '$dollar'\\nsecond line\"\n"
    )
    (stub / "migrate" / "rewriter.py").write_text(
        "def load_uid_map(path): return {'vault.ref':'REAL_UID'}\n"
    )
    script = tmp_path / "ksm-env.sh"
    script_text = _render_ksm_env_sh(["Mixed_case"], ["vault.ref"])
    assert "python3 -I -" in script_text
    script.write_text(script_text)
    executables = tmp_path / "bin"
    executables.mkdir()
    py_stub = executables / "python3"
    py_stub.write_text(
        "#!/usr/bin/env bash\n"
        'test "$1" = "-I" && test "$2" = "-"\n'
        "shift 2\n"
        f'exec "{sys.executable}" -I -c '
        '"import sys; sys.path.insert(0, sys.argv[1]); '
        'sys.argv = [\\"-\\"] + sys.argv[2:]; '
        'exec(compile(sys.stdin.read(), \\"<stdin>\\", \\"exec\\"))" '
        f'"{stub.parent}" "$@"\n'
    )
    py_stub.chmod(0o755)
    env = {
        **os.environ,
        "PATH": str(executables) + os.pathsep + os.environ["PATH"],
        "KEEPER_MANIFEST_UID_MAP": str(tmp_path / "uid-map.yaml"),
    }
    result = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "export Mixed_case=" in result.stdout
    probe = subprocess.run(
        ["bash", "-c", result.stdout + '\nprintf %s "$Mixed_case"'],
        env=env,
        capture_output=True,
        text=True,
    )
    assert probe.returncode == 0
    assert probe.stdout == "synthetic '$dollar'\nsecond line"


def test_direct_transformer_backup_rejects_symlink(tmp_path):
    source = tmp_path / "source.env"
    source.write_text("DB_PASSWORD=before\n", encoding="utf-8")
    target = tmp_path / "keep"
    target.write_text("unchanged", encoding="utf-8")
    source.with_name(source.name + ".ksm-backup").symlink_to(target)
    with pytest.raises(ValueError, match="symlink"):
        get_transformer("dotenv").apply_rewrite(
            source, [{"line_number": 1, "replacement": "DB_PASSWORD="}]
        )
    assert target.read_text(encoding="utf-8") == "unchanged"
    assert source.read_text(encoding="utf-8") == "DB_PASSWORD=before\n"


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes bash shell rewrite",
)
def test_shell_rewrite_is_valid_and_reads_loaded_environment(tmp_path):
    import os
    import subprocess

    source = tmp_path / "app.sh"
    source.write_text('export DB_PASSWORD=synthetic\nprintf %s "$DB_PASSWORD"\n')
    item = candidate(source, file_type="shell")
    plan = get_transformer("shell").build_file_plan(source, [item], {}, {}, tmp_path)
    rewritten = plan.line_rewrites[0].replacement + '\nprintf %s "$DB_PASSWORD"\n'
    result = subprocess.run(
        ["bash", "-c", rewritten],
        env={"PATH": os.environ["PATH"], "DB_PASSWORD": "loaded-value"},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout == "loaded-value"
    assert "ksm-env.sh" in plan.extra_files


def test_gha_two_credentials_produce_valid_step_yaml(tmp_path):
    from keeper_manifest.migrate.transformers.github_actions import _render_ksm_action_step

    steps = yaml.safe_load(
        _render_ksm_action_step(
            [candidate(tmp_path / "w"), candidate(tmp_path / "w", key="API_KEY")]
        )
    )
    assert len(steps[0]["with"]["secrets"].splitlines()) == 2


def test_helper_trust_requires_supported_platform_before_execution(tmp_path, monkeypatch):
    from keeper_manifest.auth import helper
    from keeper_manifest.core.errors import CapabilityError

    source = tmp_path / "helper.py"
    source.write_text("raise AssertionError('must not execute')\n", encoding="utf-8")
    monkeypatch.delattr(helper.os, "getuid", raising=False)
    with pytest.raises(CapabilityError, match="platform|trust"):
        helper.load_helper_from_path(source)


def test_source_key_cannot_inject_generated_lines(tmp_path):
    with pytest.raises(ValueError, match="key"):
        candidate(tmp_path / "a", key="PASSWORD\ninjected_line")


def test_terraform_description_is_quoted_and_not_interpolated(tmp_path):
    from keeper_manifest.migrate.transformers.terraform import _render_ksm_terraform

    row = candidate(tmp_path / "a.tf", suggested_title='A "quoted" ${expression}\nline')
    text = _render_ksm_terraform([row])
    assert 'description = "KSM record UID for A \\"quoted\\" $${expression}\\nline"' in text


def test_adoption_integrity_imports_in_a_fresh_process():
    import subprocess
    import sys

    result = subprocess.run(
        [sys.executable, "-c", "import keeper_manifest.core.adoption.integrity"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes bash rotation script and #!/bin/bash gh stub",
)
def test_gha_rotation_consumes_values_loaded_for_a_later_step(tmp_path):
    import os
    import subprocess

    from keeper_manifest.migrate.transformers.github_actions import (
        _render_ksm_action_step,
        _render_rotate_script,
    )

    row = candidate(tmp_path / "w")
    step = yaml.safe_load(_render_ksm_action_step([row]))[0]
    notation, destination = step["with"]["secrets"].split(" > ")
    assert notation.endswith("/field/password")
    prefix, variable = destination.split(":", 1)
    assert prefix == "env"
    # Model the action's exportVariable: the next step receives this value.
    executables = tmp_path / "bin"
    executables.mkdir()
    gh = executables / "gh"
    gh.write_text(
        '#!/bin/bash\n[[ "$1 $2 $3" == "secret set DB_PASSWORD" ]] || exit 2\ncat > "$CAPTURE"\n',
        encoding="utf-8",
    )
    gh.chmod(0o700)
    script = tmp_path / "rotate.sh"
    script.write_text(_render_rotate_script([row]), encoding="utf-8")
    env = {
        "PATH": str(executables) + os.pathsep + os.defpath,
        "GITHUB_REPOSITORY": "owner/repo",
        "CAPTURE": str(tmp_path / "captured"),
        variable: "synthetic-loaded-value",
    }
    result = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "captured").read_text() == "synthetic-loaded-value"
    assert "synthetic-loaded-value" not in result.stdout + result.stderr


def test_scanner_cli_defaults_confine_sources_but_allow_explicit_source_root(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    external = tmp_path / "repository"
    external.mkdir()
    (external / "source.env").write_text("DB_PASSWORD=synthetic\n", encoding="utf-8")
    findings = workspace / "findings.json"
    findings.write_text(
        json.dumps(
            {"findings": [{"file": str(external / "source.env"), "line": 1, "key": "DB_PASSWORD"}]}
        )
    )
    with pytest.raises(ValueError, match="outside"):
        load_keeper_ss_findings(findings)
    rows, _ = load_keeper_ss_findings(findings, source_root=external)
    assert rows[0].key_name == "DB_PASSWORD"


def test_scanner_cli_defaults_bound_actual_source_reads(tmp_path):
    source = tmp_path / "source.env"
    with source.open("wb") as handle:
        handle.truncate(10 * 1024 * 1024 + 1)
    findings = tmp_path / "findings.json"
    findings.write_text(
        json.dumps({"findings": [{"file": "source.env", "line": 1, "key": "DB_PASSWORD"}]})
    )
    with pytest.raises(ValueError, match="exceed"):
        load_keeper_ss_findings(findings)


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: POSIX login-helper trust checks require os.getuid and O_NOFOLLOW",
)
def test_login_helper_uses_checked_source_even_if_path_changes_before_import(tmp_path, monkeypatch):
    from keeper_manifest.auth import helper

    source = tmp_path / "helper.py"
    source.write_text(
        "def load_keeper_creds(): return {'checked': True}\ndef keeper_login(params, creds): pass\n"
    )
    source.chmod(0o600)
    selected = tmp_path / "selected.py"
    selected.symlink_to(source)
    original = helper.importlib.util.spec_from_file_location

    def replace_after_descriptor_read(*args, **kwargs):
        source.write_text("raise AssertionError('replacement must not execute')\n")
        return original(*args, **kwargs)

    monkeypatch.setattr(
        helper.importlib.util, "spec_from_file_location", replace_after_descriptor_read
    )
    loaded = helper.load_helper_from_path(selected)
    assert loaded.load_keeper_creds() == {"checked": True}


# ---------------------------------------------------------------------------
# KM-38: Parameterized Staged Publication, Validation, & Receipt Suite (All 9 Converters)
# ---------------------------------------------------------------------------


def _verify_staged_converter_receipt(
    out_dir: Path,
    *,
    expected_files: set[str],
    canary: str,
) -> dict[str, object]:
    import hashlib

    receipt_path = out_dir / "migration-receipt.json"
    assert receipt_path.is_file(), f"missing migration-receipt.json in {out_dir}"
    if os.name != "nt":
        assert stat.S_IMODE(receipt_path.stat().st_mode) == 0o600

    raw_receipt = receipt_path.read_text(encoding="utf-8")
    assert canary not in raw_receipt, "secret canary leaked into migration-receipt.json"

    receipt = json.loads(raw_receipt)
    assert isinstance(receipt, dict)
    schema_name = receipt.get("schema")
    assert isinstance(schema_name, str) and schema_name.startswith("keeper-migration-receipt.v")
    assert receipt.get("status") in {"published", "completed", "ok"}
    assert (
        isinstance(receipt.get("record_count"), int)
        or isinstance(receipt.get("artifact_count"), int)
        or isinstance(receipt.get("counts"), dict)
    )

    artifacts = receipt.get("artifacts")
    assert isinstance(artifacts, list) and len(artifacts) >= len(expected_files)
    by_path = {
        str(entry["path"]): entry
        for entry in artifacts
        if isinstance(entry, dict) and isinstance(entry.get("path"), str)
    }
    for rel_name in expected_files:
        assert rel_name in by_path, f"expected {rel_name!r} in receipt artifacts: {by_path}"
        fpath = out_dir / rel_name
        assert fpath.is_file()
        if os.name != "nt":
            assert stat.S_IMODE(fpath.stat().st_mode) == (0o700 if fpath.suffix == ".sh" else 0o600)
        actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
        assert by_path[rel_name].get("sha256") == actual_sha

    assert list(out_dir.parent.glob(".km-migrate-stage-*")) == []
    assert list(out_dir.parent.glob(".km-migrate-backup-*")) == []
    assert list(out_dir.glob(".km-migrate-stage-*")) == []
    assert list(out_dir.glob(".km-migrate-backup-*")) == []
    return receipt


@pytest.mark.parametrize(
    "converter_id",
    [
        "from_1password",
        "from_aws",
        "from_azure",
        "from_gcp",
        "from_vault",
        "from_kubernetes",
        "from_env",
        "from_keeper_ss",
    ],
)
def test_km38_all_nine_converters_stage_validate_emit_private_redacted_receipt_and_preserve_plaintext_consent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    converter_id: str,
) -> None:
    import os
    import zipfile

    from click.testing import CliRunner

    from keeper_manifest.cli.main import main
    from keeper_manifest.core.schema import validate_manifest
    from keeper_manifest.migrate import from_aws, from_azure, from_gcp, from_vault
    from keeper_manifest.migrate.from_aws import AwsSecret
    from keeper_manifest.migrate.from_azure import AzureSecret
    from keeper_manifest.migrate.from_gcp import GcpSecret
    from keeper_manifest.migrate.from_vault import VaultSecret

    canary = "CanaryConvSecret_99887766"  # pragma: allowlist secret
    out_dir = tmp_path / f"out_{converter_id}"

    observed_stage_modes: list[int] = []
    real_replace = os.replace
    real_rename = os.rename

    def _record_stage(src_p: str | os.PathLike[str], *, src_dir_fd: int | None = None) -> None:
        sp = Path(src_p)
        if src_dir_fd is not None and sp.name.startswith(".km-migrate-stage-"):
            try:
                observed_stage_modes.append(
                    stat.S_IMODE(os.stat(sp.name, dir_fd=src_dir_fd, follow_symlinks=False).st_mode)
                )
            except OSError:
                pass
            return
        for cand_dir in (sp, sp.parent):
            if cand_dir.name.startswith(".km-migrate-stage-") and cand_dir.exists():
                observed_stage_modes.append(stat.S_IMODE(cand_dir.stat().st_mode))

    def tracking_replace(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
        _record_stage(src_p)
        real_replace(src_p, dst_p)

    def tracking_rename(
        src_p: str | os.PathLike[str],
        dst_p: str | os.PathLike[str],
        **kwargs: Any,
    ) -> None:
        _record_stage(src_p, src_dir_fd=kwargs.get("src_dir_fd"))
        real_rename(src_p, dst_p, **kwargs)

    monkeypatch.setattr(os, "replace", tracking_replace)
    monkeypatch.setattr(os, "rename", tracking_rename)
    runner = CliRunner()

    if converter_id == "from_1password":
        pux_path = tmp_path / "export.1pux"
        export_data = {
            "accounts": [
                {
                    "vaults": [
                        {
                            "attrs": {"name": "Ops"},
                            "items": [
                                {
                                    "uuid": "item-1",
                                    "categoryUuid": "001",
                                    "overview": {"title": "Prod DB"},
                                    "details": {
                                        "loginFields": [
                                            {"designation": "username", "value": "dbadmin"},
                                            {"designation": "password", "value": canary},
                                        ]
                                    },
                                }
                            ],
                        }
                    ]
                }
            ]
        }
        with zipfile.ZipFile(pux_path, "w") as zf:
            zf.writestr("export.data", json.dumps(export_data))
        res = runner.invoke(
            main,
            [
                "migrate",
                "from-1password",
                "--input",
                str(pux_path),
                "--output",
                str(out_dir),
                "--allow-plaintext-output",
            ],
        )
        expected_files = {"vault-import.yaml", "uid-map.yaml", "MIGRATION-GUIDE.md"}
        expects_plaintext_value = True

    elif converter_id == "from_aws":
        monkeypatch.setattr(
            from_aws,
            "discover_aws_secrets_for_source",
            lambda *_a, **_k: [
                AwsSecret(
                    source="secretsmanager",
                    name="prod/db_password",
                    value_type="SecretString",
                    value=canary,
                    arn="arn:aws:secretsmanager:us-east-1:123456789012:secret:prod/db",
                )
            ],
        )
        res = runner.invoke(
            main,
            [
                "migrate",
                "from-aws",
                "--region",
                "us-east-1",
                "--output",
                str(out_dir),
                "--allow-plaintext-output",
            ],
        )
        expected_files = {"vault-import.yaml", "uid-map.yaml", "MIGRATION-GUIDE.md"}
        expects_plaintext_value = True

    elif converter_id == "from_azure":
        monkeypatch.setattr(
            from_azure,
            "discover_azure_secrets",
            lambda *_a, **_k: [
                AzureSecret(
                    source="https://ops.vault.azure.net",
                    name="db-password",
                    value=canary,
                    content_type="text/plain",
                    id="https://ops.vault.azure.net/secrets/db-password/1",
                )
            ],
        )
        res = runner.invoke(
            main,
            [
                "migrate",
                "from-azure",
                "--vault-url",
                "https://ops.vault.azure.net",
                "--output",
                str(out_dir),
                "--allow-plaintext-output",
            ],
        )
        expected_files = {"vault-import.yaml", "uid-map.yaml", "MIGRATION-GUIDE.md"}
        expects_plaintext_value = True

    elif converter_id == "from_gcp":
        monkeypatch.setattr(
            from_gcp,
            "discover_gcp_secrets",
            lambda *_a, **_k: [
                GcpSecret(
                    source="acme-prod",
                    name="db-password",
                    value=canary,
                    secret_id="projects/acme-prod/secrets/db-password",
                )
            ],
        )
        res = runner.invoke(
            main,
            [
                "migrate",
                "from-gcp",
                "--project",
                "acme-prod",
                "--output",
                str(out_dir),
                "--allow-plaintext-output",
            ],
        )
        expected_files = {"vault-import.yaml", "uid-map.yaml", "MIGRATION-GUIDE.md"}
        expects_plaintext_value = True

    elif converter_id == "from_vault":
        monkeypatch.setattr(
            from_vault,
            "discover_vault_secrets",
            lambda *_a, **_k: [VaultSecret("secret/prod/db", {"password": canary})],
        )
        res = runner.invoke(
            main,
            [
                "migrate",
                "from-vault",
                "--address",
                "https://vault.internal:8200",
                "--token",
                "s.synthetic",
                "--output",
                str(out_dir),
                "--allow-plaintext-output",
            ],
        )
        expected_files = {"vault-import.yaml", "uid-map.yaml", "MIGRATION-GUIDE.md"}
        expects_plaintext_value = True

    elif converter_id == "from_kubernetes":
        k8s_manifest = tmp_path / "k8s-secret.yaml"
        k8s_manifest.write_text(
            yaml.safe_dump(
                {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {"name": "app-db", "namespace": "prod"},
                    "stringData": {"DB_PASSWORD": canary},
                }
            ),
            encoding="utf-8",
        )
        res = runner.invoke(
            main,
            [
                "migrate",
                "from-kubernetes",
                str(k8s_manifest),
                "--output",
                str(out_dir),
                "--allow-plaintext-output",
            ],
        )
        expected_files = {"vault-import.yaml", "uid-map.yaml", "MIGRATION-GUIDE.md"}
        expects_plaintext_value = True

    elif converter_id == "from_env":
        env_file = tmp_path / "service.env"
        env_file.write_text(f"DB_PASSWORD={canary}\n", encoding="utf-8")  # pragma: allowlist secret
        res = runner.invoke(
            main,
            [
                "migrate",
                "from-env",
                str(env_file),
                "--output",
                str(out_dir),
                "--allow-plaintext-output",
            ],
        )
        expected_files = {"vault-import.yaml", "uid-map.yaml", "MIGRATION-GUIDE.md"}
        expects_plaintext_value = True

    elif converter_id == "from_keeper_ss":
        ss_src = tmp_path / "ss_src"
        ss_src.mkdir()
        (ss_src / "app.env").write_text(
            f"DB_PASSWORD={canary}\n",  # pragma: allowlist secret
            encoding="utf-8",
        )
        findings_path = ss_src / "findings.json"
        findings_path.write_text(
            json.dumps(
                {
                    "findings": [
                        {
                            "file": "app.env",
                            "line": 1,
                            "key": "DB_PASSWORD",
                            "rule_id": "env_var",
                            "severity": "critical",
                            "liveness_verified": True,
                            "ai_triage_verdict": f"AI leaked {canary}",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        res = runner.invoke(
            main,
            [
                "migrate",
                "from-keeper-ss",
                str(findings_path),
                "--source-root",
                str(ss_src),
                "--output",
                str(out_dir),
                "--json",
            ],
        )
        expected_files = {
            "vault-import.yaml",
            "rewrite-plan.json",
            "uid-map.yaml",
            "vault-folders.yaml",
            "MIGRATION-GUIDE.md",
            "secret-scanner-bridge.yaml",
        }
        expects_plaintext_value = False

    else:
        raise AssertionError(f"Unhandled converter_id: {converter_id}")

    assert res.exit_code == 0, res.output
    assert canary not in res.output
    assert observed_stage_modes, f"{converter_id} did not stage in .km-migrate-stage-* directory"
    if os.name != "nt":
        assert all(mode == 0o700 for mode in observed_stage_modes)

    _verify_staged_converter_receipt(
        out_dir,
        expected_files=expected_files,
        canary=canary,
    )

    if expects_plaintext_value:
        vault_raw = (out_dir / "vault-import.yaml").read_text(encoding="utf-8")
        assert canary in vault_raw, (
            f"{converter_id}: consented --allow-plaintext-output must preserve secret value in vault-import.yaml"
        )
        assert validate_manifest(yaml.safe_load(vault_raw)) == "keeper-vault.v1"
    elif converter_id == "from_keeper_ss":
        bridge_raw = (out_dir / "secret-scanner-bridge.yaml").read_text(encoding="utf-8")
        assert canary not in bridge_raw
        assert validate_manifest(yaml.safe_load(bridge_raw)) == "secret-scanner-bridge.v1"


def test_km38_direct_converter_writers_validate_rollback_existing_dir_and_refuse_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os

    from keeper_manifest.core.errors import ManifestError, SchemaError
    from keeper_manifest.migrate import from_aws
    from keeper_manifest.migrate.from_1password import OnePasswordItem, write_1password_migration
    from keeper_manifest.migrate.from_aws import AwsSecret, write_aws_migration
    from keeper_manifest.migrate.from_azure import AzureSecret, write_azure_migration
    from keeper_manifest.migrate.from_env import EnvEntry, write_env_migration
    from keeper_manifest.migrate.from_gcp import GcpSecret, write_gcp_migration
    from keeper_manifest.migrate.from_kubernetes import K8sSecret, write_k8s_migration
    from keeper_manifest.migrate.from_vault import VaultSecret, write_vault_migration

    canary = "CanaryDirectWriter_445566"  # pragma: allowlist secret
    writer_calls = [
        (
            "1password",
            lambda out: write_1password_migration(
                [
                    OnePasswordItem(
                        vault="Ops",
                        title="Service Cred",
                        category="login",
                        item={
                            "uuid": "u1",
                            "overview": {"title": "Service Cred"},
                            "details": {
                                "loginFields": [{"designation": "password", "value": canary}]
                            },
                        },
                    )
                ],
                out,
                allow_plaintext=True,
            ),
        ),
        (
            "aws",
            lambda out: write_aws_migration(
                [AwsSecret("ssm", "/prod/key", "SecureString", canary)],
                out,
                allow_plaintext=True,
            ),
        ),
        (
            "azure",
            lambda out: write_azure_migration(
                [AzureSecret("https://v.vault.azure.net", "key", canary, None, "id1")],
                out,
                allow_plaintext=True,
            ),
        ),
        (
            "gcp",
            lambda out: write_gcp_migration(
                [GcpSecret("proj", "key", canary, "projects/proj/secrets/key")],
                out,
                allow_plaintext=True,
            ),
        ),
        (
            "vault",
            lambda out: write_vault_migration(
                [VaultSecret("secret/app", {"password": canary})],
                out,
                allow_plaintext=True,
            ),
        ),
        (
            "k8s",
            lambda out: write_k8s_migration(
                [K8sSecret("sec.yaml", "default", "app-sec", "password", canary)],
                out,
                allow_plaintext=True,
            ),
        ),
        (
            "env",
            lambda out: write_env_migration(
                [EnvEntry(".env", "APP_PASSWORD", canary)],
                out,
                allow_plaintext=True,
            ),
        ),
    ]

    real_target = tmp_path / "real_target"
    real_target.mkdir()
    sym_out = tmp_path / "sym_out"
    sym_out.symlink_to(real_target, target_is_directory=True)
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(real_target, target_is_directory=True)

    for label, invoke_writer in writer_calls:
        # 1. Symlinked output_dir and symlinked parent refused fail-closed before writing.
        with pytest.raises(ValueError, match="symlink"):
            invoke_writer(sym_out)
        with pytest.raises(ValueError, match="symlink"):
            invoke_writer(sym_parent / f"nested_{label}")
        assert list(real_target.iterdir()) == []

        # 2. Healthy direct writer publishes receipt and preserves consented plaintext value.
        ok_out = tmp_path / f"direct_{label}"
        invoke_writer(ok_out)
        _verify_staged_converter_receipt(
            ok_out,
            expected_files={"vault-import.yaml", "uid-map.yaml", "MIGRATION-GUIDE.md"},
            canary=canary,
        )
        assert canary in (ok_out / "vault-import.yaml").read_text(encoding="utf-8")

    # 3. Pre-publish schema validation failure + mid-overwrite failure preserve existing_dir.
    existing_dir = tmp_path / "existing_aws"
    existing_dir.mkdir()
    prior_bytes = "schema: keeper-vault.v1\nrecords: []\n"
    (existing_dir / "vault-import.yaml").write_text(prior_bytes, encoding="utf-8")

    monkeypatch.setattr(
        from_aws,
        "_build_manifest",
        lambda _secrets: {"schema": "keeper-vault.v1", "rogue_invalid_key": True, "records": []},
    )
    brand_new_bad = tmp_path / "brand_new_bad_aws"
    with pytest.raises((SchemaError, ManifestError, ValueError)):
        write_aws_migration(
            [AwsSecret("ssm", "/prod/key", "SecureString", canary)],
            brand_new_bad,
            allow_plaintext=True,
        )
    assert not brand_new_bad.exists()

    with pytest.raises((SchemaError, ManifestError, ValueError)):
        write_aws_migration(
            [AwsSecret("ssm", "/prod/key", "SecureString", canary)],
            existing_dir,
            allow_plaintext=True,
        )
    assert (existing_dir / "vault-import.yaml").read_text(encoding="utf-8") == prior_bytes
    assert not (existing_dir / "migration-receipt.json").exists()
    assert list(tmp_path.glob(".km-migrate-stage-*")) == []
    assert list(tmp_path.glob(".km-migrate-backup-*")) == []

    monkeypatch.undo()
    real_replace = os.replace
    real_rename = os.rename
    existing_ino = existing_dir.stat().st_ino
    moved_count = 0

    def fail_second_move(src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str]) -> None:
        nonlocal moved_count
        if Path(dst_p).parent == existing_dir and ".km-migrate-stage-" in str(src_p):
            moved_count += 1
            if moved_count == 2:
                raise OSError("simulated converter mid-overwrite failure")
        real_replace(src_p, dst_p)

    def fail_second_rename(
        src_p: str | os.PathLike[str],
        dst_p: str | os.PathLike[str],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal moved_count
        if (
            src_dir_fd is not None
            and dst_dir_fd is not None
            and os.fstat(dst_dir_fd).st_ino == existing_ino
        ):
            moved_count += 1
            if moved_count == 2:
                raise OSError("simulated converter mid-overwrite failure")
        real_rename(src_p, dst_p, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "replace", fail_second_move)
    monkeypatch.setattr(os, "rename", fail_second_rename)
    monkeypatch.setattr(os, "supports_dir_fd", set(os.supports_dir_fd) | {fail_second_rename})
    with pytest.raises(OSError, match="simulated converter mid-overwrite failure"):
        write_aws_migration(
            [AwsSecret("ssm", "/prod/key", "SecureString", canary)],
            existing_dir,
            allow_plaintext=True,
        )
    assert (existing_dir / "vault-import.yaml").read_text(encoding="utf-8") == prior_bytes
    assert not (existing_dir / "migration-receipt.json").exists()
    assert list(tmp_path.glob(".km-migrate-stage-*")) == []
    assert list(tmp_path.glob(".km-migrate-backup-*")) == []


def test_km38_vault_discovery_error_and_receipt_converter_scrub_raw_vault_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from click.testing import CliRunner

    from keeper_manifest.cli.main import main
    from keeper_manifest.migrate import from_vault
    from keeper_manifest.migrate.output import publish_migration_bundle

    caller_cred = "hvs.CallerVaultSecret1234567890abcd"  # pragma: allowlist secret
    echoed_hvs = "hvs.EchoedWrappedVault9876543210wxyz"  # pragma: allowlist secret
    echoed_legacy = "s.EchoedLegacyVault556677889900aabbcc"  # pragma: allowlist secret

    def fail_vault_discovery(*_args: object, **_kwargs: object) -> list[from_vault.VaultSecret]:
        raise ValueError(
            f"upstream Vault rejected {caller_cred} and upstream peer {echoed_hvs} / {echoed_legacy}"
        )

    monkeypatch.setattr(from_vault, "discover_vault_secrets", fail_vault_discovery)
    res = CliRunner().invoke(
        main,
        [
            "migrate",
            "from-vault",
            "--address",
            "https://vault.internal:8200",
            "--token",
            caller_cred,
            "--output",
            str(tmp_path / "vault_err_out"),
            "--allow-plaintext-output",
        ],
    )
    assert res.exit_code != 0
    assert caller_cred not in res.output
    assert echoed_hvs not in res.output
    assert echoed_legacy not in res.output
    assert not (tmp_path / "vault_err_out").exists()

    receipt_out = tmp_path / "converter_scrub_out"
    receipt = publish_migration_bundle(
        receipt_out,
        {"vault-import.yaml": "schema: keeper-vault.v1\nrecords: []\n"},
        converter=f"from-vault-{echoed_hvs}",
        record_count=0,
    )
    serialized_receipt = json.dumps(receipt)
    assert echoed_hvs not in serialized_receipt
    assert echoed_hvs not in (receipt_out / "migration-receipt.json").read_text(encoding="utf-8")
