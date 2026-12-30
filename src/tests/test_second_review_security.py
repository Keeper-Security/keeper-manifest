"""Multi-file migration artifacts and expanded YAML depth stay bounded."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path

import pytest
import yaml

from keeper_manifest.core.resource_limits import ResourceLimitError, yaml_loads_limited
from keeper_manifest.migrate.plan import build_plan, save_plan
from keeper_manifest.migrate.rewriter import apply_plan, load_rewrite_plan_sha256
from keeper_manifest.migrate.scanner import CredentialCandidate


def _candidate(path: Path, key: str, kind: str = "dotenv", **kwargs) -> CredentialCandidate:
    return CredentialCandidate(
        path, 1, key, "syn***", 1.0, "env_var", kind, "[redacted]", "HIGH", **kwargs
    )


def _references(script: str) -> dict[str, str]:
    python = script.split("<<'KEEPER_MANIFEST_PY'\n", 1)[1].split("\nKEEPER_MANIFEST_PY", 1)[0]
    assignment = next(
        node
        for node in ast.parse(python).body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "REFERENCES"
    )
    return ast.literal_eval(assignment.value)


@pytest.mark.skipif(
    os.name == "nt",
    reason="POSIX-only: executes generated bash ksm-env.sh script",
)
def test_multiple_dotenv_and_shell_files_share_complete_export_helper(tmp_path: Path):
    import os
    import subprocess
    import sys

    rows = []
    for relative, key, kind in [
        ("a/.env", "DB_PASSWORD", "dotenv"),
        ("z/.env", "API_TOKEN", "dotenv"),
        ("scripts/start.sh", "CLIENT_SECRET", "shell"),
    ]:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{key}=synthetic\n")
        rows.append(_candidate(path, key, kind))
    plan = build_plan(rows, tmp_path)
    out = tmp_path / "out"
    save_plan(plan, out)
    assert set(_references((out / "ksm-env.sh").read_text())) == {
        "DB_PASSWORD",
        "API_TOKEN",
        "CLIENT_SECRET",
    }
    apply_plan(
        out,
        project_root=tmp_path,
        dry_run=False,
        expected_plan_sha256=load_rewrite_plan_sha256(out),
    )
    assert set(_references((tmp_path / "ksm-env.sh").read_text())) == {
        "DB_PASSWORD",
        "API_TOKEN",
        "CLIENT_SECRET",
    }
    stub = tmp_path / "stubs" / "keeper_manifest"
    (stub / "core").mkdir(parents=True)
    (stub / "core" / "boundaries").mkdir(parents=True)
    (stub / "migrate").mkdir()
    for directory in (stub, stub / "core", stub / "core" / "boundaries", stub / "migrate"):
        (directory / "__init__.py").write_text("")
    (stub / "core/boundaries/env_export.py").write_text(
        "import shlex\ndef render_posix_export_line(k, v, **_kw): return f'export {k}={shlex.quote(v)}'\n"
    )
    (stub / "core/credential_refs.py").write_text(
        "class KsmRef:\n def __init__(self,uid): self.uid=uid\nclass CredentialResolver:\n def __init__(self,ksm_config_path=None): pass\n def resolve(self,ref): return 'loaded:'+ref.uid\n"
    )
    (stub / "migrate/rewriter.py").write_text(
        "import json\ndef load_uid_map(path): return json.loads(path.read_text())\n"
    )
    mapping = {row.suggested_uid_ref: str(index) for index, row in enumerate(rows)}
    uid_map = tmp_path / "uid-map.json"
    uid_map.write_text(json.dumps(mapping))
    executables = tmp_path / "bin"
    executables.mkdir()
    # ksm-env.sh invokes `python3 -I` (isolated mode ignores PYTHONPATH).
    # Wrap sys.executable in this test-only shim so the stub package is importable offline.
    py_shim = executables / "python3"
    py_shim.write_text(
        f"#!/usr/bin/env bash\n"
        f"args=()\n"
        f'for a in "$@"; do [[ "$a" == "-I" ]] || args+=("$a"); done\n'
        f'exec "{sys.executable}" "${{args[@]}}"\n',
        encoding="utf-8",
    )
    py_shim.chmod(0o755)
    env = {
        "PATH": str(executables) + os.pathsep + os.defpath,
        "PYTHONPATH": str(stub.parent),
        "KEEPER_MANIFEST_UID_MAP": str(uid_map),
    }
    result = subprocess.run(
        [str(tmp_path / "ksm-env.sh")],
        cwd=tmp_path / "a",
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    loaded = subprocess.run(
        [
            "bash",
            "-c",
            result.stdout
            + "\n"
            + "\n".join('printf "%s\\n" "$' + row.suggested_env_var + '"' for row in rows),
        ],
        env=env,
        capture_output=True,
        text=True,
    )
    assert loaded.returncode == 0, loaded.stderr
    assert loaded.stdout.splitlines() == ["loaded:0", "loaded:1", "loaded:2"]


@pytest.mark.parametrize(
    "kind,relative,artifact",
    [
        ("github_actions", ".github/workflows/workflow.yml", "ksm-action-step.yml"),
        ("github_actions", ".github/workflows/workflow.yml", "scripts/rotate-github-secrets.sh"),
        ("docker_compose", "compose.yml", ".env.ksm-template"),
        ("terraform", "main.tf", "ksm-provider.tf"),
        ("python", "main.py", "app/ksm_init.py"),
    ],
)
def test_fixed_helper_artifacts_contain_all_source_references(tmp_path, kind, relative, artifact):
    rows = []
    for index, key in enumerate(("DB_PASSWORD", "API_TOKEN")):
        parent = "app" if kind == "python" else str(index)
        rel_path = (
            f".github/workflows/{index}-workflow.yml"
            if kind == "github_actions"
            else ("compose.yml" if kind == "docker_compose" else (str(index) + relative))
        )
        path = tmp_path / parent / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            f'{key} = "synthetic"\n' if kind in {"python", "terraform"} else f"{key}: synthetic\n"
        )
        row = _candidate(path, key, kind)
        if kind == "github_actions":
            path.write_text(
                "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./deploy.sh\n        env:\n          "
                + key
                + ": synthetic\n"
            )
            row.line_number = 9
        rows.append(row)
    out = tmp_path / "out"
    save_plan(build_plan(rows, tmp_path), out)
    text = (out / artifact).read_text()
    assert "DB_PASSWORD" in text or "db-password" in text
    assert "API_TOKEN" in text or "api-token" in text


def test_conflicting_environment_references_reject_before_save(tmp_path):
    source = tmp_path / ".env"
    source.write_text("DB_PASSWORD=synthetic\n")
    rows = [
        _candidate(
            source, "DB_PASSWORD", suggested_env_var="SHARED", suggested_uid_ref="vault.one"
        ),
        _candidate(source, "API_TOKEN", suggested_env_var="SHARED", suggested_uid_ref="vault.two"),
    ]
    with pytest.raises(ValueError, match="conflict|different"):
        save_plan(build_plan(rows, tmp_path), tmp_path / "out")
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("apply", [False, True])
def test_different_extra_file_contents_never_overwrite_before_other_writes(tmp_path, apply):
    rows = []
    for name in ("first", "last"):
        path = tmp_path / (name + ".env")
        path.write_text("DB_PASSWORD=synthetic\n")
        rows.append(_candidate(path, "DB_PASSWORD"))
    plan = build_plan(rows, tmp_path)
    out = tmp_path / "out"
    if apply:
        save_plan(plan, out)
        data = json.loads((out / "rewrite-plan.json").read_text())
        for index, fp in enumerate(data["file_plans"]):
            fp["extra_files"]["conflict.txt"] = str(index)
        (out / "rewrite-plan.json").write_text(json.dumps(data))
        with pytest.raises(ValueError, match="conflict|different"):
            apply_plan(out, project_root=tmp_path, dry_run=False)
        assert all(row.file.read_text() == "DB_PASSWORD=synthetic\n" for row in rows)
    else:
        for index, fp in enumerate(plan.file_plans):
            fp.extra_files["conflict.txt"] = str(index)
        with pytest.raises(ValueError, match="conflict|different"):
            save_plan(plan, out)
        assert not out.exists()


def test_yaml_alias_chain_expanded_depth_cannot_hide_behind_shared_nodes():
    count = 150
    raw = (
        "a0: &a0 [0]\n"
        + "".join(f"a{i}: &a{i} [*a{i - 1}]\n" for i in range(1, count + 1))
        + "".join(f"r{i}: *a{i}\n" for i in range(count, -1, -1))
    )
    with pytest.raises(ResourceLimitError, match="depth"):
        yaml_loads_limited(
            raw,
            max_bytes=1000000,
            max_depth=64,
            label="test",
            byte_limit_name="bytes",
            depth_limit_name="depth",
        )


def test_structural_depth_counts_longest_shared_path_without_expanding_aliases():
    from keeper_manifest.core.resource_limits import structural_depth

    chain = [0]
    nodes = [chain]
    for _ in range(30):
        chain = [chain]
        nodes.append(chain)
    graph = dict(enumerate(reversed(nodes)))
    assert structural_depth(graph) == 32


def test_multiple_compose_and_rotation_artifacts_remain_parseable(tmp_path):
    from keeper_manifest.migrate.transformers.docker_compose import _render_compose_override
    from keeper_manifest.migrate.transformers.github_actions import _render_rotate_script

    rows = [_candidate(tmp_path / "a", key) for key in ("DB_PASSWORD", "API_TOKEN")]
    parsed = yaml.safe_load(_render_compose_override(rows))
    assert len(parsed["x-ksm-managed"]["environment"]) == 2
    assert _render_rotate_script(rows).startswith("#!/usr/bin/env bash\n")


def test_scanner_findings_keep_exact_json_key_through_rewrite(tmp_path):
    from keeper_manifest.migrate.from_keeper_ss import load_keeper_ss_findings

    source = tmp_path / "config.json"
    # pragma: allowlist nextline secret - Synthetic JSON scanner source fixture.
    source.write_text('{"password":"synthetic","PASSWORD":"unrelated"}\n')
    findings = tmp_path / "findings.json"
    findings.write_text(
        json.dumps({"findings": [{"file": "config.json", "line": 1, "key": "password"}]})
    )
    rows, _ = load_keeper_ss_findings(findings)
    assert rows[0].key_name == "password"
    out = tmp_path / "out"
    save_plan(build_plan(rows, tmp_path), out)
    apply_plan(
        out,
        project_root=tmp_path,
        dry_run=False,
        expected_plan_sha256=load_rewrite_plan_sha256(out),
    )
    # pragma: allowlist nextline secret - Expected Keeper URI and untouched dummy metadata.
    assert json.loads(source.read_text()) == {"password": "${PASSWORD}", "PASSWORD": "unrelated"}


def test_kubernetes_target_namespace_is_independent_from_config_secret_namespace(tmp_path):
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.models_k8s_eso import load_k8s_eso_manifest
    from keeper_manifest.integrations.k8s import generate_external_secret
    from keeper_manifest.providers.k8s_eso_provider import (
        _desired_resources,
        _external_secret_namespaces,
    )

    source = tmp_path / "secret.yml"
    source.write_text(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\n  namespace: production\nstringData:\n  DB_PASSWORD: synthetic\n"
    )
    row = _candidate(source, "DB_PASSWORD", "kubernetes_secret")
    row.line_number = 7
    plan = build_plan([row], tmp_path)
    raw_yaml = next(iter(plan.file_plans[0].extra_files.values()))
    assert "STAGING DRAFT (C321)" in raw_yaml
    generated = yaml.safe_load(raw_yaml)
    assert generated["external_secrets"][0]["namespace"] == "production"
    # C321: unresolved migration alias remains rejected until replaced with a native 22-char UID.
    with pytest.raises(SchemaError, match="pattern|canonical native"):
        load_k8s_eso_manifest(generated)
    generated["eso_stores"][0]["namespace"] = "keeper-system"
    # pragma: allowlist nextline secret - Synthetic 22-char native Keeper UID fixture (C321).
    generated["external_secrets"][0]["data"][0]["keeper_uid_ref"] = "SyntheticKeeperUid001A"
    manifest = load_k8s_eso_manifest(generated)
    assert (
        generate_external_secret(manifest.external_secrets[0])["metadata"]["namespace"]
        == "production"
    )
    external = next(
        resource
        for resource in _desired_resources(manifest)
        if resource["kind"] == "ExternalSecret"
    )
    assert external["metadata"]["namespace"] == "production"
    assert _external_secret_namespaces(manifest) == ["production"]


@pytest.mark.parametrize("scope", ["workflow", "job"])
def test_gha_unsupported_env_scope_refuses_before_any_output(tmp_path, scope):
    source = tmp_path / "workflow.yml"
    if scope == "workflow":
        text = "name: deploy\non: push\nenv:\n  DB_PASSWORD: synthetic\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: ./deploy.sh\n"
    else:
        text = "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    env:\n      DB_PASSWORD: synthetic\n    steps:\n      - run: ./deploy.sh\n"
    source.write_text(text)
    row = _candidate(source, "DB_PASSWORD", "github_actions")
    row.line_number = next(
        index for index, line in enumerate(text.splitlines(), 1) if "DB_PASSWORD:" in line
    )
    with pytest.raises(ValueError, match="scope|step|manual"):
        save_plan(build_plan([row], tmp_path), tmp_path / "out")
    assert not (tmp_path / "out").exists()
    assert source.read_text() == text


def test_real_1pux_nested_login_credentials_are_preserved(tmp_path):
    import zipfile

    from keeper_manifest.core.schema import validate_manifest
    from keeper_manifest.migrate.from_1password import parse_1pux, write_1password_migration

    item = {
        "uuid": "item1",
        "categoryUuid": "001",
        "overview": {
            "title": "Nested Login",
            "url": "https://primary.example",
            "urls": [{"url": "https://secondary.example", "label": "secondary"}],
        },
        "details": {
            "loginFields": [
                {"designation": "username", "value": "synthetic-user", "fieldType": "T"},
                {"designation": "password", "value": "synthetic-password", "fieldType": "P"},
            ],
            "notesPlain": "synthetic notes",
            "sections": [
                {
                    "title": "More",
                    "fields": [{"title": "PIN", "id": "pin", "value": {"concealed": "12345"}}],
                }
            ],
        },
    }
    item["details"]["passwordHistory"] = [{"value": "historical-synthetic-password", "time": 1000}]
    archive = tmp_path / "export.1pux"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            "export.data",
            json.dumps(
                {
                    "accounts": [
                        {
                            "attrs": {"name": "Account"},
                            "vaults": [{"attrs": {"name": "Private"}, "items": [item]}],
                        }
                    ]
                }
            ),
        )
    out = tmp_path / "out"
    write_1password_migration(parse_1pux(archive), out, allow_plaintext=True)
    manifest = yaml.safe_load((out / "vault-import.yaml").read_text())
    validate_manifest(manifest)
    record = manifest["records"][0]
    assert not any(field.get("generate") for field in record["fields"])
    values = [
        value
        for field in record["fields"] + record.get("custom", [])
        for value in field.get("value", [])
    ]
    assert all(
        value in values
        for value in (
            "synthetic-user",
            "synthetic-password",
            "https://primary.example",
            "https://secondary.example",
            "12345",
        )
    )
    assert record["notes"] == "synthetic notes"
    assert "historical-synthetic-password" in json.dumps(record.get("custom", []))


def test_python_manual_integration_resolves_sibling_helper_for_scripts_and_namespace_packages(
    tmp_path,
):
    import os
    import subprocess
    import sys

    source = tmp_path / "namespace" / "program.py"
    source.parent.mkdir()
    # pragma: allowlist nextline secret - Synthetic Python rewrite fixture; no live credential.
    source.write_text("DB_PASSWORD = 'synthetic-original'\nprint(DB_PASSWORD)\n")
    plan = build_plan([_candidate(source, "DB_PASSWORD", "python")], tmp_path)
    fp = plan.file_plans[0]
    instruction = next((step for step in fp.manual_steps if "spec_from_file_location" in step), "")
    assert instruction, "manual Python instructions must select the sibling helper explicitly"
    snippet = instruction.split("\n", 1)[1]
    out = tmp_path / "out"
    save_plan(plan, out)
    apply_plan(
        out,
        project_root=tmp_path,
        dry_run=False,
        expected_plan_sha256=load_rewrite_plan_sha256(out),
    )
    assert "synthetic-original" in source.read_text(), (
        "comment-only migration must preserve original application behavior"
    )
    assert any("manual" in note.lower() for note in fp.notes)
    # Apply the documented manual integration, then the suggested env read.
    source.write_text(
        snippet
        + "\nimport os\n"
        + source.read_text().replace(
            # pragma: allowlist nextline secret - Synthetic Python rewrite fixture; no live credential.
            "DB_PASSWORD = 'synthetic-original'",
            'DB_PASSWORD = os.environ["DB_PASSWORD"]',
        )
    )
    (tmp_path / "ksm_init.py").write_text(
        "raise AssertionError('shadow root helper must not run')\n"
    )
    env = {"PATH": os.defpath, "DB_PASSWORD": "loaded-value", "PYTHONPATH": str(tmp_path)}
    for command in (
        [sys.executable, str(source)],
        [sys.executable, "-c", "import namespace.program"],
    ):
        result = subprocess.run(command, cwd=tmp_path, env=env, capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        assert result.stdout == "loaded-value\n"


@pytest.mark.parametrize("category", ["006", "001"])
def test_real_1pux_documents_or_attached_files_never_silently_drop(tmp_path, category):
    import zipfile

    from keeper_manifest.migrate.from_1password import parse_1pux, write_1password_migration

    item = {
        "categoryUuid": category,
        "overview": {"title": "Document"},
        "details": {"documentAttributes": {"documentId": "file-id", "fileName": "report.pdf"}},
    }
    archive = tmp_path / "export.1pux"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            "export.data",
            json.dumps(
                {"accounts": [{"vaults": [{"attrs": {"name": "Private"}, "items": [item]}]}]}
            ),
        )
    with pytest.raises(ValueError, match="document|attachment"):
        write_1password_migration(parse_1pux(archive), tmp_path / "out", allow_plaintext=True)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "category,expected", [("002", "bankCard"), ("003", "encryptedNotes"), ("005", "login")]
)
def test_real_1pux_numeric_nonlogin_categories_preserve_populated_fields(
    tmp_path, category, expected
):
    import zipfile

    from keeper_manifest.core.schema import validate_manifest
    from keeper_manifest.migrate.from_1password import parse_1pux, write_1password_migration

    details = {"notesPlain": "retained note", "sections": []}
    if category == "002":
        details["sections"] = [
            {
                "fields": [
                    {
                        "id": "ccnum",
                        "title": "Card number",
                        "value": {"creditCardNumber": "4111111111111111"},
                    },
                    {"id": "expiry", "title": "Expires", "value": {"monthYear": 203012}},
                    {"id": "cvv", "value": {"concealed": "321"}},
                    {"id": "cardholder", "value": {"string": "Synthetic Holder"}},
                ]
            }
        ]
    elif category == "005":
        # pragma: allowlist nextline secret - Dummy secure-note data in fabricated 1Password export.
        details["password"] = "retained-password"
        details["sections"] = [{"fields": [{"id": "extra", "value": {"string": "retained-extra"}}]}]
    else:
        details["sections"] = [
            {"fields": [{"title": "Private code", "value": {"concealed": "retained-code"}}]}
        ]
    item = {"categoryUuid": category, "overview": {"title": "Numeric item"}, "details": details}
    archive = tmp_path / "export.1pux"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            "export.data",
            json.dumps(
                {"accounts": [{"vaults": [{"attrs": {"name": "Private"}, "items": [item]}]}]}
            ),
        )
    out = tmp_path / "out"
    write_1password_migration(parse_1pux(archive), out, allow_plaintext=True)
    manifest = yaml.safe_load((out / "vault-import.yaml").read_text())
    validate_manifest(manifest)
    record = manifest["records"][0]
    assert record["type"] == expected
    assert not any(field.get("generate") for field in record["fields"])
    serialized = json.dumps(record)
    for required in (
        "retained note",
        "retained-password",
        "retained-extra",
        "retained-code",
        "Synthetic Holder",
    ):
        if required in json.dumps(details):
            assert required in serialized
    if category == "002":
        assert record["fields"][0]["value"][0]["cardExpirationDate"] == "12/2030"


@pytest.mark.parametrize(
    "item",
    [
        # pragma: allowlist nextline secret - Dummy account password in fabricated category fixture.
        {"categoryUuid": "999", "details": {"password": "must-not-drop"}},
        {
            "categoryUuid": "001",
            "details": {
                "sections": [{"fields": [{"value": {"newUnsupportedType": "must-not-drop"}}]}]
            },
        },
    ],
)
def test_1pux_unknown_category_or_typed_value_refuses_before_output(tmp_path, item):
    import zipfile

    from keeper_manifest.migrate.from_1password import parse_1pux, write_1password_migration

    archive = tmp_path / "export.1pux"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            "export.data",
            json.dumps(
                {"accounts": [{"vaults": [{"attrs": {"name": "Private"}, "items": [item]}]}]}
            ),
        )
    with pytest.raises(ValueError, match="unsupported"):
        write_1password_migration(parse_1pux(archive), tmp_path / "out", allow_plaintext=True)
    assert not (tmp_path / "out").exists()


def test_real_1pux_totp_uri_uses_supported_secret_field_and_manual_guidance(tmp_path):
    import zipfile

    from keeper_manifest.core.redact import redact
    from keeper_manifest.core.schema import validate_manifest
    from keeper_manifest.migrate.from_1password import parse_1pux, write_1password_migration

    uri = "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&issuer=Example"
    item = {
        "categoryUuid": "001",
        "overview": {"title": "OTP Login"},
        "details": {"sections": [{"fields": [{"title": "OTP", "value": {"totp": uri}}]}]},
    }
    item["details"]["passwordHistory"] = [{"value": "private-history-canary", "time": 1000}]
    archive = tmp_path / "totp.1pux"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            "export.data",
            json.dumps(
                {"accounts": [{"vaults": [{"attrs": {"name": "Private"}, "items": [item]}]}]}
            ),
        )
    output = tmp_path / "out"
    write_1password_migration(parse_1pux(archive), output, allow_plaintext=True)
    manifest = yaml.safe_load((output / "vault-import.yaml").read_text())
    assert validate_manifest(manifest) == "keeper-vault.v1"
    field = next(
        field for field in manifest["records"][0]["custom"] if "TOTP" in field.get("label", "")
    )
    assert field["type"] == "secret"
    assert field["value"] == [uri]
    assert "TOTP" in field["label"] and "manual" in field["label"]
    guide = (output / "MIGRATION-GUIDE.md").read_text()
    assert "manual authenticator" in guide
    assert uri not in guide
    assert "private-history-canary" not in guide
    redacted = json.dumps(redact(manifest))
    assert uri not in redacted
    assert "private-history-canary" not in redacted


def test_1pux_validates_entire_generated_document_before_output(tmp_path, monkeypatch):
    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.migrate import from_1password as bridge

    item = bridge.OnePasswordItem("Private", "Malformed", "login", {})
    monkeypatch.setattr(
        bridge,
        "_record_for_item",
        lambda _: {
            "uid_ref": "onepassword.test",
            "type": "login",
            "title": "Malformed",
            "fields": [{"type": "unsupported-native-field", "value": ["private-field-canary"]}],
        },
    )
    with pytest.raises(SchemaError) as failure:
        bridge.write_1password_migration([item], tmp_path / "out", allow_plaintext=True)
    assert not (tmp_path / "out").exists()
    assert "private-field-canary" not in str(failure.value) + json.dumps(failure.value.context)
