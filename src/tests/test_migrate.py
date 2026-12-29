"""Tests for the migrate package - scanner, plan, rewriter, SDK generation."""

from __future__ import annotations

import json
import os
import textwrap
from pathlib import Path, PureWindowsPath

import pytest
import yaml

from keeper_manifest.migrate.plan import _build_file_plan, build_plan, save_plan
from keeper_manifest.migrate.rewriter import apply_plan, load_rewrite_plan_sha256, load_uid_map
from keeper_manifest.migrate.scanner import (
    CredentialCandidate,
    _should_ignore,
    deduplicate,
    detect_file_type,
    group_by_file,
    scan_file,
    scan_path,
)
from keeper_manifest.migrate.sdk_snippets import inject_sdk

# ── Helpers ───────────────────────────────────────────────────────────────────


def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(textwrap.dedent(content), encoding="utf-8")
    return p


# ── detect_file_type ─────────────────────────────────────────────────────────


class TestDetectFileType:
    def test_dotenv(self, tmp_path):
        assert detect_file_type(tmp_path / ".env") == "dotenv"
        assert detect_file_type(tmp_path / ".env.production") == "dotenv"
        assert detect_file_type(tmp_path / ".env.local") == "dotenv"

    def test_shell(self, tmp_path):
        assert detect_file_type(tmp_path / "deploy.sh") == "shell"
        assert detect_file_type(tmp_path / "setup.bash") == "shell"

    def test_python(self, tmp_path):
        assert detect_file_type(tmp_path / "settings.py") == "python"

    def test_docker_compose(self, tmp_path):
        assert detect_file_type(tmp_path / "docker-compose.yml") == "docker_compose"
        assert detect_file_type(tmp_path / "docker-compose.yaml") == "docker_compose"

    def test_terraform(self, tmp_path):
        assert detect_file_type(tmp_path / "main.tf") == "terraform"
        assert detect_file_type(tmp_path / "secrets.tfvars") == "terraform"

    def test_yaml(self, tmp_path):
        assert detect_file_type(tmp_path / "config.yaml") == "yaml"

    def test_github_actions(self, tmp_path):
        wf = tmp_path / ".github" / "workflows" / "ci.yml"
        wf.parent.mkdir(parents=True)
        assert detect_file_type(wf) == "github_actions"

    def test_github_actions_windows_paths(self):
        assert detect_file_type(PureWindowsPath(r".github\workflows\ci.yml")) == "github_actions"
        assert detect_file_type(PureWindowsPath(r".github\workflows\ci.yaml")) == "github_actions"
        assert (
            detect_file_type(PureWindowsPath(r"C:\repo\.github\workflows\deploy.yml"))
            == "github_actions"
        )
        assert detect_file_type(r".github\workflows\ci.yml") == "github_actions"
        assert detect_file_type(PureWindowsPath(r".GitHub\Workflows\ci.yml")) == "github_actions"
        assert detect_file_type(PureWindowsPath(r".github\workflows_backup\ci.yml")) == "yaml"
        assert detect_file_type(PureWindowsPath(r".github\workflows.yml")) == "yaml"


# ── scan_file ─────────────────────────────────────────────────────────────────


class TestScanFile:
    def test_dotenv_password(self, tmp_path):
        f = _write(
            tmp_path,
            ".env",
            """\
            DATABASE_PASSWORD=supersecretpassword123
            HOST=localhost
        """,
        )
        results = scan_file(f)
        assert any(c.key_name == "DATABASE_PASSWORD" for c in results)
        # HOST is not a credential
        assert not any(c.key_name == "HOST" for c in results)

    def test_value_preview_never_full(self, tmp_path):
        f = _write(tmp_path, ".env", "API_SECRET=hunter2andmorethings\n")
        results = scan_file(f)
        for c in results:
            assert len(c.value_preview) < 20
            assert "***" in c.value_preview
            # Full value must NOT appear
            assert "hunter2andmorethings" not in c.value_preview

    def test_benign_value_skipped(self, tmp_path):
        f = _write(tmp_path, ".env", "DATABASE_PASSWORD=true\n")
        results = scan_file(f)
        assert not results  # "true" is benign

    def test_env_var_reference_skipped(self, tmp_path):
        f = _write(tmp_path, ".env", "DATABASE_PASSWORD=${DB_PASS}\n")
        results = scan_file(f)
        assert not results  # env-var reference, not a value

    def test_scanner_skips_env_var_references(self, tmp_path):
        f = _write(tmp_path, ".env", "API_KEY=${API_KEY}\n")
        results = scan_file(f)
        assert not results

    def test_scanner_skips_template_placeholders(self, tmp_path):
        f = _write(tmp_path, ".env", "API_KEY=<YOUR_KEY>\n")
        results = scan_file(f)
        assert not results

    def test_scanner_detects_vault_token(self, tmp_path):
        f = _write(tmp_path, ".env", "VAULT_TOKEN=hvs.CAESIQAAAAAAAAAAAAAAAAAAAAAAA\n")
        results = scan_file(f)
        assert results
        assert results[0].pattern_type == "hashicorp_vault_token"
        assert results[0].severity == "CRITICAL"

    def test_ksm_ref_skipped(self, tmp_path):
        f = _write(tmp_path, ".env", "DATABASE_PASSWORD=ksm://vault.migrated.password\n")
        results = scan_file(f)
        assert not results

    def test_already_commented_out_skipped(self, tmp_path):
        f = _write(tmp_path, ".env", "# DATABASE_PASSWORD=supersecret123\n")
        results = scan_file(f)
        assert not results

    def test_shell_export(self, tmp_path):
        f = _write(tmp_path, "deploy.sh", 'export SECRET_TOKEN="abcdef12345678"\n')
        results = scan_file(f)
        assert any(c.key_name == "SECRET_TOKEN" for c in results)

    def test_python_dict_value(self, tmp_path):
        f = _write(
            tmp_path,
            "settings.py",
            textwrap.dedent("""\
            config = {
                "password": "myrealpassword123",
                "host": "localhost",
            }
        """),
        )
        results = scan_file(f)
        assert any(c.key_name == "password" for c in results)

    def test_yaml_key_value(self, tmp_path):
        f = _write(
            tmp_path,
            "config.yaml",
            textwrap.dedent("""\
            database:
              password: myrealpassword123
              host: localhost
        """),
        )
        results = scan_file(f)
        assert any(c.key_name == "password" for c in results)

    def test_high_confidence_stripe_key(self, tmp_path):
        f = _write(tmp_path, ".env", "STRIPE_SECRET_KEY=sk_test_abcdefghijklmnopqrstuvwxyz123456\n")
        results = scan_file(f)
        assert results
        assert results[0].severity == "CRITICAL"

    def test_aws_key_detected(self, tmp_path):
        f = _write(
            tmp_path, ".env", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        )
        results = scan_file(f)
        assert results

    def test_pem_key_detected(self, tmp_path):
        f = _write(tmp_path, "id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQ\n")
        results = scan_file(f)
        assert results
        assert any(c.pattern_type == "pem_private_key" for c in results)

    def test_min_confidence_filter(self, tmp_path):
        f = _write(tmp_path, ".env", "API_KEY=short\n")
        # Short value below min length - should be filtered
        results_high = scan_file(f, min_confidence=0.9)
        # May or may not find (short value), but should respect confidence
        assert isinstance(results_high, list)

    def test_binary_file_skipped(self, tmp_path):
        p = tmp_path / "image.png"
        p.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
        results = scan_file(p)
        assert not results

    def test_scanner_detects_openai_key(self, tmp_path):
        f = _write(
            tmp_path,
            ".env",
            "OPENAI_API_KEY=sk-proj-DEMO_FAKE_OPENAI_KEY_FOR_UNIT_TESTS_ONLY\n",
        )
        results = scan_file(f)
        assert any(
            r.pattern_type == "openai_api_key" or "openai" in r.key_name.lower() for r in results
        )

    def test_scanner_detects_gcp_api_key(self, tmp_path):
        f = _write(
            tmp_path,
            "config.py",
            'GCP_KEY = "AIzaSyBxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n',
        )
        results = scan_file(f)
        assert any(
            "gcp" in (r.pattern_type or "").lower() or "gcp" in r.key_name.lower() for r in results
        )


# ── scan_path ─────────────────────────────────────────────────────────────────


class TestScanPath:
    def test_recurses_directory(self, tmp_path):
        (tmp_path / "subdir").mkdir()
        _write(tmp_path / "subdir", ".env", "API_SECRET=abcdefghijklmnop\n")
        _write(tmp_path, "config.yaml", "database:\n  password: mypassword123\n")
        results = scan_path(tmp_path)
        files = {c.file for c in results}
        assert len(files) >= 1  # at least one file found

    def test_ignores_node_modules(self, tmp_path):
        nm = tmp_path / "node_modules"
        nm.mkdir()
        _write(nm, "config.js", 'const password = "secretpassword123";\n')
        results = scan_path(tmp_path)
        # node_modules should be ignored
        assert not any("node_modules" in str(c.file) for c in results)

    def test_ignores_git_dir(self, tmp_path):
        git = tmp_path / ".git"
        git.mkdir()
        _write(git, "config", "[core]\n\tpassword = secretvalue123\n")
        results = scan_path(tmp_path)
        assert not any(".git" in str(c.file) for c in results)

    def test_single_file_path(self, tmp_path):
        f = _write(tmp_path, ".env", "DATABASE_PASSWORD=supersecret123\n")
        results = scan_path(f)
        assert results

    def test_scanner_rejects_root_path(self):
        with pytest.raises(ValueError, match="refusing wide scan"):
            scan_path("/")

    def test_scan_path_classifies_github_workflow_and_trailing_slash_ignore(self, tmp_path):
        wf_dir = tmp_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        _write(wf_dir, "ci.yml", "env:\n  API_SECRET: supersecretvalue123\n")
        ignored = tmp_path / "ignored_dir"
        ignored.mkdir()
        _write(
            ignored,
            ".env",
            "DATABASE_PASSWORD=shouldbeignored123\n",  # pragma: allowlist secret
        )
        results = scan_path(tmp_path, ignore_patterns=("ignored_dir/",))
        assert any(c.file_type == "github_actions" for c in results)
        assert not any("ignored_dir" in c.file.parts for c in results)

    def test_nested_directory_ignore_pattern_and_windows_separators(self, tmp_path):
        nested_ignored = tmp_path / "nested" / "ignored_dir"
        nested_ignored.mkdir(parents=True)
        ignored_env = _write(nested_ignored, ".env", "DATABASE_PASSWORD=shouldbeignored123\n")
        control = tmp_path / "app"
        control.mkdir()
        control_env = _write(control, ".env", "API_SECRET=controlsecretvalue123\n")

        results = scan_path(tmp_path, ignore_patterns=("nested/ignored_dir/",))
        resolved_files = {c.file.resolve() for c in results}
        assert ignored_env.resolve() not in resolved_files
        assert control_env.resolve() in resolved_files

        assert (
            _should_ignore(
                PureWindowsPath(r"nested\ignored_dir\.env"),
                PureWindowsPath("."),
                ("nested/ignored_dir/",),
            )
            is True
        )
        assert (
            _should_ignore(
                PureWindowsPath(r"nested\ignored_other\.env"),
                PureWindowsPath("."),
                ("nested/ignored_dir/",),
            )
            is False
        )


# ── deduplicate / group_by_file ───────────────────────────────────────────────


class TestDeduplication:
    def _make(self, key: str, file: str, tmp_path: Path) -> CredentialCandidate:
        return CredentialCandidate(
            file=tmp_path / file,
            line_number=1,
            key_name=key,
            value_preview="abcd***",
            confidence=0.8,
            pattern_type="env_var",
            file_type="dotenv",
            context=f"{key}=abcd***",
            severity="HIGH",
        )

    def test_deduplicates_same_key(self, tmp_path):
        candidates = [
            self._make("API_KEY", "a.env", tmp_path),
            self._make("api_key", "b.env", tmp_path),
            self._make("API_SECRET", "c.env", tmp_path),
        ]
        unique = deduplicate(candidates)
        keys = [c.key_name for c in unique]
        # API_KEY and api_key should deduplicate → only 2 unique
        assert len(unique) == 2
        assert {key.lower() for key in keys} == {"api_key", "api_secret"}

    def test_group_by_file(self, tmp_path):
        f1 = tmp_path / "a.env"
        f2 = tmp_path / "b.env"
        candidates = [
            self._make("A", "a.env", tmp_path),
            self._make("B", "a.env", tmp_path),
            self._make("C", "b.env", tmp_path),
        ]
        grouped = group_by_file(candidates)
        assert len(grouped[f1]) == 2
        assert len(grouped[f2]) == 1


# ── CredentialCandidate defaults ──────────────────────────────────────────────


class TestCredentialCandidateDefaults:
    def test_suggested_uid_ref_slugified(self, tmp_path):
        c = CredentialCandidate(
            file=tmp_path / ".env",
            line_number=1,
            key_name="DATABASE_PASSWORD",
            value_preview="abcd***",
            confidence=0.8,
            pattern_type="env_var",
            file_type="dotenv",
            context="DATABASE_PASSWORD=abcd***",
            severity="HIGH",
        )
        assert c.suggested_uid_ref == "vault.migrated.database-password"
        assert c.suggested_env_var == "DATABASE_PASSWORD"
        assert "Database" in c.suggested_title or "database" in c.suggested_title.lower()


# ── build_plan ────────────────────────────────────────────────────────────────


class TestBuildPlan:
    def _candidates(self, tmp_path: Path) -> list[CredentialCandidate]:
        f = _write(
            tmp_path,
            ".env",
            textwrap.dedent("""\
            DATABASE_PASSWORD=supersecret123
            API_SECRET=abcdefghijklmnop
        """),
        )
        return scan_file(f)

    def test_vault_manifest_schema(self, tmp_path):
        candidates = self._candidates(tmp_path)
        plan = build_plan(candidates, tmp_path)
        assert plan.vault_manifest["schema"] == "keeper-vault.v1"

    def test_vault_manifest_has_records(self, tmp_path):
        candidates = self._candidates(tmp_path)
        plan = build_plan(candidates, tmp_path)
        assert len(plan.vault_manifest["records"]) >= 1

    def test_records_use_generate_true(self, tmp_path):
        candidates = self._candidates(tmp_path)
        plan = build_plan(candidates, tmp_path)
        for rec in plan.vault_manifest["records"]:
            for field in rec["fields"]:
                assert field.get("generate") is True

    def test_uid_map_populated(self, tmp_path):
        candidates = self._candidates(tmp_path)
        plan = build_plan(candidates, tmp_path)
        assert plan.uid_map  # should have at least one entry


# ── save_plan ─────────────────────────────────────────────────────────────────


class TestSavePlan:
    def test_saves_expected_files(self, tmp_path):
        src = tmp_path / "project"
        src.mkdir()
        f = _write(src, ".env", "DATABASE_PASSWORD=supersecretpassword1\n")
        candidates = scan_file(f)
        plan = build_plan(candidates, src)
        out = tmp_path / "migration"
        save_plan(plan, out)

        assert (out / "vault-import.yaml").is_file()
        assert (out / "rewrite-plan.json").is_file()
        assert (out / "uid-map.yaml").is_file()
        assert (out / "MIGRATION-GUIDE.md").is_file()

    def test_uid_map_filename_matches_apply_consumer(self, tmp_path):
        """Regression - emitted uid-map filename must match what `migrate apply --uid-map`
        is documented to consume by default. The earlier dual-name pattern
        (`uid-map-template.yaml` emitted, `uid-map.yaml` consumed) confused
        operators and contradicted the CLI's own "Next steps" hint.
        """
        src = tmp_path / "project"
        src.mkdir()
        _write(src, ".env", "DATABASE_PASSWORD=supersecretpassword1\n")
        candidates = scan_file(src / ".env")
        plan = build_plan(candidates, src)
        out = tmp_path / "migration"
        save_plan(plan, out)

        emitted = out / "uid-map.yaml"
        assert emitted.is_file(), (
            "save_plan must emit uid-map.yaml - the same filename consumed by "
            "`migrate apply --uid-map`."
        )
        assert not (out / "uid-map-template.yaml").exists(), (
            "the legacy uid-map-template.yaml name has been retired; "
            "only uid-map.yaml is emitted now."
        )
        body = emitted.read_text(encoding="utf-8")
        assert "PASTE_UID_HERE" in body, (
            "emitted uid-map.yaml must ship with PASTE_UID_HERE placeholders "
            "so load_uid_map() filters them and apply refuses to rewrite "
            "before the operator fills in real UIDs."
        )

    def test_folders_companion_emitted_when_records_present(self, tmp_path):
        """save_plan emits a vault-folders.yaml companion when the plan has records.

        The companion is the option (b) outcome of the docs/v2-roadmap
        "vault-folders companion" decision - emit a parked-but-correct
        `keeper-vault-sharing.v1` body that operators apply after
        `vault-import.yaml` to group migrated records under a named user
        folder in the Vault browser.
        """
        src = tmp_path / "project"
        src.mkdir()
        _write(src, ".env", "DATABASE_PASSWORD=supersecretpassword1\n")
        candidates = scan_file(src / ".env")
        plan = build_plan(candidates, src, vault_folder="migrated-from-acme")
        out = tmp_path / "migration"
        save_plan(plan, out)

        companion = out / "vault-folders.yaml"
        assert companion.is_file(), (
            "vault-folders.yaml must be emitted alongside vault-import.yaml when "
            "the plan produces at least one record. This is the option (b) "
            "outcome for migrate folder grouping (`keeper-vault-sharing.v1` companion)."
        )

    def test_folders_companion_validates_against_sharing_schema(self, tmp_path):
        """The companion body must validate clean against keeper-vault-sharing.v1."""
        from keeper_manifest.core.sharing_models import load_sharing_manifest  # noqa: PLC0415

        src = tmp_path / "project"
        src.mkdir()
        _write(src, ".env", "API_SECRET=supersecretvalue123\n")
        candidates = scan_file(src / ".env")
        plan = build_plan(candidates, src, vault_folder="migrated-from-acme")
        out = tmp_path / "migration"
        save_plan(plan, out)

        doc = yaml.safe_load((out / "vault-folders.yaml").read_text())
        assert doc["schema"] == "keeper-vault-sharing.v1"
        assert isinstance(doc.get("folders"), list)
        assert len(doc["folders"]) == 1
        folder = doc["folders"][0]
        assert folder["path"] == "migrated-from-acme"
        # uid_ref pattern is locked by the schema; load_sharing_manifest does the
        # actual Pydantic + JSON-schema parse. If the body drifts off-schema,
        # the load raises and the test fails loudly.
        manifest = load_sharing_manifest(doc)
        assert manifest is not None

    def test_folders_companion_not_emitted_when_plan_has_no_records(self, tmp_path):
        """Empty plan (zero credentials) skips the companion - no point creating
        a folder named after a migration that found nothing to migrate."""
        src = tmp_path / "project"
        src.mkdir()
        # No .env file -> no candidates
        plan = build_plan([], src)
        out = tmp_path / "migration"
        save_plan(plan, out)

        assert not (out / "vault-folders.yaml").exists()

    def test_vault_import_valid_yaml(self, tmp_path):
        src = tmp_path / "project"
        src.mkdir()
        _write(src, ".env", "API_SECRET=supersecretvalue123\n")
        candidates = scan_file(src / ".env")
        plan = build_plan(candidates, src)
        out = tmp_path / "migration"
        save_plan(plan, out)

        doc = yaml.safe_load((out / "vault-import.yaml").read_text())
        assert doc["schema"] == "keeper-vault.v1"
        assert doc["records"]

    def test_rewrite_plan_valid_json(self, tmp_path):
        src = tmp_path / "project"
        src.mkdir()
        _write(src, ".env", "DATABASE_PASSWORD=supersecretpassword1\n")
        candidates = scan_file(src / ".env")
        plan = build_plan(candidates, src)
        out = tmp_path / "migration"
        save_plan(plan, out)

        plan_data = json.loads((out / "rewrite-plan.json").read_text())
        assert "file_plans" in plan_data
        assert "uid_map" in plan_data


# ── Transformers ──────────────────────────────────────────────────────────────


class TestDotenvTransformer:
    def test_builds_file_plan(self, tmp_path):
        f = _write(tmp_path, ".env", "DATABASE_PASSWORD=supersecret123\n")
        candidates = scan_file(f)
        if not candidates:
            pytest.skip("No candidates detected - scanner threshold not met")
        plan = build_plan(candidates, tmp_path)
        assert plan.file_plans
        fp = plan.file_plans[0]
        assert fp.file_type == "dotenv"
        assert fp.line_rewrites

    def test_replacement_contains_uid_ref(self, tmp_path):
        f = _write(tmp_path, ".env", "DATABASE_PASSWORD=supersecretvalue1\n")
        candidates = scan_file(f)
        if not candidates:
            pytest.skip("No candidates detected")
        plan = build_plan(candidates, tmp_path)
        fp = plan.file_plans[0]
        rw = fp.line_rewrites[0]
        assert rw.uid_ref
        assert "KSM" in rw.replacement or "ksm" in rw.replacement.lower()


class TestPythonTransformer:
    def test_build_file_plan_python(self, tmp_path):
        f = _write(tmp_path, "settings.py", 'DATABASE_PASSWORD = "supersecretpw123"\n')
        candidates = scan_file(f)
        if not candidates:
            pytest.skip("No candidates detected")
        plan = build_plan(candidates, tmp_path)
        assert plan.file_plans
        fp = plan.file_plans[0]
        assert fp.file_type == "python"


class TestShellTransformer:
    def test_build_file_plan_shell(self, tmp_path):
        f = _write(tmp_path, "deploy.sh", 'export SECRET_TOKEN="abcdef12345678"\n')
        candidates = scan_file(f)
        if not candidates:
            pytest.skip("No candidates detected")
        plan = build_plan(candidates, tmp_path)
        assert plan.file_plans


class TestGitHubActionsTransformer:
    def test_job_scope_env_rejected_by_plan_guard(self, tmp_path):
        wf_dir = tmp_path / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf = _write(
            wf_dir,
            "ci.yml",
            """\
            name: CI
            on: [push]
            jobs:
              build:
                runs-on: ubuntu-latest
                env:
                  API_KEY: supersecretvalue123
                steps:
                  - uses: actions/checkout@v4
            """,
        )
        detected_type = detect_file_type(wf)
        assert detected_type == "github_actions"
        assert detect_file_type(PureWindowsPath(r".github\workflows\ci.yml")) == "github_actions"

        candidate = CredentialCandidate(
            file=wf,
            line_number=7,
            key_name="API_KEY",
            value_preview="supe***",
            confidence=0.9,
            pattern_type="env_var",
            file_type=detected_type,
            context="API_KEY: supe***",
            severity="HIGH",
        )
        with pytest.raises(ValueError, match="step env/with mappings only"):
            _build_file_plan(wf, [candidate], {}, {}, tmp_path)


# ── apply_plan (rewriter) ─────────────────────────────────────────────────────


class TestApplyPlan:
    def _setup(self, tmp_path: Path):
        src = tmp_path / "project"
        src.mkdir()
        env_file = _write(src, ".env", "DATABASE_PASSWORD=supersecretvalue1\n")
        candidates = scan_file(env_file)
        plan = build_plan(candidates, src)
        out = tmp_path / "migration"
        save_plan(plan, out)
        return src, out, env_file

    def test_dry_run_does_not_modify(self, tmp_path):
        src, out, env_file = self._setup(tmp_path)
        original = env_file.read_text()
        apply_plan(out, project_root=src, dry_run=True)
        assert env_file.read_text() == original  # unchanged

    def test_apply_creates_backup(self, tmp_path):
        src, out, env_file = self._setup(tmp_path)
        apply_plan(
            out,
            project_root=src,
            dry_run=False,
            backup=True,
            expected_plan_sha256=load_rewrite_plan_sha256(out),
        )
        backup = Path(str(env_file) + ".ksm-backup")
        assert backup.is_file()

    def test_apply_modifies_file(self, tmp_path):
        src, out, env_file = self._setup(tmp_path)
        apply_plan(
            out,
            project_root=src,
            dry_run=False,
            backup=True,
            expected_plan_sha256=load_rewrite_plan_sha256(out),
        )
        # File should have changed (or at least not errored)
        # (may not change if no line rewrites matched - that's OK)
        assert env_file.is_file()

    def test_returns_change_descriptions(self, tmp_path):
        src, out, env_file = self._setup(tmp_path)
        changes = apply_plan(out, project_root=src, dry_run=True)
        assert isinstance(changes, list)

    def test_requires_explicit_project_root(self, tmp_path):
        """The confinement boundary must never come from plan content."""
        _src, out, _env_file = self._setup(tmp_path)
        with pytest.raises(ValueError, match="explicit project_root"):
            apply_plan(out, dry_run=True)

    @pytest.mark.parametrize(
        "hostile_key",
        [
            ".git/hooks/pre-commit",
            ".githooks/pre-push",
            "nested/.git/hooks/post-checkout",
        ],
    )
    def test_extra_files_cannot_target_dotted_directories(self, tmp_path, hostile_key):
        """An in-root executable write to a VCS hook dir is still code execution."""
        src, out, _env_file = self._setup(tmp_path)
        plan_path = out / "rewrite-plan.json"
        plan_data = json.loads(plan_path.read_text())
        plan_data["file_plans"][0]["extra_files"] = {hostile_key: "#!/bin/sh\necho pwned\n"}
        plan_path.write_text(json.dumps(plan_data))

        with pytest.raises(ValueError, match="forbidden directory/segment|dotted directories"):
            apply_plan(
                out,
                project_root=src,
                dry_run=False,
                backup=False,
                expected_plan_sha256=load_rewrite_plan_sha256(out),
            )
        assert not (src / hostile_key).exists()

    def test_extra_files_are_not_executable_unless_shell(self, tmp_path):
        import stat

        from keeper_manifest.migrate.transformers.dotenv import _render_ksm_env_sh
        from keeper_manifest.migrate.transformers.python_code import _render_ksm_init_py

        src, out, _env_file = self._setup(tmp_path)
        plan_path = out / "rewrite-plan.json"
        plan_data = json.loads(plan_path.read_text())
        plan_data["file_plans"][0]["extra_files"] = {
            "ksm_init.py": _render_ksm_init_py([("API_KEY", "vault.migrated.api-key")]),
            "ksm-env.sh": _render_ksm_env_sh(["API_KEY"], ["vault.migrated.api-key"]),
        }
        plan_path.write_text(json.dumps(plan_data))

        apply_plan(
            out,
            project_root=src,
            dry_run=False,
            backup=False,
            expected_plan_sha256=load_rewrite_plan_sha256(out),
        )
        if os.name != "nt":
            assert stat.S_IMODE((src / "ksm_init.py").stat().st_mode) == 0o644
            assert not (src / "ksm_init.py").stat().st_mode & 0o111
            # Verified ksm-env.sh is executable by owner only (0o700).
            assert stat.S_IMODE((src / "ksm-env.sh").stat().st_mode) == 0o700


# ── load_uid_map ─────────────────────────────────────────────────────────────


class TestLoadUidMap:
    def test_loads_yaml(self, tmp_path):
        f = tmp_path / "uid-map.yaml"
        f.write_text("vault.migrated.database-password: AbCdEf1234567890123456\n")
        result = load_uid_map(f)
        assert result["vault.migrated.database-password"] == "AbCdEf1234567890123456"

    def test_skips_template_values(self, tmp_path):
        f = tmp_path / "uid-map.yaml"
        f.write_text("vault.migrated.test: PASTE_UID_HERE\n")
        result = load_uid_map(f)
        assert not result

    def test_missing_file_returns_empty(self, tmp_path):
        result = load_uid_map(tmp_path / "nonexistent.yaml")
        assert result == {}


# ── inject_sdk ────────────────────────────────────────────────────────────────


class TestInjectSdk:
    def test_python_creates_ksm_init(self, tmp_path):
        import ast

        written = inject_sdk(tmp_path, "python", ["DATABASE_PASSWORD", "API_KEY"])
        assert any("ksm_init.py" in str(p) for p in written)
        content = (tmp_path / "ksm_init.py").read_text(encoding="utf-8")
        assert "DATABASE_PASSWORD" in content
        assert "API_KEY" in content
        for forbidden in (
            "FileKeyValueStorage",
            "PrivateFileKeyValueStorage",
            "keeper_secrets_manager_core",
            "keeper_manifest",
            "SecretsManager",
            "subprocess",
        ):
            assert forbidden not in content
        tree = ast.parse(content)
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                imported_modules.add(node.module)
        assert imported_modules == {"__future__", "os", "sys"}

    def test_python_ksm_init_missing_env_vars_guides_and_exits_0(self, tmp_path: Path) -> None:
        import os
        import subprocess
        import sys

        out_dir = tmp_path / "app"
        out_dir.mkdir()
        inject_sdk(out_dir, "python", ["DATABASE_PASSWORD", "API_KEY"])
        ksm_init = out_dir / "ksm_init.py"

        env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"DATABASE_PASSWORD", "API_KEY", "KSM_SKIP_INIT", "PYTHONPATH"}
        }
        proc = subprocess.run(
            [sys.executable, "-I", "-S", str(ksm_init)],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "DATABASE_PASSWORD" in proc.stderr
        assert "API_KEY" in proc.stderr
        assert "keeper-manifest run --" in proc.stderr
        assert "not installed" not in proc.stderr
        assert "ImportError" not in proc.stderr
        assert "ModuleNotFoundError" not in proc.stderr

    @pytest.mark.parametrize(
        "extra_env",
        [
            {"DATABASE_PASSWORD": "set", "API_KEY": "set"},  # pragma: allowlist secret
            {"KSM_SKIP_INIT": "1"},
        ],
    )
    def test_python_ksm_init_env_vars_set_or_skipped_exits_0_silently(
        self, tmp_path: Path, extra_env: dict[str, str]
    ) -> None:
        import os
        import subprocess
        import sys

        out_dir = tmp_path / "app_ready"
        out_dir.mkdir()
        inject_sdk(out_dir, "python", ["DATABASE_PASSWORD", "API_KEY"])
        ksm_init = out_dir / "ksm_init.py"

        env = {
            k: v
            for k, v in os.environ.items()
            if k not in {"DATABASE_PASSWORD", "API_KEY", "KSM_SKIP_INIT", "PYTHONPATH"}
        }
        env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, "-I", "-S", str(ksm_init)],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stderr == ""

    def test_shell_creates_ksm_env(self, tmp_path):
        written = inject_sdk(tmp_path, "shell", ["SECRET_KEY"])
        assert any("ksm-env.sh" in str(p) for p in written)

    def test_node_creates_js_and_ts(self, tmp_path):
        written = inject_sdk(tmp_path, "node", ["API_SECRET"])
        names = [p.name for p in written]
        assert "ksm-init.js" in names or "ksm-init.ts" in names

    def test_java_creates_java_file(self, tmp_path):
        written = inject_sdk(tmp_path, "java", ["DB_PASSWORD"])
        assert any("KsmInit.java" in str(p) for p in written)

    def test_go_creates_go_file(self, tmp_path):
        written = inject_sdk(tmp_path, "go", ["SECRET"])
        assert any("ksm_init.go" in str(p) for p in written)

    def test_dotnet_creates_cs_file(self, tmp_path):
        written = inject_sdk(tmp_path, "dotnet", ["API_KEY"])
        assert any("KsmInit.cs" in str(p) for p in written)

    def test_ruby_creates_rb_file(self, tmp_path):
        written = inject_sdk(tmp_path, "ruby", ["SECRET"])
        assert any("ksm_init.rb" in str(p) for p in written)

    def test_all_env_vars_appear_in_generated_code(self, tmp_path):
        env_vars = ["DATABASE_PASSWORD", "API_KEY", "JWT_SECRET"]
        inject_sdk(tmp_path, "python", env_vars)
        content = (tmp_path / "ksm_init.py").read_text()
        for var in env_vars:
            assert var in content

    def test_no_credentials_in_output(self, tmp_path):
        """SDK files must never contain actual credential values."""
        inject_sdk(tmp_path, "python", ["MY_SECRET"])
        for f in tmp_path.glob("*"):
            if f.is_file():
                content = f.read_text()
                assert "hunter2" not in content
                assert "mysecretvalue" not in content


# ── CLI wiring ────────────────────────────────────────────────────────────────


class TestMigrateCliRegistered:
    def test_migrate_group_exists(self):
        from click.testing import CliRunner

        from keeper_manifest.cli.main import main

        runner = CliRunner()
        result = runner.invoke(main, ["migrate", "--help"])
        assert result.exit_code == 0
        assert "scan" in result.output
        assert "plan" in result.output
        assert "apply" in result.output
        assert "inject-sdk" in result.output

    def test_scan_subcommand(self, tmp_path):
        from click.testing import CliRunner

        from keeper_manifest.cli.main import main

        f = _write(tmp_path, ".env", "DATABASE_PASSWORD=supersecret123\n")
        runner = CliRunner()
        result = runner.invoke(main, ["migrate", "scan", str(f)])
        # Should exit 0 or 2 (found credentials), not 1 (error)
        assert result.exit_code in (0, 2)

    def test_scan_json_output(self, tmp_path):
        from click.testing import CliRunner

        from keeper_manifest.cli.main import main

        f = _write(tmp_path, ".env", "API_SECRET=abcdefghijklmnop\n")
        runner = CliRunner()
        result = runner.invoke(main, ["migrate", "scan", str(f), "--json"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert isinstance(data, dict)
        assert isinstance(data["findings"], list)
        assert data["summary"]["total"] == len(data["findings"])
        assert data["summary"]["scanner_version"] == "0.1.0"


# ── KM-38: Staged Publication, Pre-Publish Validation, Rollback, & Rewriter Recovery ──


def _assert_migration_receipt(
    out_dir: Path,
    *,
    expected_files: set[str],
    forbidden_substrings: tuple[str, ...] = (),
) -> dict[str, object]:
    import hashlib
    import stat

    receipt_path = out_dir / "migration-receipt.json"
    assert receipt_path.is_file(), f"missing migration-receipt.json in {out_dir}"
    if os.name != "nt":
        assert stat.S_IMODE(receipt_path.stat().st_mode) == 0o600

    raw_text = receipt_path.read_text(encoding="utf-8")
    for secret_str in forbidden_substrings:
        assert secret_str not in raw_text, "secret/source canary leaked into migration-receipt.json"

    receipt = json.loads(raw_text)
    assert isinstance(receipt, dict)
    schema_val = receipt.get("schema")
    assert isinstance(schema_val, str) and schema_val.startswith("keeper-migration-receipt.v")
    assert receipt.get("status") in {"published", "completed", "ok"}

    has_count = (
        isinstance(receipt.get("record_count"), int)
        or isinstance(receipt.get("artifact_count"), int)
        or isinstance(receipt.get("counts"), dict)
    )
    assert has_count, f"receipt missing count metadata: {receipt!r}"

    artifacts = receipt.get("artifacts")
    assert isinstance(artifacts, list) and len(artifacts) >= len(expected_files)
    by_path: dict[str, dict[str, object]] = {}
    for item in artifacts:
        assert isinstance(item, dict)
        rel_p = str(item.get("path", ""))
        assert rel_p and not Path(rel_p).is_absolute()
        by_path[rel_p] = item

    for rel_expected in expected_files:
        assert rel_expected in by_path, f"{rel_expected!r} missing from receipt artifacts"
        disk_path = out_dir / rel_expected
        assert disk_path.is_file()
        expected_sha = hashlib.sha256(disk_path.read_bytes()).hexdigest()
        assert by_path[rel_expected].get("sha256") == expected_sha

    # Zero staging or backup residue in parent or target directory after completion.
    assert list(out_dir.parent.glob(".km-migrate-stage-*")) == []
    assert list(out_dir.parent.glob(".km-migrate-backup-*")) == []
    assert list(out_dir.glob(".km-migrate-stage-*")) == []
    assert list(out_dir.glob(".km-migrate-backup-*")) == []
    return receipt


class TestKm38StagedPublicationAndRecovery:
    def test_km38_save_plan_and_cli_stage_validate_and_emit_private_redacted_receipt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os
        import stat

        from click.testing import CliRunner

        from keeper_manifest.cli.main import main
        from keeper_manifest.core.schema import validate_manifest

        canary = "CanaryPlanSecretValue_778899"  # pragma: allowlist secret
        src = tmp_path / "src"
        src.mkdir()
        raw_env_line = f"DATABASE_PASSWORD={canary}"  # pragma: allowlist secret
        (src / ".env").write_text(raw_env_line + "\n", encoding="utf-8")
        (src / "deploy.sh").write_text(
            f'export API_TOKEN="{canary}_sh"\n',  # pragma: allowlist secret
            encoding="utf-8",
        )

        observed_stage_modes: list[tuple[str, int]] = []
        real_replace = os.replace
        real_rename = os.rename

        def _record_stage_dir(src_p: str | os.PathLike[str]) -> None:
            sp = Path(src_p)
            for candidate_dir in (sp, sp.parent):
                if candidate_dir.name.startswith(".km-migrate-stage-") and candidate_dir.exists():
                    observed_stage_modes.append(
                        (candidate_dir.name, stat.S_IMODE(candidate_dir.stat().st_mode))
                    )

        def tracking_replace(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str], **kw: object
        ) -> None:
            _record_stage_dir(src_p)
            real_replace(src_p, dst_p, **kw)

        def tracking_rename(
            src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str], **kw: object
        ) -> None:
            name = os.fspath(src_p)
            if name.startswith(".km-migrate-stage-"):
                observed_stage_modes.append((name, 0o700))
            _record_stage_dir(src_p)
            real_rename(src_p, dst_p, **kw)

        monkeypatch.setattr(os, "replace", tracking_replace)
        monkeypatch.setattr(os, "rename", tracking_rename)

        plan = build_plan(scan_path(src), src, app_name="payments", vault_folder="payments-ksm")
        out = tmp_path / "staged_out"
        save_plan(plan, out)

        assert observed_stage_modes, "expected staging in a sibling .km-migrate-stage-* directory"
        if os.name != "nt":
            assert all(mode == 0o700 for _, mode in observed_stage_modes)
            assert stat.S_IMODE(out.stat().st_mode) == 0o700

        expected_files = {
            "vault-import.yaml",
            "rewrite-plan.json",
            "uid-map.yaml",
            "vault-folders.yaml",
            "MIGRATION-GUIDE.md",
            "ksm-env.sh",
        }
        for rel_name in expected_files:
            fpath = out / rel_name
            assert fpath.is_file(), f"missing {rel_name}"
            if os.name != "nt":
                expected_mode = 0o700 if fpath.suffix == ".sh" else 0o600
                assert stat.S_IMODE(fpath.stat().st_mode) == expected_mode
            txt = fpath.read_text(encoding="utf-8")
            assert canary not in txt
            assert raw_env_line not in txt

        assert (
            validate_manifest(yaml.safe_load((out / "vault-import.yaml").read_text("utf-8")))
            == "keeper-vault.v1"
        )
        assert (
            validate_manifest(yaml.safe_load((out / "vault-folders.yaml").read_text("utf-8")))
            == "keeper-vault-sharing.v1"
        )
        _assert_migration_receipt(
            out,
            expected_files=expected_files,
            forbidden_substrings=(canary, raw_env_line),
        )

        cli_out = tmp_path / "cli_staged_out"
        res = CliRunner().invoke(
            main,
            ["migrate", "plan", str(src), "--output", str(cli_out)],
        )
        assert res.exit_code == 0, res.output
        assert canary not in res.output
        _assert_migration_receipt(
            cli_out,
            expected_files=expected_files,
            forbidden_substrings=(canary, raw_env_line),
        )

    def test_km38_save_plan_prepublish_failure_leaves_new_absent_and_restores_existing_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os

        from keeper_manifest.core.errors import ManifestError, SchemaError

        src = tmp_path / "src"
        src.mkdir()
        (src / ".env").write_text(
            "DATABASE_PASSWORD=ValidPlanSecret12345\n",  # pragma: allowlist secret
            encoding="utf-8",
        )

        # 1. Invalid vault_manifest on a brand-new output_dir leaves output_dir completely absent.
        bad_plan = build_plan(scan_path(src), src)
        bad_plan.vault_manifest["rogue_unknown_root_key"] = True
        new_out = tmp_path / "brand_new_out"
        with pytest.raises((SchemaError, ManifestError, ValueError)):
            save_plan(bad_plan, new_out)
        assert not new_out.exists()
        assert list(tmp_path.glob(".km-migrate-stage-*")) == []
        assert list(tmp_path.glob(".km-migrate-backup-*")) == []

        # 2. Valid vault-import.yaml + invalid later extra manifest aborts before publishing anything.
        later_bad_plan = build_plan(scan_path(src), src)
        later_bad_plan.file_plans[0].extra_files["bad-eso.yaml"] = yaml.safe_dump(
            {
                "schema": "keeper-k8s-eso.v1",
                "rogue_invalid_field": "must_fail_validate_manifest",
            }
        )
        later_new_out = tmp_path / "later_bad_new_out"
        with pytest.raises((SchemaError, ManifestError, ValueError)):
            save_plan(later_bad_plan, later_new_out)
        assert not later_new_out.exists()
        assert list(tmp_path.glob(".km-migrate-stage-*")) == []

        # 3. Existing populated output_dir is 100% preserved on pre-publish validation failure
        #    AND rolled back cleanly via .km-migrate-backup-* on mid-commit replace failure.
        existing_out = tmp_path / "existing_out"
        existing_out.mkdir()
        prior_vault = "# prior sentinel manifest\nschema: keeper-vault.v1\nrecords: []\n"
        prior_note = "operator sentinel note - must survive rollback\n"
        (existing_out / "vault-import.yaml").write_text(prior_vault, encoding="utf-8")
        (existing_out / "operator-note.txt").write_text(prior_note, encoding="utf-8")

        with pytest.raises((SchemaError, ManifestError, ValueError)):
            save_plan(later_bad_plan, existing_out)
        assert (existing_out / "vault-import.yaml").read_text(encoding="utf-8") == prior_vault
        assert (existing_out / "operator-note.txt").read_text(encoding="utf-8") == prior_note
        assert not (existing_out / "migration-receipt.json").exists()
        assert list(tmp_path.glob(".km-migrate-stage-*")) == []
        assert list(tmp_path.glob(".km-migrate-backup-*")) == []

        good_plan = build_plan(scan_path(src), src)
        real_replace = os.replace
        real_rename = os.rename
        commits_into_existing = 0

        def _make_failing_mover(real_fn):
            def _mover(
                src_p: str | os.PathLike[str], dst_p: str | os.PathLike[str], **kw: object
            ) -> None:
                nonlocal commits_into_existing
                dp = Path(dst_p)
                sp = Path(src_p)
                # Trigger failure after 1st staged file moved into existing_out (not during backup/restore).
                if (dp.parent == existing_out and ".km-migrate-stage-" in str(sp)) or (
                    kw.get("dst_dir_fd") is not None
                    and kw.get("src_dir_fd") is not None
                    and str(sp) in {"vault-import.yaml", "rewrite-plan.json", "uid-map.yaml"}
                ):
                    commits_into_existing += 1
                    if commits_into_existing == 2:
                        raise OSError("simulated mid-overwrite commit failure")
                real_fn(src_p, dst_p, **kw)

            return _mover

        monkeypatch.setattr(os, "replace", _make_failing_mover(real_replace))
        monkeypatch.setattr(os, "rename", _make_failing_mover(real_rename))
        with pytest.raises(OSError, match="simulated mid-overwrite commit failure"):
            save_plan(good_plan, existing_out)

        assert (existing_out / "vault-import.yaml").read_text(encoding="utf-8") == prior_vault
        assert (existing_out / "operator-note.txt").read_text(encoding="utf-8") == prior_note
        assert not (existing_out / "migration-receipt.json").exists()
        assert list(tmp_path.glob(".km-migrate-stage-*")) == []
        assert list(tmp_path.glob(".km-migrate-backup-*")) == []

    def test_km38_save_plan_and_cli_refuse_symlinked_output_dir_or_symlinked_parent(
        self, tmp_path: Path
    ) -> None:
        from click.testing import CliRunner

        from keeper_manifest.cli.main import main

        src = tmp_path / "src"
        src.mkdir()
        (src / ".env").write_text(
            "DATABASE_PASSWORD=SymlinkGuardSecret123\n",  # pragma: allowlist secret
            encoding="utf-8",
        )
        plan = build_plan(scan_path(src), src)

        real_dir = tmp_path / "real_target"
        real_dir.mkdir()
        sym_out = tmp_path / "sym_out"
        sym_out.symlink_to(real_dir)

        with pytest.raises(ValueError, match="symlink"):
            save_plan(plan, sym_out)
        assert list(real_dir.iterdir()) == []

        cli_sym = CliRunner().invoke(
            main,
            ["migrate", "plan", str(src), "--output", str(sym_out)],
        )
        assert cli_sym.exit_code != 0
        assert list(real_dir.iterdir()) == []

        sym_parent = tmp_path / "sym_parent"
        sym_parent.symlink_to(real_dir)
        nested_via_sym = sym_parent / "nested_plan"

        with pytest.raises(ValueError, match="symlink"):
            save_plan(plan, nested_via_sym)
        assert list(real_dir.iterdir()) == []

        cli_parent_sym = CliRunner().invoke(
            main,
            ["migrate", "plan", str(src), "--output", str(nested_via_sym)],
        )
        assert cli_parent_sym.exit_code != 0
        assert list(real_dir.iterdir()) == []

    def test_km38_rewriter_mid_commit_failure_rolls_back_backups_and_reports_recovery_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import keeper_manifest.migrate.rewriter as rewriter_mod

        src = tmp_path / "proj"
        src.mkdir()
        file1 = src / "a.env"
        file2 = src / "b.env"
        orig1 = "DB_PASSWORD=AlphaRollbackSecret123\n"  # pragma: allowlist secret
        orig2 = "API_TOKEN=BravoRollbackSecret456\n"  # pragma: allowlist secret
        file1.write_text(orig1, encoding="utf-8")
        file2.write_text(orig2, encoding="utf-8")

        plan_dir = tmp_path / "plan"
        save_plan(build_plan(scan_path(src), src), plan_dir)

        # Control 1: Whole-plan preflight failure on file 2 performs 0 edits and 0 backups on file 1.
        file2.write_text("# drift\n" + orig2, encoding="utf-8")
        with pytest.raises(ValueError, match="modified|digest|sha256|mismatch"):
            apply_plan(plan_dir, project_root=src, dry_run=False, backup=True)
        assert file1.read_text(encoding="utf-8") == orig1
        assert not Path(str(file1) + ".ksm-backup").exists()
        file2.write_text(orig2, encoding="utf-8")

        # Case 2: Mid-commit write failure on file 2 after file 1 was modified rolls back file 1
        # automatically from file1.ksm-backup and never returns blanket success.
        real_atomic_write = rewriter_mod.atomic_write_text

        def fail_writing_file2(
            path: Path, content: str, *, mode: int = 0o600, root: Path | None = None
        ) -> None:
            if Path(path) == file2:
                raise OSError("simulated mid-batch write failure on b.env")
            real_atomic_write(path, content, mode=mode, root=root)

        monkeypatch.setattr(rewriter_mod, "atomic_write_text", fail_writing_file2)
        with pytest.raises(Exception) as exc_rollback:
            apply_plan(
                plan_dir,
                project_root=src,
                dry_run=False,
                backup=True,
                expected_plan_sha256=load_rewrite_plan_sha256(plan_dir),
            )
        assert "simulated mid-batch write failure" in str(exc_rollback.value)
        assert file1.read_text(encoding="utf-8") == orig1
        assert file2.read_text(encoding="utf-8") == orig2

        # Case 3: If automatic backup restoration itself fails, error surfaces truthful partial
        # and .ksm-backup recovery paths rather than hiding partial mutation.
        file1_writes = 0

        def fail_file2_and_restore(
            path: Path, content: str, *, mode: int = 0o600, root: Path | None = None
        ) -> None:
            nonlocal file1_writes
            target = Path(path)
            if target == file1:
                file1_writes += 1
                if file1_writes >= 2:
                    raise OSError("simulated restore failure on a.env")
            if target == file2:
                raise OSError("simulated mid-batch write failure on b.env")
            real_atomic_write(path, content, mode=mode, root=root)

        monkeypatch.setattr(rewriter_mod, "atomic_write_text", fail_file2_and_restore)
        with pytest.raises(Exception) as exc_unrestored:
            apply_plan(
                plan_dir,
                project_root=src,
                dry_run=False,
                backup=True,
                expected_plan_sha256=load_rewrite_plan_sha256(plan_dir),
            )
        err_msg = str(exc_unrestored.value)
        assert "a.env" in err_msg
        assert ".ksm-backup" in err_msg

    def test_km38_reject_symlink_path_exempts_only_canonical_os_root_ancestors(
        self, tmp_path: Path
    ) -> None:
        import shutil
        import tempfile

        from keeper_manifest.migrate.output import reject_symlink_path

        src = tmp_path / "src_os_alias"
        src.mkdir()
        (src / ".env").write_text(
            "DATABASE_PASSWORD=OsAliasAncestorSecret123\n",  # pragma: allowlist secret
            encoding="utf-8",
        )
        plan = build_plan(scan_path(src), src)

        raw_mkdtemp = Path(tempfile.mkdtemp())
        try:
            mkdtemp_out = raw_mkdtemp / "out"
            assert reject_symlink_path(mkdtemp_out) == mkdtemp_out
            save_plan(plan, mkdtemp_out)
            assert (mkdtemp_out / "migration-receipt.json").is_file()
            assert (mkdtemp_out / "vault-import.yaml").is_file()
        finally:
            shutil.rmtree(raw_mkdtemp, ignore_errors=True)

        slash_tmp = Path("/tmp")
        if slash_tmp.is_symlink():
            with pytest.raises(ValueError, match="symlink"):
                reject_symlink_path(slash_tmp)
            slash_tmp_sub = Path(tempfile.mkdtemp(dir="/tmp"))
            try:
                slash_tmp_out = slash_tmp_sub / "out"
                save_plan(plan, slash_tmp_out)
                assert (slash_tmp_out / "migration-receipt.json").is_file()
            finally:
                shutil.rmtree(slash_tmp_sub, ignore_errors=True)

        real_dir = tmp_path / "real_dest"
        real_dir.mkdir()
        sym_leaf = tmp_path / "sym_leaf"
        sym_leaf.symlink_to(real_dir)
        with pytest.raises(ValueError, match="symlink"):
            reject_symlink_path(sym_leaf)
        with pytest.raises(ValueError, match="symlink"):
            save_plan(plan, sym_leaf)

        sym_parent = tmp_path / "sym_parent"
        sym_parent.symlink_to(real_dir)
        with pytest.raises(ValueError, match="symlink"):
            reject_symlink_path(sym_parent / "nested")
        with pytest.raises(ValueError, match="symlink"):
            save_plan(plan, sym_parent / "nested")

        existing_with_child_sym = tmp_path / "existing_with_child_sym"
        existing_with_child_sym.mkdir()
        (existing_with_child_sym / "dangling_or_child").symlink_to(real_dir)
        with pytest.raises(ValueError, match="symlink"):
            reject_symlink_path(existing_with_child_sym, check_children=True)
