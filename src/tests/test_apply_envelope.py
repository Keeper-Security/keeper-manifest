from __future__ import annotations

import importlib
import json
import textwrap
from pathlib import Path

import pytest
from click.testing import CliRunner

from keeper_manifest.cli.main import main


def test_apply_envelope_honors_subcommand_provider_override(tmp_path, monkeypatch):
    cli = importlib.import_module("keeper_manifest.cli.main")
    path = tmp_path / "envelope.yaml"
    _write_envelope(path)
    providers = []

    def apply_envelope(ctx, *args, **kwargs):
        providers.append(ctx.obj["provider"])

    monkeypatch.setattr(cli, "_apply_envelope_manifest", apply_envelope)
    result = CliRunner().invoke(
        main,
        ["--provider", "mock", "apply", str(path), "--provider", "commander", "--auto-approve"],
    )
    assert result.exit_code == 0, result.output
    assert providers == ["commander"]


def _write_envelope(path: Path, *, vault_title: str = "Vault note") -> None:
    path.write_text(
        textwrap.dedent(
            f"""\
            schema: keeper-manifest-apply-envelope.v1
            name: envelope-demo
            contexts:
              - name: msp
                manifest:
                  schema: msp-environment.v1
                  name: acme-msp
                  manager: keeper-manifest-example
                  managed_companies:
                    - name: Acme MSP
                      plan: Enterprise
                      seats: 5
              - name: vault
                manifest:
                  schema: keeper-vault.v1
                  records:
                    - uid_ref: demo-note
                      type: generalNote
                      title: "{vault_title}"
            """
        ),
        encoding="utf-8",
    )


def test_plan_json_includes_summary_by_context(tmp_path: Path) -> None:
    manifest_path = tmp_path / "envelope.yaml"
    _write_envelope(manifest_path)

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            str(manifest_path),
            "--json",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["schema"] == "keeper-manifest-apply-envelope.v1"
    assert payload["context_order"] == ["msp", "vault"]
    assert payload["summary_by_context"]["msp"]["create"] == 1
    assert payload["summary_by_context"]["vault"]["create"] == 1


def test_apply_sets_context_details(tmp_path: Path) -> None:
    manifest_path = tmp_path / "envelope.yaml"
    _write_envelope(manifest_path)

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "apply",
            str(manifest_path),
            "--auto-approve",
        ],
        catch_exceptions=False,
    )

    assert result.exit_code == 0, result.output
    assert "context=msp" in result.output
    assert "context=vault" in result.output


def test_plan_payload_uses_context_manifest_names(tmp_path: Path) -> None:
    manifest_path = tmp_path / "envelope.yaml"
    _write_envelope(manifest_path)

    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "plan",
            str(manifest_path),
            "--json",
        ],
        catch_exceptions=False,
    )
    assert result.exit_code == 2, result.output
    payload = json.loads(result.output)
    assert payload["plans"]["msp"]["manifest_name"] == "acme-msp"
    assert payload["plans"]["vault"]["manifest_name"].endswith("-vault")


def test_p3a_envelope_verified_upstream_refs_replan_downstream(tmp_path, monkeypatch):
    from keeper_manifest.core.interfaces import ContextIdentity, VerifiedOutcome

    # The current public envelope admits msp/vault context names. Exercise its
    # real sequencing here; vault/KSM qualified reference substitution is tested
    # at the actual typed loader in test_p3a_registry_scoped_consumer_and_legacy_refs.
    source = tmp_path / "envelope.yaml"
    _write_envelope(source)
    cli = importlib.import_module("keeper_manifest.cli.main")
    original = cli._build_plan
    events = []

    def build(ctx, path, **kwargs):
        result = original(ctx, path, **kwargs)
        ctx.obj["_plan_bundle"].provider._context_identity_for_params = lambda: ContextIdentity(
            provider="mock", principal="synthetic-account", tenant_id="T1", folder_uid="FOLDER"
        )
        context = "vault" if "vault" in path.name else "msp"
        events.append(("plan", context))
        if ("write", "msp") in events:
            assert ctx.obj.get("_apply_state_registry") is not None, (
                "KM17 verified producer registry absent during downstream replan"
            )
        return result

    def dispatch(bundle, provider, plan, **kwargs):
        context = "msp" if getattr(bundle, "msp", None) is not None else "vault"
        events.append(("write", context))
        return [
            VerifiedOutcome(c.uid_ref, "MC1" if context == "msp" else "REC1", c.kind.value)
            for c in plan.ordered()
        ]

    monkeypatch.setattr(cli, "_build_plan", build)
    monkeypatch.setattr(cli, "_dispatch_apply_plan", dispatch)
    result = CliRunner().invoke(
        main, ["--provider", "mock", "apply", str(source), "--auto-approve"]
    )
    assert result.exit_code == 0, result.output
    first_write = events.index(("write", "msp"))
    assert ("plan", "vault") in events[first_write + 1 :], (
        "KM17 downstream used admission plan before verified producer IDs"
    )


def test_p3a_envelope_foreign_context_never_resolves_leaf(tmp_path):
    import click

    from keeper_manifest.cli._plan_context_helpers import _load_plan_typed_manifest
    from keeper_manifest.core.apply_state import ApplyStateRegistry
    from keeper_manifest.core.interfaces import VerifiedOutcome
    from tests.test_checkpoint import _p3a_context

    registry = ApplyStateRegistry()
    assert callable(getattr(registry, "for_scope", None)), (
        "KM17 envelope producer scope unavailable"
    )
    producer = registry.for_scope(_p3a_context(tenant_id="A"), "keeper-vault:records")
    producer.record_outcome(VerifiedOutcome("db", "FOREIGN-UID", "create"))
    consumer = registry.for_scope(_p3a_context(tenant_id="B"), "keeper-ksm:apps")
    path = tmp_path / "ksm.yaml"
    path.write_text(
        "schema: keeper-ksm.v1\napps:\n  - uid_ref: app\n    name: App\nrecord_shares:\n  - app_uid_ref: keeper-ksm:apps:app\n    record_uid_ref: keeper-vault:records:db\n"
    )
    ctx = click.Context(click.Command("apply"), obj={"_apply_state_registry": consumer})
    typed = _load_plan_typed_manifest(ctx, path, use_merged_document=False, merged_document=None)
    assert typed.record_shares[0].record_uid_ref == "keeper-vault:records:db"


def test_p3a_envelope_conflict_admission_and_midrun_refusal(tmp_path, monkeypatch):
    from keeper_manifest.core import Change, ChangeKind, Plan
    from keeper_manifest.core.interfaces import VerifiedOutcome

    source = tmp_path / "envelope.yaml"
    _write_envelope(source)
    cli = importlib.import_module("keeper_manifest.cli.main")
    original = cli._build_plan
    writes, builds = [], []

    def build(ctx, path, **kwargs):
        result = original(ctx, path, **kwargs)
        builds.append(path.name)
        if writes and "vault" in path.name:
            return Plan(
                result.manifest_name,
                [Change(ChangeKind.CONFLICT, "db", "login", "Conflict", reason="fresh conflict")],
                ["db"],
            )
        return result

    def dispatch(bundle, provider, plan, **kwargs):
        writes.append(plan.manifest_name)
        return [VerifiedOutcome(c.uid_ref, "UID1", c.kind.value) for c in plan.ordered()]

    monkeypatch.setattr(cli, "_build_plan", build)
    monkeypatch.setattr(cli, "_dispatch_apply_plan", dispatch)
    result = CliRunner().invoke(
        main, ["--provider", "mock", "apply", str(source), "--auto-approve"]
    )
    assert len(writes) == 1, "KM17 downstream write used stale pre-admission plan"
    assert result.exit_code != 0


def test_p3a_envelope_failure_restores_bindings_and_root_lock(tmp_path, monkeypatch):
    import os

    from keeper_manifest.core import CapabilityError
    from keeper_manifest.core.lock import ApplyLockError, FileLock

    source = tmp_path / "envelope.yaml"
    _write_envelope(source)
    cli = importlib.import_module("keeper_manifest.cli.main")
    before = {k: os.environ.get(k) for k in ("KEEPER_CONFIG", "KEEPER_MANIFEST_LOGIN_HELPER")}
    config = tmp_path / "synthetic-config.json"
    config.write_text("{}")
    held, contexts = [], []

    def fail(bundle, provider, plan, **kwargs):
        probe = FileLock(str(source))
        try:
            probe.acquire()
        except ApplyLockError:
            held.append(True)
        else:
            probe.release()
            held.append(False)
        import click

        contexts.append(click.get_current_context())
        raise CapabilityError(reason="synthetic envelope write refusal")

    monkeypatch.setattr(cli, "_dispatch_apply_plan", fail)
    result = CliRunner().invoke(
        main,
        [
            "--provider",
            "mock",
            "apply",
            str(source),
            "--auto-approve",
            "--context",
            f"msp={config}",
        ],
    )
    assert contexts, result.output
    assert held == [True], "KM16 envelope has no root lock during dispatch"
    assert result.exit_code != 0
    assert {k: os.environ.get(k) for k in before} == before
    assert all(
        "_apply_run_session" not in ctx.obj and "_apply_state_registry" not in ctx.obj
        for ctx in contexts
    )
    with FileLock(str(source)):
        pass


def test_p3a_envelope_replans_initially_clean_downstream_after_upstream_write(
    tmp_path, monkeypatch
):
    from keeper_manifest.core import Change, ChangeKind, Plan
    from keeper_manifest.core.interfaces import VerifiedOutcome

    source = tmp_path / "envelope.yaml"
    _write_envelope(source)
    cli = importlib.import_module("keeper_manifest.cli.main")
    original = cli._build_plan
    writes, fresh_downstream = [], []

    def build(ctx, path, **kwargs):
        planned = original(ctx, path, **kwargs)
        if "vault" in path.name:
            if not writes:
                return Plan(planned.manifest_name, [], [])
            fresh_downstream.append(path.name)
            return Plan(
                planned.manifest_name,
                [
                    Change(
                        ChangeKind.CONFLICT,
                        "db",
                        "login",
                        "Conflict",
                        reason="fresh downstream conflict",
                    )
                ],
                ["db"],
            )
        return planned

    def dispatch(bundle, provider, plan, **kwargs):
        assert getattr(bundle, "msp", None) is not None
        writes.append(plan.manifest_name)
        return [VerifiedOutcome(c.uid_ref, "MC1", c.kind.value) for c in plan.ordered()]

    monkeypatch.setattr(cli, "_build_plan", build)
    monkeypatch.setattr(cli, "_dispatch_apply_plan", dispatch)
    result = CliRunner().invoke(
        main, ["--provider", "mock", "apply", str(source), "--auto-approve"]
    )
    assert len(writes) == 1
    assert fresh_downstream, "initially clean downstream skipped fresh post-upstream planning"
    assert result.exit_code != 0


def test_apply_context_env_isolates_conflicting_keeper_vars(monkeypatch, tmp_path: Path) -> None:
    import os

    from keeper_manifest.cli.apply_envelope import ContextOverride, apply_context_env

    monkeypatch.setenv("KEEPER_COMMANDER_CONFIG", "/ambient/commander.json")
    monkeypatch.setenv("KEEPER_EMAIL", "ambient@example.com")
    monkeypatch.setenv("KEEPER_PASSWORD", "ambient-pw")
    monkeypatch.setenv("KEEPER_TOTP_SECRET", "JBSWY3DPEHPK3PXP")
    monkeypatch.setenv("KEEPER_SERVER", "eu.keepersecurity.eu")
    monkeypatch.setenv("KEEPER_MANIFEST_LOGIN_HELPER", "ksm")
    monkeypatch.setenv("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", "OLD_UID")

    cfg = tmp_path / "vault.json"
    with apply_context_env(ContextOverride(config_path=cfg)):
        assert os.environ["KEEPER_CONFIG"] == str(cfg)
        for cleared in (
            "KEEPER_COMMANDER_CONFIG",
            "KEEPER_EMAIL",
            "KEEPER_PASSWORD",
            "KEEPER_TOTP_SECRET",
            "KEEPER_SERVER",
            "KEEPER_MANIFEST_LOGIN_HELPER",
            "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
        ):
            assert cleared not in os.environ
    assert os.environ["KEEPER_PASSWORD"] == "ambient-pw"  # pragma: allowlist secret
    assert os.environ["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] == "OLD_UID"

    with apply_context_env(ContextOverride(ksm_record_uid="NEW_UID")):
        assert os.environ["KEEPER_MANIFEST_LOGIN_HELPER"] == "ksm"
        assert os.environ["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] == "NEW_UID"
        assert "KEEPER_CONFIG" not in os.environ
        assert "KEEPER_PASSWORD" not in os.environ
    assert os.environ["KEEPER_COMMANDER_CONFIG"] == "/ambient/commander.json"


def test_extract_lock_intents_rejects_non_mapping_and_finds_late_uid_ref() -> None:
    import pytest

    from keeper_manifest.core.errors import SchemaError
    from keeper_manifest.core.locks import extract_lock_intents

    with pytest.raises(SchemaError, match="mapping"):
        extract_lock_intents({"lock": "enabled"})

    with pytest.raises(SchemaError, match="mapping"):
        extract_lock_intents({"records": [{"uid_ref": "a", "lock": True}]})

    cleaned, intents = extract_lock_intents(
        {
            "records": [
                {"title": "no-uid-first"},
                {"uid_ref": "late-one", "lock": {"mode": "enforce", "reason": "prod"}},
            ]
        }
    )
    assert "late-one" in intents
    assert "lock" not in cleaned["records"][1]


def test_panic_revoke_rejects_control_chars_json_and_partial_match(tmp_path: Path) -> None:
    yaml_file = tmp_path / "m.yaml"
    yaml_file.write_text("records:\n  - uid_ref: db-prod-2\n    title: db-prod\n", encoding="utf-8")

    res_nl = CliRunner().invoke(
        main, ["panic-revoke", "db-prod", "--manifest", str(yaml_file), "--reason", "bad\nline"]
    )
    assert res_nl.exit_code != 0

    res_partial = CliRunner().invoke(
        main, ["panic-revoke", "db-prod", "--manifest", str(yaml_file), "--reason", "leaked"]
    )
    assert res_partial.exit_code != 0

    json_file = tmp_path / "m.json"
    json_file.write_text('{"records": []}', encoding="utf-8")
    res_json = CliRunner().invoke(
        main, ["panic-revoke", "db", "--manifest", str(json_file), "--reason", "leaked"]
    )
    assert res_json.exit_code != 0


def test_shim_bundle_confines_manifest_output_dir(tmp_path: Path) -> None:
    import pytest

    from keeper_manifest.shim._bundle import _bundle_output_dir

    with pytest.raises(ValueError):
        _bundle_output_dir({"output_dir": "../../etc"}, None, base_dir=tmp_path)
    out = _bundle_output_dir({"output_dir": "evidence"}, None, base_dir=tmp_path)
    assert out == (tmp_path / "evidence").resolve()


def test_credential_refs_block_new_sensitive_prefixes_and_untyped_value_ref(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.core.credential_refs import (
        CredentialResolver,
        EnvRef,
        _env_var_allowed,
        _resolve_dict,
    )
    from keeper_manifest.core.errors import CapabilityError

    for var in (
        "ARM_CLIENT_SECRET",
        "GCP_CREDENTIALS",
        "SLACK_BOT_TOKEN",
        "SERVICENOW_TOKEN",
        "TF_VAR_db_pass",
        "VAULT_TOKEN",
        "GITLAB_TOKEN",
        "DATABASE_URL",
        "STRIPE_SECRET_KEY",
    ):
        assert _env_var_allowed(var) is False, f"{var} should be blocked"

    monkeypatch.setenv("SAFE_TEST_VAL", "hunter2-test")  # pragma: allowlist secret
    resolver = CredentialResolver()
    for field_type in ("dropdown", "text", "url", ""):
        doc = {"type": field_type, "value_env_ref": "SAFE_TEST_VAL"}
        with pytest.raises(CapabilityError, match="non-secret field type"):
            _resolve_dict(doc, resolver, "records[0].fields[0]")
    assert EnvRef("SAFE_TEST_VAL").var_name == "SAFE_TEST_VAL"


def test_panic_revoke_rejects_unicode_line_breaks(tmp_path: Path) -> None:
    yaml_file = tmp_path / "m.yaml"
    yaml_file.write_text("records:\n  - uid_ref: db-prod\n    title: db-prod\n", encoding="utf-8")
    for ch in ("\u0085", "\u2028", "\u2029"):
        res = CliRunner().invoke(
            main, ["panic-revoke", "db-prod", "--manifest", str(yaml_file), "--reason", f"a{ch}b"]
        )
        assert res.exit_code != 0


def test_apply_envelope_isolates_ksm_and_session_env_vars(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from keeper_manifest.cli.apply_envelope import ContextOverride, apply_context_env

    for key in (
        "KSM_CONFIG",
        "KSM_CONFIG_BASE64",
        "KEEPER_MANIFEST_KSM_CONFIG",
        "KEEPER_MANIFEST_KSM_CONFIG_BASE64",
        "KEEPER_MANIFEST_KSM_CONFIG_JSON",
        "KEEPER_SESSION_TOKEN",
        "KEEPER_BIOMETRIC",
        "KEEPER_DATA_KEY",
        "KEEPER_DEVICE_TOKEN",
        "KEEPER_MANIFEST_PROFILE",
    ):
        monkeypatch.setenv(key, "ambient-val")

    with apply_context_env(ContextOverride(ksm_record_uid="REC_UID_1")):
        for key in (
            "KSM_CONFIG",
            "KSM_CONFIG_BASE64",
            "KEEPER_MANIFEST_KSM_CONFIG",
            "KEEPER_MANIFEST_KSM_CONFIG_BASE64",
            "KEEPER_MANIFEST_KSM_CONFIG_JSON",
            "KEEPER_SESSION_TOKEN",
            "KEEPER_BIOMETRIC",
            "KEEPER_DATA_KEY",
            "KEEPER_DEVICE_TOKEN",
            "KEEPER_MANIFEST_PROFILE",
        ):
            assert key not in os.environ
    for key in ("KSM_CONFIG", "KEEPER_SESSION_TOKEN", "KEEPER_MANIFEST_PROFILE"):
        assert os.environ[key] == "ambient-val"
