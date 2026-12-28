"""Regression tests proving credential resolution stays strictly in memory."""

from __future__ import annotations

import hashlib
import importlib
import json
import tempfile
from pathlib import Path
from typing import Any

import click
import pytest
import yaml

from keeper_manifest.cli._apply.flow import run_apply_command_body
from keeper_manifest.cli.main import ApplyOptions
from keeper_manifest.core.interfaces import ContextIdentity, VerifiedOutcome
from keeper_manifest.core.manifest_loader import (
    get_in_memory_manifest,
    manifest_input_operation,
    register_in_memory_manifest,
)


class _Renderer:
    def render_plan(self, _plan: Any) -> str:
        return "plan"

    def render_outcomes(self, _outcomes: Any) -> str:
        return "outcomes"


class _CapturingProvider:
    """Minimal non-mock provider stub capturing resolved plan payloads."""

    def __init__(self, captured: list[Any], *, context_name: str = "live") -> None:
        self._captured = captured
        self._context_name = context_name
        self._apply_run_session: Any = None
        self._apply_manifest_path: str | None = None

    def _context_identity_for_params(self) -> ContextIdentity:
        return ContextIdentity(provider="commander", folder_uid="FOLDER1")

    def _durable_context_identity(self) -> Any:
        from keeper_manifest.core.apply_state import DurableContextIdentity

        return DurableContextIdentity(provider="commander", account_binding_verified=False)

    def _runtime_context_identity(self) -> ContextIdentity:
        return ContextIdentity(provider="commander", folder_uid="FOLDER1")

    def discover(self) -> list[dict[str, Any]]:
        return []

    def discover_trashed_records(self) -> list[dict[str, Any]]:
        return []

    def discover_managed_companies(self) -> list[dict[str, Any]]:
        return []

    def discover_vault_state(self, _manifest_name: str | None = None) -> dict[str, Any]:
        return {"records": {}, "folders": {}}

    def discover_records(self, **_kwargs: Any) -> list[dict[str, Any]]:
        return []

    def discover_folders(self, **_kwargs: Any) -> list[dict[str, Any]]:
        return []

    def apply_plan(self, plan: Any, dry_run: bool = False) -> list[VerifiedOutcome]:
        self._captured.append((dry_run, plan))
        changes = list(plan.changes if plan.changes is not None else plan.steps)
        return [
            VerifiedOutcome(
                uid_ref=c.uid_ref,
                keeper_uid=f"uid-{idx}",
                action="create",
                details={"dry_run": dry_run},
            )
            for idx, c in enumerate(changes)
        ]


def test_live_single_manifest_apply_keeps_resolved_secret_in_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "InMemSecret&*🔑:yes"  # pragma: allowlist secret
    monkeypatch.setenv("KM_INMEM_SINGLE_SECRET", secret)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    manifest = tmp_path / "vault.yaml"
    manifest.write_text(
        "schema: keeper-vault.v1\n"
        "records:\n"
        "  - uid_ref: login.one\n"
        "    type: login\n"
        "    title: Login One\n"
        "    fields:\n"
        "      - type: password\n"
        "        value_env_ref: KM_INMEM_SINGLE_SECRET\n",
        encoding="utf-8",
    )
    pre_res_digest = hashlib.sha256(manifest.read_bytes()).hexdigest()

    cli = importlib.import_module("keeper_manifest.cli.main")
    captured: list[tuple[bool, Any]] = []
    mkstemp_calls: list[dict[str, Any]] = []
    real_mkstemp = tempfile.mkstemp

    def spy_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        mkstemp_calls.append(dict(kwargs))
        assert not str(kwargs.get("dir", "")).endswith(".km-resolved-"), (
            "resolved secret temp file created"
        )
        return real_mkstemp(*args, **kwargs)

    def forbidden_mkdtemp(*args: Any, **kwargs: Any) -> str:
        prefix = str(kwargs.get("prefix") or (args[1] if len(args) > 1 else ""))
        if prefix.startswith(".km-resolved-"):
            raise AssertionError("plaintext .km-resolved-* tempdir must never be created")
        return real_mkdtemp(*args, **kwargs)

    real_mkdtemp = tempfile.mkdtemp
    monkeypatch.setattr(tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(tempfile, "mkdtemp", forbidden_mkdtemp)

    # Stub commander capability check and provider factory to capture the live plan.
    from keeper_manifest.cli import plan_context
    from keeper_manifest.providers import commander_version

    fake_provider = _CapturingProvider(captured)
    monkeypatch.setattr(
        plan_context,
        "_make_provider",
        lambda *_a, **_kw: fake_provider,
    )
    monkeypatch.setattr(
        commander_version,
        "build_commander_capability_profile",
        lambda **_kw: type(
            "_Profile",
            (),
            {
                "evaluate_family": lambda self, *_a, **_kw: type(
                    "_Decision", (), {"supported": True, "reason": "", "next_action": ""}
                )()
            },
        )(),
    )

    ctx = click.Context(
        click.Command("apply"),
        obj={"provider": "commander", "renderer": _Renderer(), "folder_uid": "FOLDER1"},
    )
    monkeypatch.setattr(click, "confirm", lambda *a, **kw: True)
    options = ApplyOptions(auto_approve=False, dry_run=False)
    with pytest.raises(SystemExit) as exc:
        run_apply_command_body(cli, ctx, manifest, options)

    assert exc.value.code == cli.EXIT_OK
    assert not list(tmp_path.glob(".km-resolved-*"))
    assert not [
        c
        for c in mkstemp_calls
        if str(c.get("prefix", "")).startswith("resolved-")
        or ".km-resolved-" in str(c.get("dir", ""))
    ]

    # Verify RunJournal hashed the PRE-resolution manifest bytes and holds no secret.
    journal_path = Path(f"{manifest}.keeper-manifest-journal")
    assert journal_path.is_file()
    journal_text = journal_path.read_text(encoding="utf-8")
    assert secret not in journal_text
    for entry in tmp_path.rglob("*"):
        if entry.is_file():
            assert secret not in entry.read_text(encoding="utf-8", errors="ignore")
    journal_data = json.loads(journal_text)
    assert journal_data["source"]["digest"] == pre_res_digest

    # Verify resolved credential value was delivered to apply_plan.
    assert len(captured) == 1
    dry_run, applied_plan = captured[0]
    assert dry_run is False
    changes = list(applied_plan.changes if applied_plan.changes is not None else applied_plan.steps)
    assert len(changes) == 1
    fields = changes[0].after["fields"]
    assert fields[0]["value"] == [secret]


def test_live_apply_envelope_keeps_resolved_secret_in_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "EnvelopeSecret&*🔑:on"  # pragma: allowlist secret
    monkeypatch.setenv("KM_INMEM_ENV_SECRET", secret)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    cfg = tmp_path / "vault-config.json"
    cfg.write_text("{}", encoding="utf-8")
    msp_cfg = tmp_path / "msp-config.json"
    msp_cfg.write_text("{}", encoding="utf-8")
    envelope_doc = {
        "schema": "keeper-manifest-apply-envelope.v1",
        "name": "inmem-envelope",
        "contexts": [
            {
                "name": "msp",
                "manifest": {
                    "schema": "msp-environment.v1",
                    "name": "inmem-msp",
                    "manager": "keeper-manifest-example",
                    "managed_companies": [],
                },
            },
            {
                "name": "vault",
                "manifest": {
                    "schema": "keeper-vault.v1",
                    "records": [
                        {
                            "uid_ref": "env.login",
                            "type": "login",
                            "title": "Env Login",
                            "fields": [
                                {
                                    "type": "password",
                                    "value_env_ref": "KM_INMEM_ENV_SECRET",
                                }
                            ],
                        }
                    ],
                },
            },
        ],
    }
    envelope = tmp_path / "envelope.yaml"
    envelope.write_text(yaml.safe_dump(envelope_doc, sort_keys=False), encoding="utf-8")
    pre_res_digest = hashlib.sha256(envelope.read_bytes()).hexdigest()

    cli = importlib.import_module("keeper_manifest.cli.main")
    captured: list[tuple[bool, Any]] = []
    real_mkdtemp = tempfile.mkdtemp
    real_mkstemp = tempfile.mkstemp
    mkstemp_calls: list[dict[str, Any]] = []

    def spy_mkstemp(*args: Any, **kwargs: Any) -> tuple[int, str]:
        mkstemp_calls.append(dict(kwargs))
        return real_mkstemp(*args, **kwargs)

    def forbidden_mkdtemp(*args: Any, **kwargs: Any) -> str:
        prefix = str(kwargs.get("prefix") or (args[1] if len(args) > 1 else ""))
        if prefix.startswith(".km-resolved-"):
            raise AssertionError("plaintext .km-resolved-* tempdir must never be created")
        return real_mkdtemp(*args, **kwargs)

    monkeypatch.setattr(tempfile, "mkstemp", spy_mkstemp)
    monkeypatch.setattr(tempfile, "mkdtemp", forbidden_mkdtemp)

    from keeper_manifest.cli import plan_context
    from keeper_manifest.cli.apply_envelope import ContextOverride
    from keeper_manifest.providers import commander_version

    fake_provider = _CapturingProvider(captured)
    monkeypatch.setattr(plan_context, "_make_provider", lambda *_a, **_kw: fake_provider)
    monkeypatch.setattr(
        commander_version,
        "build_commander_capability_profile",
        lambda **_kw: type(
            "_Profile",
            (),
            {
                "evaluate_family": lambda self, *_a, **_kw: type(
                    "_Decision", (), {"supported": True, "reason": "", "next_action": ""}
                )()
            },
        )(),
    )

    ctx = click.Context(
        click.Command("apply"),
        obj={
            "provider": "commander",
            "renderer": _Renderer(),
            "folder_uid": "FOLDER1",
            "_apply_envelope_context_overrides": {
                "msp": ContextOverride(config_path=msp_cfg),
                "vault": ContextOverride(config_path=cfg),
            },
        },
    )
    options = ApplyOptions(
        auto_approve=True,
        dry_run=False,
        context_overrides={
            "msp": ContextOverride(config_path=msp_cfg),
            "vault": ContextOverride(config_path=cfg),
        },
    )
    with pytest.raises(SystemExit) as exc:
        run_apply_command_body(cli, ctx, envelope, options)

    assert exc.value.code == cli.EXIT_OK
    assert not list(tmp_path.glob(".km-resolved-*"))
    assert not [
        c
        for c in mkstemp_calls
        if str(c.get("prefix", "")).startswith("resolved-")
        or ".km-resolved-" in str(c.get("dir", ""))
    ]

    # Verify RunJournal hashed pre-resolution bytes and contains no secret.
    journal_path = Path(f"{envelope}.keeper-manifest-journal")
    journal_text = journal_path.read_text(encoding="utf-8")
    assert secret not in journal_text
    assert json.loads(journal_text)["source"]["digest"] == pre_res_digest

    # Verify no secret leaked into any remaining temp files under tmp_path.
    for entry in tmp_path.rglob("*"):
        if entry.is_file():
            assert secret not in entry.read_text(encoding="utf-8", errors="ignore")

    # Verify apply_plan received resolved secret from the second (fresh-plan) loop.
    assert len(captured) == 1
    dry_run, applied_plan = captured[0]
    assert dry_run is False
    changes = list(applied_plan.changes if applied_plan.changes is not None else applied_plan.steps)
    assert len(changes) == 1
    assert changes[0].after["fields"][0]["value"] == [secret]


def test_in_memory_manifest_registry_scoped_to_operation(tmp_path: Path) -> None:
    target = tmp_path / "m.yaml"
    with pytest.raises(RuntimeError, match="manifest_input_operation"):
        register_in_memory_manifest(target, {"schema": "keeper-vault.v1", "records": []})

    with manifest_input_operation():
        doc = {"schema": "keeper-vault.v1", "records": [{"uid_ref": "r1"}]}
        register_in_memory_manifest(target, doc)
        doc["records"].append({"uid_ref": "mutated"})
        retrieved = get_in_memory_manifest(target)
        assert retrieved == {"schema": "keeper-vault.v1", "records": [{"uid_ref": "r1"}]}

    assert get_in_memory_manifest(target) is None
