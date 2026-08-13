"""Mock-level tests for the ``keeper-email.v1`` outbound email quick win.

Covers typed-model validation, desired-vs-live diff, the Commander create-kwarg
mapping (``email-config create``), the apply helper against fake command
objects, and the MockProvider offline simulation. No live tenant required.
"""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.email_diff import compute_email_diff
from keeper_manifest.core.errors import CapabilityError, SchemaError
from keeper_manifest.core.models_email import (
    EMAIL_FAMILY,
    load_email_manifest,
)
from keeper_manifest.providers._commander.email_config import (
    apply_email_config_changes,
    build_create_kwargs,
)
from keeper_manifest.providers._commander_handlers.email_config import EmailConfigHandler
from keeper_manifest.providers.mock import MockProvider


def _smtp_doc() -> dict[str, Any]:
    return {
        "schema": EMAIL_FAMILY,
        "name": "acme-email",
        "configs": [
            {
                "uid_ref": "email.smtp-primary",
                "name": "Acme SMTP",
                "provider": "smtp",
                "from_address": "noreply@acme.example.com",
                "smtp_host": "smtp.acme.example.com",
                "smtp_port": 587,
                "smtp_username": "mailer",
                "smtp_use_tls": True,
                "secret_ref": "keeper-vault:records:SMTP_PASSWORD_UID",
            }
        ],
    }


def test_model_loads_smtp_config() -> None:
    manifest = load_email_manifest(_smtp_doc())
    assert manifest.email_schema == EMAIL_FAMILY
    assert manifest.configs[0].provider == "smtp"
    assert manifest.configs[0].smtp_port == 587
    assert manifest.iter_uid_refs() == [("email.smtp-primary", "email_config")]


def test_model_rejects_wrong_schema() -> None:
    doc = _smtp_doc()
    doc["schema"] = "keeper-vault.v1"
    with pytest.raises(SchemaError):
        load_email_manifest(doc)


def test_model_requires_smtp_host_for_smtp_provider() -> None:
    doc = _smtp_doc()
    del doc["configs"][0]["smtp_host"]
    with pytest.raises(SchemaError):
        load_email_manifest(doc)


def test_model_rejects_duplicate_names() -> None:
    doc = _smtp_doc()
    dup = dict(doc["configs"][0])
    dup["uid_ref"] = "email.smtp-dup"
    doc["configs"].append(dup)
    with pytest.raises(SchemaError):
        load_email_manifest(doc)


def test_diff_create_on_empty_tenant() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(manifest, None)
    assert len(changes) == 1
    assert changes[0].kind is ChangeKind.CREATE
    assert changes[0].title == "Acme SMTP"


def test_diff_noop_when_live_matches() -> None:
    manifest = load_email_manifest(_smtp_doc())
    desired = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    changes = compute_email_diff(manifest, {"Acme SMTP": desired})
    assert [c.kind for c in changes] == [ChangeKind.NOOP]


def test_diff_update_when_field_drifts() -> None:
    manifest = load_email_manifest(_smtp_doc())
    live = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    live["smtp_port"] = 2525
    changes = compute_email_diff(manifest, {"Acme SMTP": live})
    assert changes[0].kind is ChangeKind.UPDATE
    assert changes[0].after["smtp_port"] == 587


def test_diff_skip_unmanaged_live_by_default() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(manifest, {"Stale Config": {"name": "Stale Config"}})
    kinds = {c.title: c.kind for c in changes}
    assert kinds["Acme SMTP"] is ChangeKind.CREATE
    assert kinds["Stale Config"] is ChangeKind.SKIP


def test_diff_delete_unmanaged_when_allowed() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(
        manifest, {"Stale Config": {"name": "Stale Config"}}, allow_delete=True
    )
    kinds = {c.title: c.kind for c in changes}
    assert kinds["Stale Config"] is ChangeKind.DELETE


def test_build_create_kwargs_dry_run_redacts_secret() -> None:
    manifest = load_email_manifest(_smtp_doc())
    payload = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    kwargs = build_create_kwargs(payload, resolve_secret=None, dry_run=True)
    assert kwargs["smtp_password"] == "***secret_ref***"
    assert kwargs["smtp_host"] == "smtp.acme.example.com"
    assert kwargs["provider"] == "smtp"


def test_build_create_kwargs_resolves_secret() -> None:
    manifest = load_email_manifest(_smtp_doc())
    payload = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    kwargs = build_create_kwargs(
        payload,
        resolve_secret=lambda ref: "resolved-" + ref.rsplit(":", 1)[-1],
        dry_run=False,
    )
    assert kwargs["smtp_password"] == "resolved-SMTP_PASSWORD_UID"


def test_build_create_kwargs_requires_resolver_outside_dry_run() -> None:
    manifest = load_email_manifest(_smtp_doc())
    payload = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    with pytest.raises(CapabilityError):
        build_create_kwargs(payload, resolve_secret=None, dry_run=False)


class _FakeCommand:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def execute(self, params: Any, **kwargs: Any) -> str:
        self.calls.append(kwargs)
        return "ok"


def test_apply_create_calls_create_command() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(manifest, None)
    create, delete = _FakeCommand(), _FakeCommand()
    outcomes = apply_email_config_changes(
        params=object(),
        changes=changes,
        create_command=create,
        delete_command=delete,
        resolve_secret=lambda ref: "secret",
        dry_run=False,
    )
    assert outcomes[0].action == "create"
    assert len(create.calls) == 1
    assert create.calls[0]["name"] == "Acme SMTP"
    assert create.calls[0]["smtp_password"] == "secret"
    assert delete.calls == []


def test_apply_update_is_delete_then_create() -> None:
    manifest = load_email_manifest(_smtp_doc())
    live = manifest.configs[0].model_dump(mode="python", exclude_none=True, by_alias=True)
    live["smtp_port"] = 25
    changes = compute_email_diff(manifest, {"Acme SMTP": live})
    create, delete = _FakeCommand(), _FakeCommand()
    outcomes = apply_email_config_changes(
        params=object(),
        changes=changes,
        create_command=create,
        delete_command=delete,
        resolve_secret=lambda ref: "secret",
        dry_run=False,
    )
    assert outcomes[0].action == "update"
    assert delete.calls[0]["name"] == "Acme SMTP"
    assert create.calls[0]["name"] == "Acme SMTP"


def test_apply_dry_run_does_not_call_commands() -> None:
    manifest = load_email_manifest(_smtp_doc())
    changes = compute_email_diff(manifest, None)
    create, delete = _FakeCommand(), _FakeCommand()
    outcomes = apply_email_config_changes(
        params=object(),
        changes=changes,
        create_command=create,
        delete_command=delete,
        dry_run=True,
    )
    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].details["commander_create_kwargs"]["smtp_password"] == "***secret_ref***"
    assert create.calls == []
    assert delete.calls == []


def test_mock_provider_apply_email_config_plan() -> None:
    manifest = load_email_manifest(_smtp_doc())
    provider = MockProvider()
    outcomes = provider.apply_email_config_plan(manifest, None, dry_run=False)
    assert [o.action for o in outcomes] == ["create"]
    assert outcomes[0].keeper_uid  # stable uid minted offline


def test_mock_provider_apply_email_config_plan_dry_run() -> None:
    manifest = load_email_manifest(_smtp_doc())
    provider = MockProvider()
    outcomes = provider.apply_email_config_plan(manifest, None, dry_run=True)
    assert outcomes[0].details["dry_run"] is True
    assert outcomes[0].keeper_uid == ""


def test_email_config_handler_discovers_and_normalises_rows() -> None:
    handler = EmailConfigHandler(
        run_cmd=lambda _args: (
            '{"configs":[{"name":"Primary","provider":"smtp","fromAddress":"noreply@example.com"}]}'
        ),
        get_keeper_params=object,
    )

    assert handler.discover_email_configs(object()) == {
        "Primary": {
            "name": "Primary",
            "provider": "smtp",
            "from_address": "noreply@example.com",
            "from_name": None,
            "folder": None,
            "smtp_host": None,
            "smtp_port": None,
            "smtp_username": None,
            "smtp_use_tls": None,
            "smtp_use_ssl": None,
            "aws_region": None,
            "aws_access_key": None,
            "oauth_client_id": None,
            "oauth_tenant_id": None,
        }
    }


def test_email_config_handler_resolves_secret_ref_from_vault_record() -> None:
    calls: list[list[str]] = []

    def run_cmd(args: list[str]) -> str:
        calls.append(args)
        return '{"password":"smtp-secret"}'

    handler = EmailConfigHandler(run_cmd=run_cmd, get_keeper_params=object)

    assert handler.resolve_email_secret_ref("keeper-vault:records:REC_UID") == "smtp-secret"
    assert calls == [["get", "REC_UID", "--format", "json"]]
