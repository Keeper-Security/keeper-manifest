"""Operator-side project folder auto-discovery and auto-create.

Closes the empty-state bootstrap gap surfaced when applying
``keeper-vault.v1`` / ``keeper-pam-environment.v1`` /
``keeper-ai-token-broker.v1`` / ``keeper-workflow.v1`` to a fresh MC
that has no operator-side staging folder yet. Instead of hard-erroring
when neither ``--folder-uid`` nor ``KEEPER_DECLARATIVE_FOLDER`` is set,
the provider now looks up a configurable folder by name (default
``keeper-manifest``) at vault root, uses its UID if present, and
auto-creates it (with a WARN log advising operators to pin the UID via
env var) when missing.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider_no_env(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", raising=False)
    return CommanderCliProvider()


def test_uses_explicit_env_var_uid_no_commander_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """KEEPER_DECLARATIVE_FOLDER set → returns it, no Commander I/O."""
    monkeypatch.setenv("KEEPER_DECLARATIVE_FOLDER", "ENVUID")
    monkeypatch.delenv("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", raising=False)

    def fail_run(self: Any, args: list[str]) -> str:
        pytest.fail(f"unexpected _run_cmd: {args}")

    def fail_resolve(self: Any, path: str) -> str:
        pytest.fail(f"unexpected _resolve_folder_uid_by_path: {path}")

    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fail_run)
    monkeypatch.setattr(
        CommanderCliProvider, "_resolve_folder_uid_by_path", fail_resolve
    )

    provider = CommanderCliProvider()
    uid = provider._ensure_operator_project_folder()

    assert uid == "ENVUID"
    assert provider._folder_uid == "ENVUID"


def test_discovers_existing_folder_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """Env unset, named folder already at vault root → returns its UID, no mkdir."""
    provider = _provider_no_env(monkeypatch)

    resolve_calls: list[str] = []
    run_calls: list[list[str]] = []

    def fake_resolve(self: Any, path: str) -> str:
        resolve_calls.append(path)
        return "EXISTUID"

    def fake_run(self: Any, args: list[str]) -> str:
        run_calls.append(args)
        return ""

    monkeypatch.setattr(
        CommanderCliProvider, "_resolve_folder_uid_by_path", fake_resolve
    )
    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)

    uid = provider._ensure_operator_project_folder()

    assert uid == "EXISTUID"
    assert provider._folder_uid == "EXISTUID"
    # Resolved by the default name; no mkdir was issued
    assert resolve_calls == ["keeper-manifest"]
    assert all(args[:1] != ["mkdir"] for args in run_calls)


def test_auto_creates_missing_folder_emits_warn_log(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Env unset, folder absent → mkdir at root, returns new UID, WARN logged."""
    provider = _provider_no_env(monkeypatch)

    resolve_attempts: list[str] = []

    def fake_resolve(self: Any, path: str) -> str:
        resolve_attempts.append(path)
        # First call: folder doesn't exist yet. Second call (post-mkdir): returns
        # the freshly-created UID.
        if len(resolve_attempts) == 1:
            raise CapabilityError(
                reason=f"could not resolve folder path {path!r}",
                next_action="inspect the Commander folder tree and retry",
            )
        return "NEWUID"

    run_calls: list[list[str]] = []

    def fake_run(self: Any, args: list[str]) -> str:
        run_calls.append(args)
        return ""

    monkeypatch.setattr(
        CommanderCliProvider, "_resolve_folder_uid_by_path", fake_resolve
    )
    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)

    with caplog.at_level(logging.WARNING, logger="keeper_manifest"):
        uid = provider._ensure_operator_project_folder()

    assert uid == "NEWUID"
    assert provider._folder_uid == "NEWUID"
    assert ["mkdir", "-uf", "keeper-manifest"] in run_calls
    # Resolved twice: probe (raises) + post-create (returns)
    assert resolve_attempts == ["keeper-manifest", "keeper-manifest"]

    warn_messages = [
        record.getMessage()
        for record in caplog.records
        if record.levelno == logging.WARNING
    ]
    matching = [
        msg
        for msg in warn_messages
        if "auto-created operator project folder" in msg
        and "keeper-manifest" in msg
        and "NEWUID" in msg
        and "KEEPER_DECLARATIVE_FOLDER=NEWUID" in msg
    ]
    assert matching, (
        "expected WARN log advising operator to pin "
        f"KEEPER_DECLARATIVE_FOLDER, got: {warn_messages!r}"
    )


def test_custom_folder_name_via_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    """KEEPER_MANIFEST_PROJECT_FOLDER_NAME overrides the default name."""
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", "msplab-staging")

    provider = CommanderCliProvider()

    resolve_calls: list[str] = []

    def fake_resolve(self: Any, path: str) -> str:
        resolve_calls.append(path)
        return "CUSTOMUID"

    monkeypatch.setattr(
        CommanderCliProvider, "_resolve_folder_uid_by_path", fake_resolve
    )
    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", lambda self, args: "")

    uid = provider._ensure_operator_project_folder()

    assert uid == "CUSTOMUID"
    assert resolve_calls == ["msplab-staging"]


def test_discover_auto_resolves_when_folder_uid_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End-to-end: discover() no longer raises on fresh empty MC.

    discover() previously raised "CommanderCliProvider has no folder_uid"
    when both the env var and any project-scaffold folder were absent.
    With auto-discovery hooked into _discover_folder_uids, discover() now
    transparently provisions the operator project folder and proceeds with
    an empty record listing.
    """
    provider = _provider_no_env(monkeypatch)
    provider._manifest_source = {
        "kind": "keeper-vault.v1",
        "name": "craig-review",
        "records": [],
    }

    def fake_resolve(self: Any, path: str) -> str:
        return "AUTOUID"

    def fake_run(self: Any, args: list[str]) -> str:
        if args[:2] == ["ls", "AUTOUID"]:
            return "[]"
        return ""

    monkeypatch.setattr(
        CommanderCliProvider, "_resolve_folder_uid_by_path", fake_resolve
    )
    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)
    # Avoid hitting the legacy PAM Environments scaffold lookup
    monkeypatch.setattr(
        CommanderCliProvider,
        "_maybe_resolve_project_resources_folder",
        lambda self, project_name: None,
    )

    records = provider.discover()
    assert records == []
    assert provider._folder_uid == "AUTOUID"
