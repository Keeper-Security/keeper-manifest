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

from types import SimpleNamespace
from typing import Any

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.providers._commander_handlers import _vault_folders
from keeper_manifest.providers._commander_handlers._vault_folders import (
    FolderNameAmbiguousError,
    FolderNotOwnedError,
)
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _stub_session_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Treat any resolved folder as an owned user folder (no Commander session here)."""
    mixin = _vault_folders._VaultFoldersMixin
    monkeypatch.setattr(mixin, "_operator_folder_is_shared_in", lambda self, uid: False)
    monkeypatch.setattr(mixin, "_log_folder_choice", lambda self, uid, source: None)


def _provider_no_env(monkeypatch: pytest.MonkeyPatch) -> CommanderCliProvider:
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    monkeypatch.delenv("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", raising=False)
    _stub_session_checks(monkeypatch)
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
    monkeypatch.setattr(CommanderCliProvider, "_resolve_folder_uid_by_path", fail_resolve)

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

    monkeypatch.setattr(CommanderCliProvider, "_resolve_folder_uid_by_path", fake_resolve)
    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)

    uid = provider._ensure_operator_project_folder()

    assert uid == "EXISTUID"
    assert provider._folder_uid == "EXISTUID"
    # Resolved by the default name; no mkdir was issued
    assert resolve_calls == ["keeper-manifest"]
    assert all(args[:1] != ["mkdir"] for args in run_calls)


def test_plan_never_creates_folder_when_name_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Non-live lookup with no match returns None and issues no mkdir."""
    provider = _provider_no_env(monkeypatch)

    def fake_resolve(self: Any, path: str) -> str:
        raise _vault_folders.FolderNotFoundError(reason=f"no folder {path!r}")

    run_calls: list[list[str]] = []

    def fake_run(self: Any, args: list[str]) -> str:
        run_calls.append(args)
        return ""

    monkeypatch.setattr(CommanderCliProvider, "_resolve_folder_uid_by_path", fake_resolve)
    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)

    assert provider._ensure_operator_project_folder() is None
    assert provider._folder_uid is None
    assert run_calls == []


def test_live_apply_refuses_name_lookup_without_pin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A live apply with no pinned UID must not resolve or create a folder by name."""
    provider = _provider_no_env(monkeypatch)

    def fail_resolve(self: Any, path: str) -> str:
        pytest.fail(f"live apply must not look up a folder by name: {path}")

    run_calls: list[list[str]] = []

    def fake_run(self: Any, args: list[str]) -> str:
        run_calls.append(args)
        return ""

    monkeypatch.setattr(CommanderCliProvider, "_resolve_folder_uid_by_path", fail_resolve)
    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", fake_run)

    with pytest.raises(CapabilityError, match="refuses to choose a working folder by name"):
        provider._ensure_operator_project_folder(live=True)
    assert run_calls == []


def test_ensure_propagates_ambiguous_and_shared_refusals(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Ambiguity and shared-folder refusals must not fall through to any fallback."""
    provider = _provider_no_env(monkeypatch)

    def ambiguous(self: Any, path: str) -> str:
        raise FolderNameAmbiguousError(reason="2 folders named 'keeper-manifest'")

    monkeypatch.setattr(CommanderCliProvider, "_resolve_folder_uid_by_path", ambiguous)
    with pytest.raises(FolderNameAmbiguousError):
        provider._ensure_operator_project_folder()
    assert provider._folder_uid is None

    def shared(self: Any, path: str) -> str:
        raise FolderNotOwnedError(reason="shared folder")

    monkeypatch.setattr(CommanderCliProvider, "_resolve_folder_uid_by_path", shared)
    with pytest.raises(FolderNotOwnedError):
        provider._ensure_operator_project_folder()
    assert provider._folder_uid is None


class _FakeFolderHandler(_vault_folders._VaultFoldersMixin):
    """Drives the real folder mixin against a fake Commander session."""

    def __init__(self, params: Any) -> None:
        self._params = params

    def _get_keeper_params(self) -> Any:
        return self._params

    def _with_keeper_session_refresh(self, fn: Any) -> Any:
        return fn()


def _run_resolver(monkeypatch: pytest.MonkeyPatch, matches: list[str], shared: set[str]) -> str:
    from keepercommander.subfolder import BaseFolderNode, SharedFolderNode, UserFolderNode

    folder_cache: dict[str, Any] = {}
    for uid in matches:
        node = SharedFolderNode() if uid in shared else UserFolderNode()
        node.uid = uid
        folder_cache[uid] = node
    params = SimpleNamespace(
        user="op@example.com",
        folder_cache=folder_cache,
        shared_folder_cache={u: {"owner_account_uid": "OTHER"} for u in shared},
    )
    subfolder = SimpleNamespace(
        get_folder_uids=lambda _params, _path: set(matches),
        BaseFolderNode=BaseFolderNode,
    )
    monkeypatch.setattr(_vault_folders, "keeper_subfolder_module", lambda: subfolder)
    import keeper_manifest.providers._commander_pace as pace

    monkeypatch.setattr(pace, "sync_down_coalesced", lambda _params: None)
    return _FakeFolderHandler(params).resolve_folder_uid_by_path("keeper-manifest")


def test_resolver_returns_single_owned_user_folder(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _run_resolver(monkeypatch, matches=["OWNEDUID"], shared=set()) == "OWNEDUID"


def test_resolver_refuses_multiple_matches(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(FolderNameAmbiguousError, match="refusing to choose"):
        _run_resolver(monkeypatch, matches=["-ATTACKERUID", "VICTIMUID"], shared=set())


def test_resolver_refuses_shared_folder_match(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(FolderNotOwnedError, match="shared folder"):
        _run_resolver(monkeypatch, matches=["SHAREDUID"], shared={"SHAREDUID"})


def test_classifier_refuses_unowned_record_even_with_valid_marker() -> None:
    """Forged or valid marker: a record the user does not own is never adopted or updated."""
    from keeper_manifest.core._diff_classify import _classify_desired
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.metadata import encode_marker

    marker = encode_marker(
        uid_ref="rec.km-squat",
        manifest="my-first-manifest",
        resource_type="login",
        last_applied_at="2026-12-19T00:00:00Z",
    )

    def classify(owned: bool | None) -> Any:
        live = LiveRecord(
            keeper_uid="REC1",
            title="KM Squat",
            resource_type="login",
            payload={},
            marker=marker,
            owned=owned,
        )
        return _classify_desired(
            uid_ref="rec.km-squat",
            resource_type="login",
            title="KM Squat",
            payload={"login": "x"},
            live=live,
            by_title={},
            adopt=False,
            manifest_name="my-first-manifest",
        )

    assert classify(False).kind is ChangeKind.CONFLICT
    assert "not owned" in classify(False).reason
    assert classify(True).kind is not ChangeKind.CONFLICT


def test_custom_folder_name_via_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    """KEEPER_MANIFEST_PROJECT_FOLDER_NAME overrides the default name."""
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_PROJECT_FOLDER_NAME", "msplab-staging")
    _stub_session_checks(monkeypatch)

    provider = CommanderCliProvider()

    resolve_calls: list[str] = []

    def fake_resolve(self: Any, path: str) -> str:
        resolve_calls.append(path)
        return "CUSTOMUID"

    monkeypatch.setattr(CommanderCliProvider, "_resolve_folder_uid_by_path", fake_resolve)
    monkeypatch.setattr(CommanderCliProvider, "_run_cmd", lambda self, args: "")

    uid = provider._ensure_operator_project_folder()

    assert uid == "CUSTOMUID"
    assert resolve_calls == ["msplab-staging"]


def test_discover_never_creates_operator_folder_when_folder_uid_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Read-only discovery must not provision a folder, even on a fresh MC."""
    provider = _provider_no_env(monkeypatch)
    provider._manifest_source = {
        "kind": "keeper-vault.v1",
        "name": "review-lab",
        "records": [],
    }

    def forbid_create(self: Any) -> str:
        pytest.fail("discover() must not call _ensure_operator_project_folder")

    monkeypatch.setattr(CommanderCliProvider, "_ensure_operator_project_folder", forbid_create)
    # Avoid hitting the legacy PAM Environments scaffold lookup
    monkeypatch.setattr(
        CommanderCliProvider,
        "_maybe_resolve_project_resources_folder",
        lambda self, project_name: None,
    )

    with pytest.raises(CapabilityError, match="no folder_uid"):
        provider.discover()
    assert provider._folder_uid is None


def test_resolver_allow_shared_permits_shared_folder_only_when_requested(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.subfolder import BaseFolderNode, SharedFolderNode

    node = SharedFolderNode()
    node.uid = "SHAREDUID"
    params = SimpleNamespace(
        user="op@example.com",
        folder_cache={"SHAREDUID": node},
        shared_folder_cache={"SHAREDUID": {"owner_account_uid": "OTHER"}},
    )
    subfolder = SimpleNamespace(
        get_folder_uids=lambda _params, _path: {"SHAREDUID"},
        BaseFolderNode=BaseFolderNode,
    )
    monkeypatch.setattr(_vault_folders, "keeper_subfolder_module", lambda: subfolder)
    import keeper_manifest.providers._commander_pace as pace

    monkeypatch.setattr(pace, "sync_down_coalesced", lambda _params: None)
    handler = _FakeFolderHandler(params)
    with pytest.raises(FolderNotOwnedError):
        handler.resolve_folder_uid_by_path("MyShared")
    assert handler.resolve_folder_uid_by_path("MyShared", allow_shared=True) == "SHAREDUID"


def test_classifier_rejects_malformed_marker_and_skips_unowned_collision() -> None:
    from keeper_manifest.core._diff_classify import (
        _classify_desired,
        _raise_live_record_collisions,
    )
    from keeper_manifest.core.diff import ChangeKind
    from keeper_manifest.core.metadata import encode_marker

    malformed = LiveRecord(
        keeper_uid="REC_MALFORMED",
        title="Manual",
        resource_type="login",
        payload={},
        marker={"note": "manual"},
        owned=True,
    )
    res = _classify_desired(
        uid_ref="rec.manual",
        resource_type="login",
        title="Manual",
        payload={"login": "x"},
        live=malformed,
        by_title={},
        adopt=False,
        manifest_name="m1",
    )
    assert res.kind is ChangeKind.CONFLICT
    assert "missing manager" in res.reason

    owned_m1 = LiveRecord(
        keeper_uid="R1",
        title="T1",
        resource_type="login",
        payload={},
        marker=encode_marker(uid_ref="shared-ref", manifest="m1", resource_type="login"),
        owned=True,
    )
    unowned_forged = LiveRecord(
        keeper_uid="R2",
        title="T2",
        resource_type="login",
        payload={},
        marker=encode_marker(uid_ref="shared-ref", manifest="m1", resource_type="login"),
        owned=False,
    )
    owned_m2 = LiveRecord(
        keeper_uid="R3",
        title="T3",
        resource_type="login",
        payload={},
        marker=encode_marker(uid_ref="shared-ref", manifest="m2", resource_type="login"),
        owned=True,
    )
    # Neither an unowned forged marker nor another manifest's marker should collide.
    _raise_live_record_collisions([owned_m1, unowned_forged, owned_m2])


def test_delete_folder_rejects_nsf_records_and_uses_resolved_uid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.subfolder import BaseFolderNode, UserFolderNode

    node = UserFolderNode()
    node.uid = "REAL_UID"
    node.subfolders = []
    params = SimpleNamespace(
        user="op@example.com",
        folder_cache={"REAL_UID": node},
        shared_folder_cache={},
        subfolder_record_cache={"REAL_UID": []},
        nested_share_folder_records={"REAL_UID": ["NSF_REC"]},
    )
    subfolder = SimpleNamespace(
        get_folder_uids=lambda _params, _path: {"REAL_UID"},
        BaseFolderNode=BaseFolderNode,
    )
    monkeypatch.setattr(_vault_folders, "keeper_subfolder_module", lambda: subfolder)
    handler = _FakeFolderHandler(params)
    with pytest.raises(CapabilityError, match="non-empty"):
        handler.delete_folder(path_or_uid="glob*name")

    params.nested_share_folder_records = {}
    calls: list[list[str]] = []
    monkeypatch.setattr(
        _vault_folders,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=lambda _params: None),
    )

    def _remove_and_sync(args: list[str]) -> str:
        calls.append(args)
        params.folder_cache.pop("REAL_UID", None)
        return ""

    handler._run_cmd = _remove_and_sync
    handler.delete_folder(path_or_uid="glob*name")
    assert calls == [["rmdir", "-f", "REAL_UID"]]

    # A silent no-op rmdir that leaves the target UID in folder_cache fails closed.
    params.folder_cache["REAL_UID"] = node
    handler._run_cmd = lambda args: calls.append(args) or ""
    with pytest.raises(CapabilityError, match="post-write readback verification failed"):
        handler.delete_folder(path_or_uid="glob*name")


def test_delete_folder_shared_folder_fails_closed_when_ownership_unverified(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keepercommander.subfolder import BaseFolderNode, SharedFolderNode

    from keeper_manifest.providers import _commander_cli_helpers

    sf_node = SharedFolderNode()
    sf_node.uid = "SF_UID_1"
    sf_node.subfolders = []
    params = SimpleNamespace(
        user="op@example.com",
        account_uid_bytes=b"my-acct-uid",
        folder_cache={"SF_UID_1": sf_node},
        shared_folder_cache={"SF_UID_1": {"shared_folder_uid": "SF_UID_1"}},
        subfolder_record_cache={"SF_UID_1": []},
        nested_share_folder_records={},
    )
    subfolder = SimpleNamespace(
        get_folder_uids=lambda _params, _path: {"SF_UID_1"},
        BaseFolderNode=BaseFolderNode,
    )
    monkeypatch.setattr(_vault_folders, "keeper_subfolder_module", lambda: subfolder)
    monkeypatch.setattr(
        _commander_cli_helpers,
        "_pam_shared_folder_owner_uids",
        lambda _params: {"SF_UID_1": "other-owner"},
    )
    handler = _FakeFolderHandler(params)
    with pytest.raises(CapabilityError, match="unverified or owned by another account"):
        handler.delete_folder(path_or_uid="SF_UID_1")

    def _boom(_params: Any) -> dict[str, str]:
        raise RuntimeError("sync_down unavailable")

    monkeypatch.setattr(_commander_cli_helpers, "_pam_shared_folder_owner_uids", _boom)
    with pytest.raises(CapabilityError, match="ownership cannot be verified"):
        handler.delete_folder(path_or_uid="SF_UID_1")

    # SharedFolderNode missing from shared_folder_cache must still fail closed.
    params.shared_folder_cache = {}
    with pytest.raises(CapabilityError, match="ownership cannot be verified"):
        handler.delete_folder(path_or_uid="SF_UID_1")
