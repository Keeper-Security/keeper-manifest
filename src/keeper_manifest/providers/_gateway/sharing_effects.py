"""Single typed gateway door for Keeper Vault Sharing mutations and reads.

All optional ``keepercommander`` imports are performed lazily through
:mod:`keeper_manifest.providers._commander_facade`. No generic ``execute``
entrypoint is exposed. Every mutating function validates
:class:`ImmutableStartupScope` and consumes a single-use lease immediately
before issuing the underlying SDK or ``_run_cmd`` effect.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from keeper_manifest.providers._commander_facade import keeper_api_module
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    assert_scope_preserved,
)
from keeper_manifest.providers._write_leases import (
    CreateLease,
    WriteLease,
    consume_create_lease,
    consume_write_lease,
)

RunCmd = Callable[[list[str]], str]

ALLOWED_SHARING_MUTATION_VERBS: frozenset[str] = frozenset(
    {
        "share-record",
        "share-folder",
        "mkdir",
        "rmdir",
        "rndir",
        "rm-sidecar",
        "secrets-manager-share-add",
    }
)


def _assert_sharing_argv_matches_verb(verb: str, argv: list[str]) -> None:
    if not argv or not all(isinstance(part, str) for part in argv):
        raise PermissionError("sharing mutation argv must be a non-empty list of strings")
    if verb in {"share-record", "share-folder", "mkdir", "rmdir", "rndir"}:
        if argv[0] != verb:
            raise PermissionError(
                f"sharing mutation argv head {argv[0]!r} does not match allowlisted verb {verb!r}"
            )
        return
    if verb == "rm-sidecar":
        if argv[0] != "rm":
            raise PermissionError(
                "sharing mutation argv does not match allowlisted verb 'rm-sidecar'"
            )
        return
    if verb == "secrets-manager-share-add":
        if argv[:3] != ["secrets-manager", "share", "add"]:
            raise PermissionError(
                "sharing mutation argv does not match allowlisted verb 'secrets-manager-share-add'"
            )
        return
    raise PermissionError(f"sharing mutation verb {verb!r} is not allowlisted")


# ---------------------------------------------------------------------------
# Typed read helpers
# ---------------------------------------------------------------------------


def sync_sharing_session(params: Any) -> None:
    """Refresh Commander vault state before sharing verification or readback."""
    api = keeper_api_module()
    if hasattr(api, "sync_down"):
        api.sync_down(params)


def read_sharing_object_json(run_cmd: RunCmd, uid: str) -> str:
    """Read-only ``get <uid> --format json`` for sharing discovery/readback."""
    return run_cmd(["get", uid, "--format", "json"])


def read_sharing_tree_json(run_cmd: RunCmd) -> str:
    """Read-only ``tree -v -s -ns --format json --hide-shares-key`` for ACL index."""
    return run_cmd(["tree", "-v", "-s", "-ns", "--format", "json", "--hide-shares-key"])


# ---------------------------------------------------------------------------
# Typed mutating effects (single-use lease + ImmutableStartupScope enforced)
# ---------------------------------------------------------------------------


def create_sharing_folder(
    *,
    params: Any,
    command: Any,
    parsed_kwargs: Mapping[str, Any],
    lease: CreateLease,
    scope: ImmutableStartupScope,
    resource_type: str,
    uid_ref: str,
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
) -> Any:
    """Create a sharing user/shared folder via native ``FolderMakeCommand`` under a CreateLease."""
    assert_scope_preserved(
        scope,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    consume_create_lease(
        lease,
        resource_type=resource_type,
        uid_ref=uid_ref,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
    )
    return command.execute(params, **dict(parsed_kwargs))


def mutate_sharing_folder_native(
    *,
    verb: str,
    params: Any,
    command: Any,
    parsed_kwargs: Mapping[str, Any],
    lease: WriteLease,
    scope: ImmutableStartupScope,
    target_id: str,
    observed_revision: str | int,
    action: str = "update",
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
) -> Any:
    """Execute native ``rndir``, ``share-folder``, or ``rmdir`` command under a WriteLease."""
    if verb not in {"rndir", "share-folder", "rmdir"}:
        raise PermissionError(f"native sharing mutation verb {verb!r} is not allowlisted")
    if action not in {"update", "delete"}:
        raise ValueError(f"unsupported WriteLease action: {action!r}")
    assert_scope_preserved(
        scope,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    consume_write_lease(
        lease,
        target_id=target_id,
        action=action,  # type: ignore[arg-type]
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        observed_revision=observed_revision,
    )
    return command.execute(params, **dict(parsed_kwargs))


def run_typed_sharing_mutation_cmd(
    *,
    verb: str,
    argv: Sequence[str],
    run_cmd: RunCmd,
    lease: WriteLease | CreateLease,
    scope: ImmutableStartupScope,
    target_id: str,
    action: str = "update",
    observed_revision: str | int | None = None,
    resource_type: str | None = None,
    uid_ref: str | None = None,
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
) -> str:
    """Run an allowlisted mutating sharing CLI command after scope check and lease consumption."""
    if verb not in ALLOWED_SHARING_MUTATION_VERBS:
        raise PermissionError(f"sharing mutation verb {verb!r} is not allowlisted")
    cmd_argv = list(argv)
    _assert_sharing_argv_matches_verb(verb, cmd_argv)
    assert_scope_preserved(
        scope,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    if isinstance(lease, CreateLease):
        if not resource_type or not uid_ref:
            raise ValueError("CreateLease sharing mutation requires resource_type and uid_ref")
        consume_create_lease(
            lease,
            resource_type=resource_type,
            uid_ref=uid_ref,
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
        )
    elif isinstance(lease, WriteLease):
        if action not in {"update", "delete"}:
            raise ValueError(f"unsupported WriteLease action: {action!r}")
        if observed_revision is None:
            raise ValueError("WriteLease sharing mutation requires observed_revision")
        consume_write_lease(
            lease,
            target_id=target_id,
            action=action,  # type: ignore[arg-type]
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            observed_revision=observed_revision,
        )
    else:
        raise TypeError("sharing mutation requires a provider-issued WriteLease or CreateLease")
    return run_cmd(cmd_argv)


__all__ = [
    "ALLOWED_SHARING_MUTATION_VERBS",
    "create_sharing_folder",
    "mutate_sharing_folder_native",
    "read_sharing_object_json",
    "read_sharing_tree_json",
    "run_typed_sharing_mutation_cmd",
    "sync_sharing_session",
]
