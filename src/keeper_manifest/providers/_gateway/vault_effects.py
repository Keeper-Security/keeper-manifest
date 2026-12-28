"""Single typed gateway door for Keeper Vault records, folders, and marker mutations.

All optional ``keepercommander`` imports are performed lazily through
:mod:`keeper_manifest.providers._commander_facade`. No generic ``execute``
entrypoint is exposed. Every mutating function validates
:class:`ImmutableStartupScope` and consumes a single-use lease immediately
before issuing the underlying SDK or ``_run_cmd`` effect.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from keeper_manifest.providers._commander_facade import (
    commander_attr,
    commander_module,
    keeper_api_module,
    keeper_record_management_module,
    record_add_command_class,
    record_edit_command_class,
    record_remove_command_class,
)
from keeper_manifest.providers._gateway.leases import (
    BatchWriteLease,
    canonical_intent_digest,
    consume_batch_write_lease,
)
from keeper_manifest.providers._gateway.scope import (
    ImmutableStartupScope,
    _assert_create_folder_path_in_pin,
    assert_scope_preserved,
)
from keeper_manifest.providers._gateway.vault_argv_schema import (
    ALLOWED_VAULT_MUTATION_VERBS,
    VAULT_VERB_SPECS,
)
from keeper_manifest.providers._write_leases import (
    CreateLease,
    WriteLease,
    consume_create_lease,
    consume_write_lease,
)

RunCmd = Callable[[list[str]], str]


def _assert_vault_argv_matches_verb(verb: str, argv: list[str]) -> None:
    spec = VAULT_VERB_SPECS.get(verb)
    if spec is None:
        raise PermissionError(f"vault mutation verb {verb!r} is not allowlisted")
    spec.assert_matches_prefix(argv)


def _extract_strict_uid_from_mapping(
    mapping: Mapping[str, Any],
    *,
    keys: tuple[str, ...],
    label: str,
) -> str:
    """Return the unique non-empty target UID from *mapping*, failing closed otherwise."""
    if not isinstance(mapping, Mapping):
        raise PermissionError(f"{label} must be a mapping")
    found: list[str] = []
    for key in keys:
        if key not in mapping:
            continue
        raw = mapping[key]
        if raw is None:
            continue
        if not isinstance(raw, str) or not raw.strip():
            raise PermissionError(f"{label} contains invalid target UID for {key!r}")
        found.append(raw.strip())
    if not found:
        raise PermissionError(f"{label} is missing an explicit target UID")
    if len(set(found)) > 1:
        raise PermissionError(f"{label} contains ambiguous target UIDs")
    return found[0]


def _extract_record_update_target(
    *,
    record: Any,
    edit_kwargs: Mapping[str, Any] | None,
) -> str:
    """Derive the single native target UID from ``record`` or ``edit_kwargs``."""
    if record is not None:
        found: list[str] = []
        for attr in ("record_uid", "uid"):
            raw = getattr(record, attr, None)
            if raw is None:
                continue
            if not isinstance(raw, str) or not raw.strip():
                raise PermissionError(f"update_vault_record record.{attr} must be a non-empty str")
            found.append(raw.strip())
        if not found:
            raise PermissionError("update_vault_record record is missing record_uid/uid")
        if len(set(found)) > 1:
            raise PermissionError("update_vault_record record contains conflicting record_uid/uid")
        return found[0]
    assert edit_kwargs is not None
    return _extract_strict_uid_from_mapping(
        edit_kwargs,
        keys=("record", "record_uid", "uid"),
        label="update_vault_record edit_kwargs",
    )


def _assert_folder_kwargs_within_scope(
    execute_kwargs: Mapping[str, Any],
    *,
    scope: ImmutableStartupScope,
    target_folder_uid: str | None,
    folder_keys: tuple[str, ...],
    label: str,
) -> None:
    """Ensure any folder identifier inside SDK kwargs stays within declared/startup scope."""
    if not isinstance(execute_kwargs, Mapping):
        raise PermissionError(f"{label} must be a mapping")
    found: list[str] = []
    for key in folder_keys:
        if key not in execute_kwargs:
            continue
        raw = execute_kwargs[key]
        if raw is None:
            continue
        if not isinstance(raw, str) or not raw.strip():
            raise PermissionError(f"{label} contains invalid folder value for {key!r}")
        found.append(raw.strip())
    if len(set(found)) > 1:
        raise PermissionError(f"{label} contains ambiguous folder targets")
    if found:
        kw_folder = found[0]
        if target_folder_uid is not None and kw_folder != target_folder_uid.strip():
            raise PermissionError(
                f"{label} folder target {kw_folder!r} does not match declared target_folder_uid"
            )
        if scope.startup_folder_uid is not None and kw_folder != scope.startup_folder_uid:
            raise PermissionError(f"{label} folder target {kw_folder!r} escapes startup_folder_uid")


def _parse_vault_argv_targets(verb: str, argv: list[str]) -> list[str]:
    """Parse target native UID(s) or creation path from an allowlisted vault CLI ``argv``."""
    spec = VAULT_VERB_SPECS.get(verb)
    if spec is None:
        raise PermissionError(f"vault mutation verb {verb!r} target parsing is unsupported")
    return spec.parse_targets(argv)


# ---------------------------------------------------------------------------
# Typed read helpers (lazy commander imports via _commander_facade)
# ---------------------------------------------------------------------------


def sync_vault_session(params: Any) -> None:
    """Refresh Commander vault state in-process."""
    keeper_api_module().sync_down(params)


def generate_vault_password(*, length: int = 20) -> str:
    """Generate a password via Commander's lazy ``KeeperPasswordGenerator``."""
    generator_cls = commander_attr("keepercommander.generator", "KeeperPasswordGenerator")
    return str(generator_cls(length=length).generate())


def list_vault_folder_json(run_cmd: RunCmd, folder_uid: str) -> str:
    """Read-only ``ls <folder_uid> --format json`` through injected ``run_cmd``."""
    return run_cmd(["ls", folder_uid, "--format", "json"])


def get_vault_object_json(run_cmd: RunCmd, uid: str) -> str:
    """Read-only ``get <uid> --format json`` through injected ``run_cmd``."""
    return run_cmd(["get", uid, "--format", "json"])


def check_vault_folder_exists_cmd(run_cmd: RunCmd, path: str) -> str:
    """Read-only ``ls --format json <path>`` check through injected ``run_cmd``."""
    return run_cmd(["ls", "--format", "json", path])


# ---------------------------------------------------------------------------
# Typed mutating effects (single-use lease + ImmutableStartupScope enforced)
# ---------------------------------------------------------------------------


def create_vault_record(
    *,
    params: Any,
    lease: CreateLease,
    scope: ImmutableStartupScope,
    resource_type: str,
    uid_ref: str,
    execute_kwargs: Mapping[str, Any],
    command_cls: type[Any] | None = None,
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
) -> Any:
    """Create a vault record after verifying scope and consuming a single-use CreateLease."""
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    _assert_folder_kwargs_within_scope(
        execute_kwargs,
        scope=scope,
        target_folder_uid=target_folder_uid,
        folder_keys=("folder", "folder_uid"),
        label="create_vault_record execute_kwargs",
    )
    consume_create_lease(
        lease,
        resource_type=resource_type,
        uid_ref=uid_ref,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
    )
    cls = command_cls if command_cls is not None else record_add_command_class()
    return cls().execute(params, **dict(execute_kwargs))


def update_vault_record(
    *,
    params: Any,
    lease: WriteLease,
    scope: ImmutableStartupScope,
    target_id: str,
    observed_revision: str | int,
    record: Any = None,
    edit_command_cls: type[Any] | None = None,
    edit_kwargs: Mapping[str, Any] | None = None,
    record_management_mod: Any = None,
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
) -> Any:
    """Update a vault record via ``update_record`` or ``RecordEditCommand`` under a WriteLease."""
    if (record is None) == (edit_kwargs is None):
        raise ValueError("update_vault_record requires exactly one of record or edit_kwargs")
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    payload_target = _extract_record_update_target(record=record, edit_kwargs=edit_kwargs)
    if payload_target != target_id.strip():
        raise PermissionError(
            "update_vault_record payload target UID does not match declared target_id"
        )
    consume_write_lease(
        lease,
        target_id=target_id,
        action="update",
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        observed_revision=observed_revision,
    )
    if record is not None:
        rm = (
            record_management_mod
            if record_management_mod is not None
            else keeper_record_management_module()
        )
        return rm.update_record(params, record)
    cls = edit_command_cls if edit_command_cls is not None else record_edit_command_class()
    return cls().execute(params, **dict(edit_kwargs or {}))


def delete_vault_record(
    *,
    params: Any,
    lease: WriteLease,
    scope: ImmutableStartupScope,
    target_id: str,
    observed_revision: str | int,
    remove_command_cls: type[Any] | None = None,
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
) -> Any:
    """Delete a vault record via ``RecordRemoveCommand`` under a single-use WriteLease."""
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    consume_write_lease(
        lease,
        target_id=target_id,
        action="delete",
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        observed_revision=observed_revision,
    )
    cls = remove_command_cls if remove_command_cls is not None else record_remove_command_class()
    return cls().execute(params, record=target_id, force=True)


@dataclass(frozen=True)
class ImmutableMarkerPayload:
    """Immutable serialized ``RecordUpdate`` entry bound directly to a ``BatchWriteLease``."""

    native_uid: str
    serialized_record_update: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.native_uid, str) or not self.native_uid.strip():
            raise ValueError("ImmutableMarkerPayload requires non-empty native_uid")
        if (
            not isinstance(self.serialized_record_update, bytes)
            or not self.serialized_record_update
        ):
            raise ValueError(
                "ImmutableMarkerPayload requires non-empty serialized_record_update bytes"
            )
        object.__setattr__(self, "native_uid", self.native_uid.strip())


def canonical_marker_payload_digest(
    *,
    action: str = "batch_update_markers",
    payload: Sequence[ImmutableMarkerPayload],
    chunk_size: int = 100,
) -> str:
    """Compute canonical SHA-256 digest directly from immutable serialized marker payloads."""
    if isinstance(payload, (str, bytes)):
        raise TypeError("payload must be a sequence of ImmutableMarkerPayload entries")
    items = tuple(payload)
    if not items:
        raise ValueError("canonical_marker_payload_digest requires a non-empty payload")
    if not all(isinstance(item, ImmutableMarkerPayload) for item in items):
        raise TypeError("payload entries must be ImmutableMarkerPayload instances")
    uids = [item.native_uid for item in items]
    if len(set(uids)) != len(uids):
        raise PermissionError("canonical_marker_payload_digest rejects duplicate native UIDs")
    effective_chunk = max(1, int(chunk_size))
    payload_hashes = {
        item.native_uid: hashlib.sha256(item.serialized_record_update).hexdigest() for item in items
    }
    return canonical_intent_digest(
        action=action,
        native_uids=uids,
        intent={"chunk_size": effective_chunk, "payload_sha256": payload_hashes},
    )


def _decode_b64url_uid(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def batch_update_vault_markers(
    *,
    params: Any,
    lease: BatchWriteLease,
    scope: ImmutableStartupScope,
    payload: Sequence[ImmutableMarkerPayload],
    observed_revisions: Mapping[str, str | int],
    intent_digest: str,
    chunk_size: int = 100,
    action: str = "batch_update_markers",
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
    native_uids: Iterable[str] | None = None,
    record_update_cls: type[Any] | None = None,
    get_update_req: Callable[[Any], Any] | None = None,
    communicate_rest: Callable[..., Any] | None = None,
    rs_type: Any = None,
    on_chunk_complete: Callable[[tuple[ImmutableMarkerPayload, ...], Any], None] | None = None,
) -> list[Any]:
    """Execute batched ``vault/records_update`` RPCs from immutable verified payloads.

    The gateway derives target UIDs and the canonical content digest directly from
    *payload* (serialized ``RecordUpdate`` bytes), decodes each protobuf entry to
    confirm its embedded ``record_uid`` matches ``native_uid``, consumes *lease*, and
    constructs/sends every ``vault/records_update`` chunk directly. No opaque
    payload-building callback is accepted.
    """
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    if isinstance(payload, (str, bytes)):
        raise TypeError(
            "batch_update_vault_markers payload must be a sequence of ImmutableMarkerPayload"
        )
    items = tuple(payload)
    if not items:
        raise ValueError("batch_update_vault_markers requires a non-empty payload")
    if not all(isinstance(item, ImmutableMarkerPayload) for item in items):
        raise TypeError("batch_update_vault_markers payload entries must be ImmutableMarkerPayload")
    derived_uids = [item.native_uid for item in items]
    derived_set = set(derived_uids)
    if len(derived_set) != len(derived_uids):
        raise PermissionError("batch_update_vault_markers payload contains duplicate native UIDs")
    if native_uids is not None:
        if isinstance(native_uids, (str, bytes)):
            raise TypeError("batch_update_vault_markers native_uids must be an iterable of strings")
        declared_list = [u.strip() for u in native_uids if isinstance(u, str) and u.strip()]
        if len(set(declared_list)) != len(declared_list) or set(declared_list) != derived_set:
            raise PermissionError(
                "batch_update_vault_markers declared native_uids do not match immutable payload UIDs"
            )

    ru_cls = (
        record_update_cls
        if record_update_cls is not None
        else commander_module("keepercommander.proto.record_pb2").RecordUpdate
    )
    decoded_updates: list[Any] = []
    for item in items:
        try:
            ru = ru_cls.FromString(item.serialized_record_update)
        except Exception as exc:
            raise PermissionError(
                f"batch_update_vault_markers failed to decode RecordUpdate for {item.native_uid!r}"
            ) from exc
        raw_uid = getattr(ru, "record_uid", b"")
        if not isinstance(raw_uid, (bytes, bytearray)) or not raw_uid:
            raise PermissionError(
                f"batch_update_vault_markers RecordUpdate for {item.native_uid!r} lacks record_uid"
            )
        encoded_uid = _decode_b64url_uid(bytes(raw_uid))
        if encoded_uid != item.native_uid:
            raise PermissionError(
                "batch_update_vault_markers serialized RecordUpdate record_uid does not match "
                f"declared native_uid ({encoded_uid!r} != {item.native_uid!r})"
            )
        decoded_updates.append(ru)

    effective_chunk = max(1, int(chunk_size))
    recomputed = canonical_marker_payload_digest(
        action=action,
        payload=items,
        chunk_size=effective_chunk,
    )
    if not isinstance(intent_digest, str) or not hmac.compare_digest(
        recomputed, intent_digest.strip()
    ):
        raise PermissionError(
            "batch_update_vault_markers intent_digest does not match canonical payload digest"
        )
    consume_batch_write_lease(
        lease,
        native_uids=derived_uids,
        action=action,
        intent_digest=recomputed,
        scope=scope,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        observed_revisions=observed_revisions,
    )

    req_factory = (
        get_update_req
        if get_update_req is not None
        else keeper_record_management_module().get_records_update_request
    )
    rpc_fn = (
        communicate_rest if communicate_rest is not None else keeper_api_module().communicate_rest
    )
    resp_type = (
        rs_type
        if rs_type is not None
        else commander_module("keepercommander.proto.record_pb2").RecordsModifyResponse
    )
    responses: list[Any] = []
    for offset in range(0, len(items), effective_chunk):
        chunk_items = items[offset : offset + effective_chunk]
        chunk_updates = decoded_updates[offset : offset + effective_chunk]
        rq = req_factory(params)
        for ru in chunk_updates:
            rq.records.append(ru)
        rs = rpc_fn(params, rq, "vault/records_update", rs_type=resp_type)
        responses.append(rs)
        if on_chunk_complete is not None:
            on_chunk_complete(chunk_items, rs)
    return responses


def create_shared_folder(
    *,
    params: Any,
    lease: CreateLease,
    scope: ImmutableStartupScope,
    command_cls: type[Any],
    execute_kwargs: Mapping[str, Any],
    resource_type: str = "shared_folder",
    uid_ref: str,
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
) -> Any:
    """Create a shared folder via ``FolderAddCommand``/``FolderMakeCommand`` under a CreateLease."""
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    _assert_folder_kwargs_within_scope(
        execute_kwargs,
        scope=scope,
        target_folder_uid=target_folder_uid,
        folder_keys=("folder_uid", "parent", "parent_uid"),
        label="create_shared_folder execute_kwargs",
    )
    if "folder" in execute_kwargs:
        folder_title = execute_kwargs["folder"]
        if not isinstance(folder_title, str) or not folder_title.strip():
            raise PermissionError("create_shared_folder execute_kwargs['folder'] must be non-empty")
        if scope.startup_folder_uid is not None:
            _assert_create_folder_path_in_pin(folder_title, scope.startup_folder_uid, params)
    consume_create_lease(
        lease,
        resource_type=resource_type,
        uid_ref=uid_ref,
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
    )
    return command_cls().execute(params, **dict(execute_kwargs))


def run_typed_vault_mutation_cmd(
    *,
    verb: str,
    argv: Sequence[str],
    run_cmd: RunCmd,
    lease: WriteLease | CreateLease | BatchWriteLease,
    scope: ImmutableStartupScope,
    target_id: str,
    action: str = "update",
    observed_revision: str | int | None = None,
    resource_type: str | None = None,
    uid_ref: str | None = None,
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
    params: Any = None,
    intent_digest: str | None = None,
    observed_revisions: Mapping[str, str | int] | None = None,
) -> str:
    """Run an allowlisted mutating vault CLI command after scope check and lease consumption.

    When *params* is provided, :func:`assert_scope_preserved` verifies the live
    Commander session ``tenant_id``, ``mc_context_id``, ``enterprise_id``, and
    active MC context against *scope*. Callers that operate purely through an
    injected CLI runner without Commander ``params`` cannot attest live session
    state beyond *scope* and parsed ``argv`` targets.
    """
    if verb not in ALLOWED_VAULT_MUTATION_VERBS:
        raise PermissionError(f"vault mutation verb {verb!r} is not allowlisted")
    cmd_argv = list(argv)
    _assert_vault_argv_matches_verb(verb, cmd_argv)
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    argv_targets = _parse_vault_argv_targets(verb, cmd_argv)
    if isinstance(lease, CreateLease):
        if verb != "mkdir":
            raise PermissionError(
                f"CreateLease may only authorize 'mkdir' vault CLI mutations, not {verb!r}"
            )
        if not resource_type or not uid_ref:
            raise ValueError("CreateLease vault mutation requires resource_type and uid_ref")
        if argv_targets != [uid_ref.strip()]:
            raise PermissionError(
                "vault mutation 'mkdir' argv target does not match declared uid_ref"
            )
        if scope.startup_folder_uid is not None:
            _assert_create_folder_path_in_pin(argv_targets[0], scope.startup_folder_uid, params)
        consume_create_lease(
            lease,
            resource_type=resource_type,
            uid_ref=uid_ref,
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
        )
    elif isinstance(lease, BatchWriteLease):
        if verb != "nsf-convert":
            raise PermissionError(
                f"BatchWriteLease may only authorize 'nsf-convert' vault CLI mutations, not {verb!r}"
            )
        if not intent_digest:
            raise ValueError("BatchWriteLease vault mutation requires intent_digest")
        consume_batch_write_lease(
            lease,
            native_uids=argv_targets,
            action=action,
            intent_digest=intent_digest,
            scope=scope,
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            observed_revisions=observed_revisions,
        )
    elif isinstance(lease, WriteLease):
        if verb == "mkdir":
            raise PermissionError("WriteLease cannot authorize 'mkdir'; use CreateLease")
        if action not in {"update", "delete"}:
            raise ValueError(f"unsupported WriteLease action: {action!r}")
        if observed_revision is None:
            raise ValueError("WriteLease vault mutation requires observed_revision")
        if len(argv_targets) != 1 or argv_targets[0] != target_id.strip():
            raise PermissionError(
                f"vault mutation {verb!r} argv target UID(s) do not match declared target_id"
            )
        consume_write_lease(
            lease,
            target_id=target_id,
            action=action,  # type: ignore[arg-type]
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            observed_revision=observed_revision,
        )
    else:
        raise TypeError(
            "vault mutation requires a provider-issued WriteLease, CreateLease, or BatchWriteLease"
        )
    return run_cmd(cmd_argv)


def run_pam_saas_plugin_mutation(
    *,
    params: Any,
    command_cls: type[Any],
    kwargs: Mapping[str, Any],
    lease: WriteLease,
    scope: ImmutableStartupScope,
    target_id: str,
    observed_revision: str | int,
    action: str = "update",
    target_folder_uid: str | None = None,
    target_mc: str | None = None,
) -> Any:
    """Execute ``PAMActionSaasSetCommand`` / ``PAMActionSaasRemoveCommand`` under a WriteLease."""
    assert_scope_preserved(
        scope,
        params=params,
        target_folder_uid=target_folder_uid,
        target_mc=target_mc,
    )
    payload_target = _extract_strict_uid_from_mapping(
        kwargs,
        keys=("user_uid", "record", "record_uid"),
        label="run_pam_saas_plugin_mutation kwargs",
    )
    if payload_target != target_id.strip():
        raise PermissionError(
            "run_pam_saas_plugin_mutation kwargs target UID does not match declared target_id"
        )
    for aux_key in ("config_record_uid", "resource_uid"):
        if aux_key in kwargs and kwargs[aux_key] is not None:
            aux_val = kwargs[aux_key]
            if not isinstance(aux_val, str) or not aux_val.strip():
                raise PermissionError(
                    f"run_pam_saas_plugin_mutation kwargs[{aux_key!r}] must be a non-empty string"
                )
    consume_write_lease(
        lease,
        target_id=target_id,
        action=action,  # type: ignore[arg-type]
        tenant_id=scope.tenant_id,
        mc_context_id=scope.mc_context_id,
        observed_revision=observed_revision,
    )
    return command_cls().execute(params, **dict(kwargs))


__all__ = [
    "ALLOWED_VAULT_MUTATION_VERBS",
    "ImmutableMarkerPayload",
    "batch_update_vault_markers",
    "canonical_marker_payload_digest",
    "check_vault_folder_exists_cmd",
    "create_shared_folder",
    "create_vault_record",
    "delete_vault_record",
    "generate_vault_password",
    "get_vault_object_json",
    "list_vault_folder_json",
    "run_pam_saas_plugin_mutation",
    "run_typed_vault_mutation_cmd",
    "sync_vault_session",
    "update_vault_record",
]
