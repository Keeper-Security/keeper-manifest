"""Qualified, bounded apply-state identities and snapshot publication."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.canonical_ref import (
    KNOWN_REF_PREFIXES,
    CanonicalRefError,
    CanonicalRefIndex,
    ResolvedNativeRef,
    parse_canonical_ref,
    split_known_prefix,
)
from keeper_manifest.core.interfaces import ApplyOutcome, VerifiedOutcome
from keeper_manifest.core.outcome_helpers import is_outcome_checkpointable
from keeper_manifest.core.resource_limits import json_loads_limited, positive_int_env


@dataclass(frozen=True)
class DurableContextIdentity:
    """Logical account identity; runtime generations never enter the durable key."""

    provider: str
    principal: str = ""
    tenant_id: str = ""
    target_mc: str = ""
    folder_uid: str = ""
    provider_scope: str = ""
    account_binding_verified: bool = False

    def key(self) -> str:
        value = asdict(self)
        value.pop("account_binding_verified")
        return hashlib.sha256(
            json.dumps({"version": 2, **value}, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()


def _state_limits(prefix: str) -> tuple[int, int]:
    return (
        positive_int_env(prefix + "_MAX_BYTES", 4 * 1024 * 1024),
        positive_int_env(prefix + "_MAX_DEPTH", 32),
    )


def _read_state_snapshot_in_root(
    root: km_fs.TypedRoot,
    rel_path: str | os.PathLike[str],
    prefix: str,
    *,
    limits: Mapping[str, int] | None = None,
) -> dict[str, Any] | None:
    """Read and validate a state/journal JSON snapshot strictly via caller's pinned *root*."""
    cap, depth = _state_limits(prefix)
    if limits is not None:
        cap, depth = limits.get("max_bytes", cap), limits.get("max_depth", depth)
    try:
        raw, _info = km_fs.read_bytes_with_stat(
            root,
            rel_path,
            max_bytes=cap,
            reject_hardlinks=True,
            nonblock=True,
            label="persistent state",
            limit_name=prefix + "_MAX_BYTES",
        )
    except FileNotFoundError:
        return None
    except km_fs.ResourceLimitError as exc:
        raise ValueError("persistent state exceeds byte budget") from exc
    except ValueError as exc:
        msg = str(exc)
        if "unreadable: FileNotFoundError" in msg:
            return None
        if any(tok in msg.lower() for tok in ("symlink", "hardlink", "regular file")):
            raise ValueError("persistent state requires a regular single-link file") from exc
        raise
    value = json_loads_limited(
        raw,
        max_bytes=cap,
        max_depth=depth,
        label="persistent state",
        byte_limit_name=prefix + "_MAX_BYTES",
        depth_limit_name=prefix + "_MAX_DEPTH",
    )
    if not isinstance(value, dict):
        raise ValueError("existing persistent state requires an object snapshot")
    return value


def _write_state_snapshot_in_root(
    root: km_fs.TypedRoot,
    rel_path: str | os.PathLike[str],
    value: Any,
    prefix: str,
    *,
    limits: Mapping[str, int] | None = None,
) -> None:
    """Validate and atomically publish a state/journal snapshot strictly via caller's pinned *root*."""
    cap, depth = _state_limits(prefix)
    if limits is not None:
        cap, depth = limits.get("max_bytes", cap), limits.get("max_depth", depth)
    raw_text = json.dumps(value, sort_keys=True, indent=2) + "\n"
    raw = raw_text.encode()
    json_loads_limited(
        raw,
        max_bytes=cap,
        max_depth=depth,
        label="persistent state",
        byte_limit_name=prefix + "_MAX_BYTES",
        depth_limit_name=prefix + "_MAX_DEPTH",
    )
    _read_state_snapshot_in_root(root, rel_path, prefix, limits=limits)
    km_fs.write_bytes_atomic(root, rel_path, raw, mode=0o600, label="persistent state")


def _read_state_snapshot(
    path: Path, prefix: str, *, limits: Mapping[str, int] | None = None
) -> Any:
    """Read a bounded regular, single-link descriptor without following links."""
    cap, depth = _state_limits(prefix)
    if limits is not None:
        cap, depth = limits.get("max_bytes", cap), limits.get("max_depth", depth)
    abs_path = path.expanduser()
    if not abs_path.is_absolute():
        abs_path = Path.cwd() / abs_path
    try:
        with km_fs.WorkspaceRoot(abs_path.parent, label="persistent state") as root:
            raw, _info = km_fs.read_bytes_with_stat(
                root,
                abs_path.name,
                max_bytes=cap,
                reject_hardlinks=True,
                nonblock=True,
                label="persistent state",
                limit_name=prefix + "_MAX_BYTES",
            )
    except FileNotFoundError:
        return None
    except km_fs.ResourceLimitError as exc:
        raise ValueError("persistent state exceeds byte budget") from exc
    except ValueError as exc:
        msg = str(exc)
        if "unreadable: FileNotFoundError" in msg:
            return None
        if any(tok in msg.lower() for tok in ("symlink", "hardlink", "regular file")):
            raise ValueError("persistent state requires a regular single-link file") from exc
        raise
    value = json_loads_limited(
        raw,
        max_bytes=cap,
        max_depth=depth,
        label="persistent state",
        byte_limit_name=prefix + "_MAX_BYTES",
        depth_limit_name=prefix + "_MAX_DEPTH",
    )
    if not isinstance(value, dict):
        raise ValueError("existing persistent state requires an object snapshot")
    return value


def _write_state_snapshot(
    path: Path, value: Any, prefix: str, *, limits: Mapping[str, int] | None = None
) -> None:
    """Validate before publishing, then sync both data and rename durability."""
    cap, depth = _state_limits(prefix)
    if limits is not None:
        cap, depth = limits.get("max_bytes", cap), limits.get("max_depth", depth)
    raw_text = json.dumps(value, sort_keys=True, indent=2) + "\n"
    raw = raw_text.encode()
    json_loads_limited(
        raw,
        max_bytes=cap,
        max_depth=depth,
        label="persistent state",
        byte_limit_name=prefix + "_MAX_BYTES",
        depth_limit_name=prefix + "_MAX_DEPTH",
    )
    if path.exists() or path.is_symlink():
        _read_state_snapshot(path, prefix, limits=limits)
    abs_path = path.expanduser()
    if not abs_path.is_absolute():
        abs_path = Path.cwd() / abs_path
    with km_fs.OperatorOutputRoot(abs_path.parent, label="persistent state") as root:
        km_fs.write_bytes_atomic(root, abs_path.name, raw, mode=0o600, label="persistent state")


def _apply_namespace(subject: Any, fallback: str = "keeper-pam:resources") -> str:
    """One explicit mapping for captured families, replans and native writers."""
    namespaces = {
        "keeper-vault.v1": "keeper-vault:records",
        "vault": "keeper-vault:records",
        "keeper-vault-sharing.v1": "keeper-vault-sharing:folders",
        "sharing": "keeper-vault-sharing:folders",
        "keeper-ksm.v1": "keeper-ksm:apps",
        "ksm": "keeper-ksm:apps",
        "gateway-ha.v1": "gateway-ha:clusters",
        "gateway_ha": "gateway-ha:clusters",
        "pam-environment.v1": "keeper-pam:resources",
        "pam": "keeper-pam:resources",
        "msp-environment.v1": "msp",
        "msp": "msp",
        "keeper-manifest-spec.v1": "keeper-manifest-spec:records",
    }
    if isinstance(subject, str):
        return namespaces.get(subject, subject)
    for slot in ("vault", "sharing", "ksm", "gateway_ha", "msp", "pam"):
        if getattr(subject, slot, None) is not None:
            return namespaces[slot]
    return fallback


def _admit_completed_producers(view: Any, completed: Any, document: Any) -> None:
    """Admit only explicitly referenced namespaces from verified completed producers."""
    referenced: set[str] = set()

    def visit(value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if _is_ref_field_key(key) and isinstance(child, str):
                    prefix, _ = _split_namespace_prefix(child)
                    if prefix:
                        referenced.add(prefix.rstrip(":"))
                elif _is_ref_list_field_key(key) and isinstance(child, list):
                    for ref in child:
                        if isinstance(ref, str):
                            prefix, _ = _split_namespace_prefix(ref)
                            if prefix:
                                referenced.add(prefix.rstrip(":"))
                else:
                    visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)

    visit(document)
    for context, namespace in completed:
        if namespace in referenced:
            view.admit_producer(context, namespace)


def _declared_uid_refs(document: Any) -> frozenset[str]:
    """Return every ``uid_ref`` declared anywhere in *document*."""
    found: set[str] = set()
    pending = [document]
    while pending:
        node = pending.pop()
        if isinstance(node, Mapping):
            ref = node.get("uid_ref")
            if isinstance(ref, str):
                found.add(ref)
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    return frozenset(found)


def _split_namespace_prefix(value: str) -> tuple[str, str]:
    """Return ``(prefix, leaf)`` if *value* starts with a known namespace prefix."""
    return split_known_prefix(value, known_prefixes=KNOWN_REF_PREFIXES)


def _is_ref_field_key(key: str) -> bool:
    """True when *key* is a symbolic reference field (``*_uid_ref`` or ``uid_ref`` target)."""
    return key.endswith("_uid_ref")


def _is_ref_list_field_key(key: str) -> bool:
    """True when *key* is a list of symbolic references (``*_uid_refs``)."""
    return key.endswith("_uid_refs")


@dataclass
class ApplyStateRegistry:
    """Explicit scoped views share storage, never an ambient active context."""

    _mappings: dict[str, str] = field(default_factory=dict)
    _entries: dict[tuple[str, str, str], str] = field(default_factory=dict, repr=False)
    _transient: dict[tuple[str, str, str, bool], str] = field(default_factory=dict, repr=False)
    _legacy: dict[str, str] = field(default_factory=dict, repr=False)
    _context: DurableContextIdentity | None = field(default=None, repr=False)
    _namespace: str = ""
    _admissions: dict[str, str] = field(default_factory=dict, repr=False)

    def for_scope(
        self,
        context: DurableContextIdentity,
        namespace: str,
        *,
        producer_admissions: Mapping[str, str] | None = None,
    ) -> ApplyStateRegistry:
        if not isinstance(context, DurableContextIdentity) or not namespace:
            raise ValueError("registry requires an explicit logical context and namespace")
        if producer_admissions:
            # An owner hash carries no account/endpoint admission provenance.
            raise ValueError(
                "unproven producer admission hashes; use admit_producer with a verified context"
            )
        view = ApplyStateRegistry(
            self._mappings,
            self._entries,
            self._transient,
            self._legacy,
            context,
            namespace.rstrip(":"),
            dict(producer_admissions or {}),
        )
        return view

    def admit_producer(self, context: DurableContextIdentity, namespace: str) -> None:
        if (
            not self._context
            or not self._context.account_binding_verified
            or not context.account_binding_verified
        ):
            raise ValueError("producer admission requires verified account bindings")
        if (
            self._context.provider,
            self._context.provider_scope,
            self._context.principal,
            self._context.tenant_id,
            self._context.target_mc,
        ) != (
            context.provider,
            context.provider_scope,
            context.principal,
            context.tenant_id,
            context.target_mc,
        ):
            raise ValueError("producer belongs to another account context")
        self._admissions[namespace.rstrip(":")] = context.key()

    @property
    def mappings(self) -> dict[str, str]:
        if self._context is None:
            return {**self._legacy, **self._mappings}
        refs = set()
        for owner, namespace, ref in self._entries:
            expected = (
                self._context.key()
                if namespace == self._namespace
                else self._admissions.get(namespace)
            )
            if owner == expected and self._context.account_binding_verified:
                refs.add(ref if namespace == self._namespace else namespace + ":" + ref)
        for owner, namespace, ref, trusted in self._transient:
            expected = (
                self._context.key()
                if namespace == self._namespace
                else self._admissions.get(namespace)
            )
            if owner == expected and trusted == self._context.account_binding_verified:
                refs.add(ref if namespace == self._namespace else namespace + ":" + ref)
        return {ref: self.resolve_ref(ref) for ref in refs if self.resolve_ref(ref) != ref}

    def __len__(self) -> int:
        return len(self.mappings)

    def __contains__(self, uid_ref: str) -> bool:
        return self.resolve_ref(uid_ref) != uid_ref

    def _parts(self, ref: str) -> tuple[str, str]:
        prefix, leaf = _split_namespace_prefix(ref)
        return (prefix.rstrip(":"), leaf) if prefix else (self._namespace, ref)

    def register(self, uid_ref: str, keeper_uid: str) -> None:
        ref, uid = str(uid_ref or "").strip(), str(keeper_uid or "").strip()
        if not ref or not uid:
            return
        if self._context is None:
            self._mappings[ref] = uid
            prefix, leaf = _split_namespace_prefix(ref)
            if prefix and "|" not in uid:
                self._mappings[leaf] = uid
        else:
            ns, leaf = self._parts(ref)
            self._transient[
                (self._context.key(), ns, leaf, self._context.account_binding_verified)
            ] = uid

    def record_outcome(self, outcome: ApplyOutcome) -> None:
        if (
            not isinstance(outcome, VerifiedOutcome)
            or not is_outcome_checkpointable(outcome)
            or not outcome.uid_ref
            or not outcome.keeper_uid
        ):
            return
        ref, uid = outcome.uid_ref, outcome.keeper_uid
        if self._context is None:
            if outcome.action == "delete":
                for legacy_key in (ref, _split_namespace_prefix(ref)[1]):
                    self._mappings.pop(legacy_key, None)
                    self._legacy.pop(legacy_key, None)
            else:
                self.register(ref, uid)
                self._legacy.update(self._mappings)
            return
        ns, leaf = self._parts(ref)
        key = (self._context.key(), ns, leaf)
        transient_key = (*key, self._context.account_binding_verified)
        if outcome.action == "delete":
            if self._context.account_binding_verified:
                self._entries.pop(key, None)
            self._transient.pop(transient_key, None)
        elif self._context.account_binding_verified:
            self._entries[key] = uid
            self._transient.pop(transient_key, None)
        else:
            self._transient[transient_key] = uid

    def record_outcomes(self, outcomes: Iterable[ApplyOutcome]) -> None:
        for outcome in outcomes:
            self.record_outcome(outcome)

    def resolve_ref(self, value: str, *, preserve_namespace_prefix: bool = False) -> str:
        if not isinstance(value, str) or not value:
            return value
        prefix, leaf = _split_namespace_prefix(value)
        resolved = None
        if self._context is None:
            resolved = self._mappings.get(value) or self._legacy.get(value)
            if not resolved and prefix:
                resolved = self._mappings.get(leaf) or self._legacy.get(leaf)
        else:
            ns = prefix.rstrip(":") if prefix else self._namespace
            owner = self._context.key() if ns == self._namespace else self._admissions.get(ns)
            if owner:
                key = (owner, ns, leaf)
                resolved = self._transient.get((*key, self._context.account_binding_verified))
                if not resolved and self._context.account_binding_verified:
                    resolved = self._entries.get(key)
        if resolved is None:
            return value
        return (
            prefix + resolved
            if prefix and preserve_namespace_prefix and not resolved.startswith(prefix)
            else resolved
        )

    def resolve_strict_native_ref(
        self,
        value: str,
        *,
        allow_bare_leaf: bool = False,
    ) -> str:
        """Fail-closed native UID lookup backed by ``CanonicalRefIndex``.

        Requires a verified scoped view (refuses unscoped legacy registries,
        unbound contexts, unverified transient entries, ambiguous bare leaves,
        unknown prefixes, and misses instead of returning *value* unchanged).
        """
        if self._context is None or not self._context.account_binding_verified:
            raise CanonicalRefError(
                "strict native ref lookup requires a verified scoped registry view",
                kind="invalid_source",
            )
        index = CanonicalRefIndex(known_prefixes=KNOWN_REF_PREFIXES)
        for (owner, namespace, leaf), uid in self._entries.items():
            expected = (
                self._context.key()
                if namespace == self._namespace
                else self._admissions.get(namespace)
            )
            if owner != expected:
                continue
            canonical = parse_canonical_ref(
                f"{namespace}:{leaf}",
                known_prefixes=KNOWN_REF_PREFIXES,
            )
            index.register(
                ResolvedNativeRef(
                    native_uid=uid,
                    canonical=canonical,
                    source="verified_create",
                )
            )
        return index.resolve_native_uid(value, allow_bare_leaf=allow_bare_leaf)

    def resolve_manifest_refs(
        self,
        document: Mapping[str, Any],
        *,
        preserve_namespace_prefix: bool = True,
    ) -> dict[str, Any]:
        """Return a new manifest dict with symbolic ``*_uid_ref(s)`` substituted.

        A reference to an object declared in this document stays symbolic: the
        document's own graph resolves it, and rejects a bare UID as unknown.
        """
        result = self._transform_node(
            dict(document),
            preserve_namespace_prefix=preserve_namespace_prefix,
            declared=_declared_uid_refs(document),
        )
        return result if isinstance(result, dict) else dict(document)

    def _resolve_external(
        self, ref: str, *, preserve_namespace_prefix: bool, declared: frozenset[str]
    ) -> str:
        prefix, leaf = _split_namespace_prefix(ref)
        if ref in declared or (prefix.rstrip(":") == self._namespace and leaf in declared):
            return ref
        return self.resolve_ref(ref, preserve_namespace_prefix=preserve_namespace_prefix)

    def _transform_node(
        self,
        node: Any,
        *,
        preserve_namespace_prefix: bool,
        declared: frozenset[str],
    ) -> Any:
        if isinstance(node, Mapping):
            out: dict[str, Any] = {}
            for k, v in node.items():
                key = str(k)
                if _is_ref_field_key(key) and isinstance(v, str):
                    out[key] = self._resolve_external(
                        v,
                        preserve_namespace_prefix=preserve_namespace_prefix,
                        declared=declared,
                    )
                elif _is_ref_list_field_key(key) and isinstance(v, list):
                    out[key] = [
                        self._resolve_external(
                            item,
                            preserve_namespace_prefix=preserve_namespace_prefix,
                            declared=declared,
                        )
                        if isinstance(item, str)
                        else self._transform_node(
                            item,
                            preserve_namespace_prefix=preserve_namespace_prefix,
                            declared=declared,
                        )
                        for item in v
                    ]
                else:
                    out[key] = self._transform_node(
                        v,
                        preserve_namespace_prefix=preserve_namespace_prefix,
                        declared=declared,
                    )
            return out
        if isinstance(node, list):
            return [
                self._transform_node(
                    item,
                    preserve_namespace_prefix=preserve_namespace_prefix,
                    declared=declared,
                )
                for item in node
            ]
        return node

    def save_in_root(
        self,
        root: km_fs.TypedRoot,
        rel_path: str | os.PathLike[str],
        *,
        limits: Mapping[str, int] | None = None,
    ) -> None:
        rows = [
            {"context_key": key[0], "namespace": key[1], "uid_ref": key[2], "keeper_uid": uid}
            for key, uid in sorted(self._entries.items())
        ]
        legacy = [{"uid_ref": ref, "keeper_uid": uid} for ref, uid in sorted(self._legacy.items())]
        if len(rows) + len(legacy) > positive_int_env(
            "KEEPER_MANIFEST_APPLY_STATE_MAX_ROWS", 10_000
        ):
            raise ValueError("registry row budget exceeded")
        _write_state_snapshot_in_root(
            root,
            rel_path,
            {"version": 2, "entries": rows, "unscoped_legacy": legacy},
            "KEEPER_MANIFEST_APPLY_STATE",
            limits=limits,
        )

    def save(self, path: Path | str) -> None:
        pinned = getattr(self, "_pinned_root", None)
        pinned_rel = getattr(self, "_pinned_rel", None)
        if pinned is not None and pinned_rel is not None:
            self.save_in_root(pinned, pinned_rel)
            return
        rows = [
            {"context_key": key[0], "namespace": key[1], "uid_ref": key[2], "keeper_uid": uid}
            for key, uid in sorted(self._entries.items())
        ]
        legacy = [{"uid_ref": ref, "keeper_uid": uid} for ref, uid in sorted(self._legacy.items())]
        if len(rows) + len(legacy) > positive_int_env(
            "KEEPER_MANIFEST_APPLY_STATE_MAX_ROWS", 10_000
        ):
            raise ValueError("registry row budget exceeded")
        _write_state_snapshot(
            Path(path),
            {"version": 2, "entries": rows, "unscoped_legacy": legacy},
            "KEEPER_MANIFEST_APPLY_STATE",
        )

    @classmethod
    def _from_raw(cls, raw: dict[str, Any] | None) -> ApplyStateRegistry:
        result = cls()
        if raw is None:
            return result
        if (
            not isinstance(raw, dict)
            or type(raw.get("version")) is not int
            or raw["version"] not in (1, 2)
        ):
            raise ValueError("unsupported registry version")
        if raw["version"] == 1:
            mappings = raw.get("mappings")
            if not isinstance(mappings, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in mappings.items()
            ):
                raise ValueError("invalid legacy registry")
            if len(mappings) > positive_int_env("KEEPER_MANIFEST_APPLY_STATE_MAX_ROWS", 10_000):
                raise ValueError("legacy registry row budget exceeded")
            result._legacy.update(mappings)
            return result
        rows, legacy = raw.get("entries"), raw.get("unscoped_legacy")
        if (
            not isinstance(rows, list)
            or not isinstance(legacy, list)
            or len(rows) + len(legacy)
            > positive_int_env("KEEPER_MANIFEST_APPLY_STATE_MAX_ROWS", 10_000)
        ):
            raise ValueError("invalid registry rows or row budget")
        for row in rows:
            if (
                not isinstance(row, dict)
                or set(row) != {"context_key", "namespace", "uid_ref", "keeper_uid"}
                or not all(isinstance(v, str) and v for v in row.values())
            ):
                raise ValueError("invalid qualified registry entry")
            key = (row["context_key"], row["namespace"], row["uid_ref"])
            if key in result._entries:
                raise ValueError("duplicate registry entry")
            result._entries[key] = row["keeper_uid"]
        for row in legacy:
            if (
                not isinstance(row, dict)
                or set(row) != {"uid_ref", "keeper_uid"}
                or not all(isinstance(v, str) for v in row.values())
            ):
                raise ValueError("invalid quarantined registry entry")
            result._legacy[row["uid_ref"]] = row["keeper_uid"]
        return result

    @classmethod
    def load_in_root(
        cls,
        root: km_fs.TypedRoot,
        rel_path: str | os.PathLike[str],
        *,
        limits: Mapping[str, int] | None = None,
    ) -> ApplyStateRegistry:
        raw = _read_state_snapshot_in_root(
            root, rel_path, "KEEPER_MANIFEST_APPLY_STATE", limits=limits
        )
        result = cls._from_raw(raw)
        result._pinned_root = root.clone_pinned()  # type: ignore[attr-defined]
        result._pinned_rel = Path(rel_path)  # type: ignore[attr-defined]
        return result

    @classmethod
    def load(cls, path: Path | str) -> ApplyStateRegistry:
        raw = _read_state_snapshot(Path(path), "KEEPER_MANIFEST_APPLY_STATE")
        return cls._from_raw(raw)


__all__ = ["KNOWN_REF_PREFIXES", "ApplyStateRegistry", "DurableContextIdentity"]
