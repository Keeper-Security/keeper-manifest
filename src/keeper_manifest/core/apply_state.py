"""Cross-manifest in-flight ``uid_ref`` -> ``keeper_uid`` state resolution registry.

Tracks live ``keeper_uid`` values produced by :class:`ApplyOutcome` rows across
multi-manifest apply sequences (e.g., ``keeper-vault.v1`` -> ``keeper-ksm.v1``
-> ``keeper-workflow.v1`` -> ``rotation-policy.v1``) so downstream manifests
can resolve symbolic ``*_uid_ref`` references without waiting for asynchronous
vault marker indexing.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from keeper_manifest.core.interfaces import ApplyOutcome

KNOWN_REF_PREFIXES: tuple[str, ...] = (
    "keeper-vault:records:",
    "keeper-vault:folders:",
    "keeper-vault:shared_folders:",
    "keeper-ksm:apps:",
    "keeper-ksm:clients:",
    "keeper-sharing:shared_folders:",
    "keeper-enterprise:nodes:",
    "keeper-enterprise:roles:",
    "keeper-enterprise:teams:",
    "keeper-enterprise:users:",
    "keeper-workflow:workflows:",
    "keeper-pam:resources:",
    "keeper-pam:configs:",
    "keeper-pam:gateways:",
)


def _split_namespace_prefix(value: str) -> tuple[str, str]:
    """Return ``(prefix, leaf)`` if *value* starts with a known namespace prefix."""
    for prefix in KNOWN_REF_PREFIXES:
        if value.startswith(prefix):
            return prefix, value[len(prefix) :]
    return "", value


def _is_ref_field_key(key: str) -> bool:
    """True when *key* is a symbolic reference field (``*_uid_ref`` or ``uid_ref`` target)."""
    return key.endswith("_uid_ref")


def _is_ref_list_field_key(key: str) -> bool:
    """True when *key* is a list of symbolic references (``*_uid_refs``)."""
    return key.endswith("_uid_refs")


@dataclass
class ApplyStateRegistry:
    """Registry mapping declarative ``uid_ref`` identifiers to live ``keeper_uid``s."""

    _mappings: dict[str, str] = field(default_factory=dict)

    @property
    def mappings(self) -> dict[str, str]:
        """Return a shallow copy of registered ``uid_ref -> keeper_uid`` entries."""
        return dict(self._mappings)

    def __len__(self) -> int:
        return len(self._mappings)

    def __contains__(self, uid_ref: str) -> bool:
        if uid_ref in self._mappings:
            return True
        _, leaf = _split_namespace_prefix(uid_ref)
        return bool(leaf and leaf in self._mappings)

    def register(self, uid_ref: str, keeper_uid: str) -> None:
        """Register a ``uid_ref -> keeper_uid`` mapping (plus bare leaf if prefixed)."""
        ref = str(uid_ref or "").strip()
        uid = str(keeper_uid or "").strip()
        if not ref or not uid:
            return
        self._mappings[ref] = uid
        prefix, leaf = _split_namespace_prefix(ref)
        if prefix and leaf:
            self._mappings[leaf] = uid

    def record_outcome(self, outcome: ApplyOutcome) -> None:
        """Record a single :class:`ApplyOutcome` when it carries a resolved ``keeper_uid``."""
        if outcome.action in ("skipped", "conflict", "failed"):
            return
        uid_ref = str(outcome.uid_ref or "").strip()
        keeper_uid = str(outcome.keeper_uid or "").strip()
        if not uid_ref or not keeper_uid:
            return
        # Composite share/membership UIDs ("app_uid|secret_uid") are edge keys,
        # not standalone record/app UIDs for downstream leaf substitution.
        if "|" in keeper_uid:
            self._mappings[uid_ref] = keeper_uid
            return
        self.register(uid_ref, keeper_uid)

    def record_outcomes(self, outcomes: Iterable[ApplyOutcome]) -> None:
        """Record a sequence of :class:`ApplyOutcome` objects into the registry."""
        for item in outcomes:
            self.record_outcome(item)

    def resolve_ref(
        self,
        value: str,
        *,
        preserve_namespace_prefix: bool = False,
    ) -> str:
        """Resolve *value* to its registered ``keeper_uid``, or return *value* unchanged.

        When *preserve_namespace_prefix* is ``True`` and *value* begins with a known
        namespace prefix (e.g. ``keeper-ksm:apps:my-app``), the resolved UID is
        re-wrapped with the same prefix (``keeper-ksm:apps:<keeper_uid>``) so
        schema regex constraints remain satisfied.
        """
        if not isinstance(value, str) or not value:
            return value
        prefix, leaf = _split_namespace_prefix(value)
        if value in self._mappings:
            resolved = self._mappings[value]
            if preserve_namespace_prefix and prefix and not resolved.startswith(prefix):
                return f"{prefix}{resolved}"
            return resolved
        if prefix and leaf in self._mappings:
            resolved = self._mappings[leaf]
            if preserve_namespace_prefix and not resolved.startswith(prefix):
                return f"{prefix}{resolved}"
            return resolved
        return value

    def resolve_manifest_refs(
        self,
        document: Mapping[str, Any],
        *,
        preserve_namespace_prefix: bool = True,
    ) -> dict[str, Any]:
        """Return a new manifest dict with symbolic ``*_uid_ref(s)`` substituted."""
        if not self._mappings:
            return dict(document)
        result = self._transform_node(
            dict(document),
            preserve_namespace_prefix=preserve_namespace_prefix,
        )
        return result if isinstance(result, dict) else dict(document)

    def _transform_node(
        self,
        node: Any,
        *,
        preserve_namespace_prefix: bool,
    ) -> Any:
        if isinstance(node, Mapping):
            out: dict[str, Any] = {}
            for k, v in node.items():
                key = str(k)
                if _is_ref_field_key(key) and isinstance(v, str):
                    out[key] = self.resolve_ref(
                        v,
                        preserve_namespace_prefix=preserve_namespace_prefix,
                    )
                elif _is_ref_list_field_key(key) and isinstance(v, list):
                    out[key] = [
                        self.resolve_ref(
                            item,
                            preserve_namespace_prefix=preserve_namespace_prefix,
                        )
                        if isinstance(item, str)
                        else self._transform_node(
                            item,
                            preserve_namespace_prefix=preserve_namespace_prefix,
                        )
                        for item in v
                    ]
                else:
                    out[key] = self._transform_node(
                        v,
                        preserve_namespace_prefix=preserve_namespace_prefix,
                    )
            return out
        if isinstance(node, list):
            return [
                self._transform_node(
                    item,
                    preserve_namespace_prefix=preserve_namespace_prefix,
                )
                for item in node
            ]
        return node

    def save(self, path: Path | str) -> None:
        """Atomically persist registry state to *path* with ``0600`` permissions."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {"version": 1, "mappings": dict(sorted(self._mappings.items()))},
            indent=2,
            sort_keys=True,
        )
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=str(target.parent),
        )
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.write("\n")
            os.replace(tmp_path, target)
            os.chmod(target, 0o600)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    @classmethod
    def load(cls, path: Path | str) -> ApplyStateRegistry:
        """Load registry state from *path*, returning an empty registry if missing."""
        target = Path(path)
        if not target.exists():
            return cls()
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, Mapping):
            return cls()
        mappings_raw = raw.get("mappings", {})
        registry = cls()
        if isinstance(mappings_raw, Mapping):
            for k, v in mappings_raw.items():
                if isinstance(k, str) and isinstance(v, str):
                    registry.register(k, v)
        return registry


__all__ = [
    "KNOWN_REF_PREFIXES",
    "ApplyStateRegistry",
]
