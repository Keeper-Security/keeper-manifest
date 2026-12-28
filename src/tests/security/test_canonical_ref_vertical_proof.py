"""4-control vertical proof for B3 CanonicalRef (shared JSON conformance corpus)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core import canonical_ref as cr
from keeper_manifest.core.apply_state import ApplyStateRegistry, DurableContextIdentity
from keeper_manifest.core.canonical_ref import (
    KNOWN_REF_PREFIXES,
    CanonicalRef,
    CanonicalRefError,
    CanonicalRefIndex,
    PendingCreateRef,
    ResolvedNativeRef,
    parse_canonical_ref,
    require_resolved_native_ref,
    split_known_prefix,
)
from keeper_manifest.core.interfaces import VerifiedOutcome

_CORPUS_PATH = Path(__file__).resolve().parents[1] / "conformance" / "canonical_ref_vectors.json"


def _load_corpus() -> dict[str, Any]:
    return json.loads(_CORPUS_PATH.read_text(encoding="utf-8"))


def _verified_ctx(
    *,
    principal: str = "acct-a",
    tenant_id: str = "tenant-a",
    folder_uid: str = "FOLDER-A",
    verified: bool = True,
) -> DurableContextIdentity:
    return DurableContextIdentity(
        provider="commander",
        principal=principal,
        tenant_id=tenant_id,
        target_mc="",
        folder_uid=folder_uid,
        provider_scope="scope-a",
        account_binding_verified=verified,
    )


def _execute_vector(
    vector: dict[str, Any],
    *,
    known_prefixes: tuple[str, ...],
    index_cls: type[CanonicalRefIndex] = CanonicalRefIndex,
    parse_fn: Any = parse_canonical_ref,
    require_fn: Any = require_resolved_native_ref,
) -> None:
    op = vector["operation"]
    inp = vector["input"]
    exp = vector["expected"]

    if op == "parse":
        if exp["ok"]:
            parsed = parse_fn(inp["raw"], known_prefixes=known_prefixes)
            assert parsed.ns == exp["ns"], vector["id"]
            assert parsed.block == exp["block"], vector["id"]
            assert parsed.key == exp["key"], vector["id"]
            assert parsed.formatted == exp["formatted"], vector["id"]
        else:
            with pytest.raises(CanonicalRefError) as exc_info:
                parse_fn(inp["raw"], known_prefixes=known_prefixes)
            assert exc_info.value.kind == exp["error_kind"], vector["id"]
        return

    if op == "compare_distinct":
        a = parse_fn(inp["a"], known_prefixes=known_prefixes)
        b = parse_fn(inp["b"], known_prefixes=known_prefixes)
        assert (a == b) is exp["equal"], vector["id"]
        assert a.key == exp["a_key"], vector["id"]
        assert b.key == exp["b_key"], vector["id"]
        return

    if op == "index_register_and_lookup":
        index = index_cls(known_prefixes=known_prefixes)
        reg_error: CanonicalRefError | None = None
        for row in inp["entries"]:
            ref = ResolvedNativeRef(
                native_uid=row["native_uid"],
                canonical=parse_fn(row["raw"], known_prefixes=known_prefixes),
                source=row["source"],
            )
            try:
                index.register(ref, aliases=row.get("aliases", ()))
            except CanonicalRefError as exc:
                reg_error = exc
        if exp["ok"]:
            assert reg_error is None, vector["id"]
            resolved = index.resolve_native_uid(
                inp["lookup"], allow_bare_leaf=bool(inp.get("allow_bare_leaf", False))
            )
            assert resolved == exp["native_uid"], vector["id"]
        else:
            with pytest.raises(CanonicalRefError) as exc_info:
                index.resolve_native_uid(
                    inp["lookup"], allow_bare_leaf=bool(inp.get("allow_bare_leaf", False))
                )
            assert exc_info.value.kind == exp["error_kind"], vector["id"]
        return

    if op == "require_resolved":
        kind = inp["ref_kind"]
        if exp["ok"]:
            obj = ResolvedNativeRef(
                native_uid=inp["native_uid"],
                canonical=parse_fn(inp["raw"], known_prefixes=known_prefixes),
                source=inp["source"],
            )
            assert require_fn(obj) == exp["native_uid"], vector["id"]
        else:
            with pytest.raises(CanonicalRefError) as exc_info:
                if kind == "pending":
                    obj = PendingCreateRef(
                        canonical=parse_fn(inp["raw"], known_prefixes=known_prefixes)
                    )
                elif kind == "raw_string":
                    obj = inp["raw"]
                elif kind == "resolved":
                    obj = ResolvedNativeRef(
                        native_uid=inp["native_uid"],
                        canonical=parse_fn(inp["raw"], known_prefixes=known_prefixes),
                        source=inp["source"],
                    )
                else:
                    raise AssertionError(f"unsupported ref_kind: {kind}")
                require_fn(obj)
            assert exc_info.value.kind == exp["error_kind"], vector["id"]
        return

    raise AssertionError(f"unsupported conformance op: {op}")


def test_conformance_corpus_structure_and_prefix_parity() -> None:
    corpus = _load_corpus()
    assert corpus["version"] == 1
    vectors = corpus["vectors"]
    assert len(vectors) == 16
    assert tuple(corpus["known_prefixes"]) == KNOWN_REF_PREFIXES
    categories = {v["category"] for v in vectors}
    assert categories == {
        "prefix_and_embedded_colon",
        "ambiguity_collision",
        "pending_ref_sink",
        "cross_namespace_and_provenance",
    }


@pytest.mark.parametrize(
    "vector",
    _load_corpus()["vectors"],
    ids=lambda v: v["id"],
)
def test_conformance_vector_all_pass(vector: dict[str, Any]) -> None:
    prefixes = tuple(_load_corpus()["known_prefixes"])
    _execute_vector(vector, known_prefixes=prefixes)


# ---------------------------------------------------------------------------
# Control 1: Positive controls
# ---------------------------------------------------------------------------


def test_control1_positive_parsing_and_strict_apply_state_resolution() -> None:
    parsed_multi = parse_canonical_ref("keeper-drive:folders:a:b:c")
    assert parsed_multi == CanonicalRef(ns="keeper-drive", block="folders", key="a:b:c")
    assert parsed_multi.formatted == "keeper-drive:folders:a:b:c"

    parsed_single = parse_canonical_ref("keeper-msp:tenant-1")
    assert parsed_single == CanonicalRef(ns="keeper-msp", block="", key="tenant-1")
    assert parsed_single.prefix == "keeper-msp:"
    assert parsed_single.formatted == "keeper-msp:tenant-1"

    prefix, remainder = split_known_prefix("unknown:ns:x")
    assert (prefix, remainder) == ("", "unknown:ns:x")

    registry = ApplyStateRegistry()
    producer_ctx = _verified_ctx(folder_uid="PROD-FOLDER")
    consumer_ctx = _verified_ctx(folder_uid="CONS-FOLDER")
    producer = registry.for_scope(producer_ctx, "keeper-vault:records")
    producer.record_outcome(VerifiedOutcome("db:primary", "UID_REC_0001", "create"))

    consumer = registry.for_scope(consumer_ctx, "keeper-ksm:apps")
    consumer.admit_producer(producer_ctx, "keeper-vault:records")
    assert consumer.resolve_strict_native_ref("keeper-vault:records:db:primary") == "UID_REC_0001"
    # Unprefixed string containing ':' must never be guessed as a bare leaf.
    with pytest.raises(CanonicalRefError) as exc_info:
        consumer.resolve_strict_native_ref("db:primary", allow_bare_leaf=True)
    assert exc_info.value.kind == "unknown_prefix"

    producer.record_outcome(VerifiedOutcome("db-unique", "UID_REC_0002", "create"))
    assert consumer.resolve_strict_native_ref("db-unique", allow_bare_leaf=True) == "UID_REC_0002"


# ---------------------------------------------------------------------------
# Control 2: Negative controls
# ---------------------------------------------------------------------------


def test_control2_negative_apply_state_strict_sink_fails_closed(tmp_path: Path) -> None:
    unscoped = ApplyStateRegistry()
    unscoped.record_outcome(VerifiedOutcome("keeper-vault:records:db", "UID_LEGACY", "create"))
    with pytest.raises(CanonicalRefError) as exc_info:
        unscoped.resolve_strict_native_ref("db")
    assert exc_info.value.kind == "invalid_source"

    v1_path = tmp_path / "v1.json"
    v1_path.write_text(json.dumps({"version": 1, "mappings": {"db": "UID_V1"}}), encoding="utf-8")
    loaded = ApplyStateRegistry.load(v1_path)
    with pytest.raises(CanonicalRefError) as exc_info:
        loaded.resolve_strict_native_ref("db")
    assert exc_info.value.kind == "invalid_source"

    unbound = loaded.for_scope(_verified_ctx(verified=False), "keeper-vault:records")
    unbound.record_outcome(VerifiedOutcome("db", "UID_UNBOUND", "create"))
    with pytest.raises(CanonicalRefError) as exc_info:
        unbound.resolve_strict_native_ref("keeper-vault:records:db")
    assert exc_info.value.kind == "invalid_source"

    # Cross-namespace bare-leaf collision inside a verified scoped view fails closed.
    reg = ApplyStateRegistry()
    ctx = _verified_ctx()
    prod_vault = reg.for_scope(ctx, "keeper-vault:records")
    prod_vault.record_outcome(VerifiedOutcome("shared", "UID_VAULT_1", "create"))
    prod_pam = reg.for_scope(ctx, "keeper-pam:resources")
    prod_pam.record_outcome(VerifiedOutcome("shared", "UID_PAM_1", "create"))
    prod_pam.admit_producer(ctx, "keeper-vault:records")

    with pytest.raises(CanonicalRefError) as exc_info:
        prod_pam.resolve_strict_native_ref("shared", allow_bare_leaf=True)
    assert exc_info.value.kind == "ambiguous_ref"

    with pytest.raises(CanonicalRefError) as exc_info:
        prod_pam.resolve_strict_native_ref("shared", allow_bare_leaf=False)
    assert exc_info.value.kind == "ambiguous_ref"

    with pytest.raises(CanonicalRefError) as exc_info:
        prod_pam.resolve_strict_native_ref("keeper-pam:resources:missing")
    assert exc_info.value.kind == "unresolved_ref"

    with pytest.raises(CanonicalRefError) as exc_info:
        prod_pam.resolve_strict_native_ref("unknown:ns:x")
    assert exc_info.value.kind == "unknown_prefix"

    assert prod_pam.resolve_strict_native_ref("keeper-vault:records:shared") == "UID_VAULT_1"
    assert prod_pam.resolve_strict_native_ref("keeper-pam:resources:shared") == "UID_PAM_1"


# ---------------------------------------------------------------------------
# Control 3: Ablation A — skipping caller-side checks still fails closed
# ---------------------------------------------------------------------------


def test_control3_ablation_a_bypassed_caller_checks_still_fail_closed() -> None:
    # Raw caller skips prefix check and passes unknown/empty/control refs straight through.
    for bad in ("", "   ", "keeper-drive:folders:", "unknown:ns:x", "keeper-vault:records:a\x00b"):
        with pytest.raises(CanonicalRefError):
            parse_canonical_ref(bad)

    # Caller skips ResolvedNativeRef check and passes PendingCreateRef or raw string.
    pending = PendingCreateRef(canonical=parse_canonical_ref("keeper-vault:records:uncreated"))
    with pytest.raises(CanonicalRefError) as exc_info:
        require_resolved_native_ref(pending)
    assert exc_info.value.kind == "unresolved_ref"

    for raw in ("uncreated", "keeper-vault:records:uncreated", None, 42):
        with pytest.raises(CanonicalRefError) as exc_info:
            require_resolved_native_ref(raw)
        assert exc_info.value.kind == "invalid_type"

    # Tampered ResolvedNativeRef instance still fails closed inside require_resolved_native_ref.
    tampered = ResolvedNativeRef(
        native_uid="UID_OK_0001",
        canonical=parse_canonical_ref("keeper-vault:records:ok"),
        source="discovered",
    )
    object.__setattr__(tampered, "source", "legacy_bare_leaf")
    with pytest.raises(CanonicalRefError) as exc_info:
        require_resolved_native_ref(tampered)
    assert exc_info.value.kind == "invalid_source"


# ---------------------------------------------------------------------------
# Control 4: Ablation B — weakening index/prefix rules breaks corpus vectors
# ---------------------------------------------------------------------------


def test_control4_ablation_b_weakened_index_and_rsplit_fail_vectors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    corpus = _load_corpus()
    prefixes = tuple(corpus["known_prefixes"])
    by_id = {v["id"]: v for v in corpus["vectors"]}

    class WeakOverwriteIndex(CanonicalRefIndex):
        def register(self, ref: ResolvedNativeRef, *, aliases: Any = ()) -> None:
            self._by_canonical[ref.canonical] = ref
            self._by_leaf[ref.canonical.key] = [ref.canonical]
            for alias in aliases:
                self._by_alias[alias] = [ref.canonical]

        def lookup(
            self,
            target: CanonicalRef | str,
            *,
            allow_bare_leaf: bool = False,
        ) -> ResolvedNativeRef:
            if isinstance(target, str) and not split_known_prefix(target)[0]:
                if target in self._by_alias:
                    return self._by_canonical[self._by_alias[target][0]]
                if target in self._by_leaf:
                    return self._by_canonical[self._by_leaf[target][0]]
            return super().lookup(target, allow_bare_leaf=allow_bare_leaf)

    for vid in ("CR-05", "CR-06", "CR-07"):
        with pytest.raises((AssertionError, pytest.fail.Exception)):
            _execute_vector(by_id[vid], known_prefixes=prefixes, index_cls=WeakOverwriteIndex)
            raise AssertionError(f"{vid} unexpectedly passed under WeakOverwriteIndex")

    def weak_rsplit_parse(
        raw: str, *, known_prefixes: tuple[str, ...] = KNOWN_REF_PREFIXES
    ) -> CanonicalRef:
        leaf = raw.rsplit(":", 1)[-1]
        return CanonicalRef(ns="any", block="any", key=leaf)

    monkeypatch.setattr(cr, "parse_canonical_ref", weak_rsplit_parse)
    for vid in ("CR-01", "CR-02", "CR-03"):
        with pytest.raises((AssertionError, pytest.fail.Exception)):
            _execute_vector(by_id[vid], known_prefixes=prefixes, parse_fn=weak_rsplit_parse)
