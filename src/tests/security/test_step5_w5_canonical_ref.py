"""Step 5 Wave 5 holdouts: atomic CanonicalRefIndex, alias/leaf invariants, wiring, unique keys."""

from __future__ import annotations

import types
from collections.abc import Iterator
from typing import Any

import pytest

from keeper_manifest.core.canonical_ref import (
    ALL_REF_PREFIXES,
    DOMAIN_EXTRA_REF_PREFIXES,
    KNOWN_REF_PREFIXES,
    CanonicalRef,
    CanonicalRefError,
    CanonicalRefIndex,
    PendingCreateRef,
    ResolvedNativeRef,
    canonical_key_leaf,
    canonical_ref_key,
    parse_canonical_ref,
    require_resolved_native_ref,
)
from keeper_manifest.core.domains.pam import (
    models_privileged_access,
    models_saas_rotation,
    models_tunnel,
)
from keeper_manifest.core.domains.workflow import models_workflow, workflow_diff, workflow_gate_diff
from keeper_manifest.providers import mock_family_apply
from keeper_manifest.providers._commander.rotation import _rotation_config_ref
from keeper_manifest.providers._commander_mixins.keeper_ksm_governance import (
    KeeperKsmGovernanceMixin,
)
from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap_governance import (
    MspTargetAdminBootstrapGovernanceMixin,
)
from keeper_manifest.providers._gateway._contracts_vault import VaultRecordUpdateIntent
from keeper_manifest.providers._gateway.authority import IntentAuthorityIssuer
from keeper_manifest.providers._gateway.scope import startup_scope_from_params
from keeper_manifest.providers._write_leases import issue_provider_evidence, issue_write_lease


def _resolved(raw: str, uid: str, *, source: str = "discovered") -> ResolvedNativeRef:
    return ResolvedNativeRef(
        native_uid=uid,
        canonical=parse_canonical_ref(raw, known_prefixes=ALL_REF_PREFIXES),
        source=source,  # type: ignore[arg-type]
    )


def _snapshot(index: CanonicalRefIndex) -> dict[str, Any]:
    return {
        "by_canonical": dict(index._by_canonical),
        "ambiguous_canonical": set(index._ambiguous_canonical),
        "by_leaf": {k: list(v) for k, v in index._by_leaf.items()},
        "by_alias": {k: list(v) for k, v in index._by_alias.items()},
        "ambiguous_bare": set(index._ambiguous_bare),
    }


class TestAtomicCanonicalRefIndex:
    def test_late_invalid_alias_leaves_zero_state_and_allows_retry(self) -> None:
        index = CanonicalRefIndex()
        ref = _resolved("keeper-drive:folders:alpha", "UID_ALPHA")
        before = _snapshot(index)

        with pytest.raises(CanonicalRefError) as exc_info:
            index.register(ref, aliases=("good-alias", "bad alias"))
        assert exc_info.value.kind == "invalid_ref"
        assert _snapshot(index) == before

        with pytest.raises(CanonicalRefError) as lookup_exc:
            index.lookup("keeper-drive:folders:alpha")
        assert lookup_exc.value.kind == "unresolved_ref"

        with pytest.raises(CanonicalRefError) as alias_exc:
            index.lookup("good-alias")
        assert alias_exc.value.kind == "unresolved_ref"

        # Clean retry succeeds with no poisoned tombstone.
        index.register(ref, aliases=("good-alias",))
        assert index.resolve_native_uid("keeper-drive:folders:alpha") == "UID_ALPHA"
        assert index.resolve_native_uid("good-alias") == "UID_ALPHA"

    def test_throwing_alias_iterator_leaves_zero_state(self) -> None:
        index = CanonicalRefIndex()
        ref = _resolved("keeper-vault:records:rec1", "UID_REC1")
        before = _snapshot(index)

        def _boom() -> Iterator[str]:
            yield "ok-alias"
            raise RuntimeError("iterator exploded")

        with pytest.raises(RuntimeError, match="iterator exploded"):
            index.register(ref, aliases=_boom())
        assert _snapshot(index) == before

        index.register(ref, aliases=("ok-alias",))
        assert index.resolve_native_uid("ok-alias") == "UID_REC1"

    def test_repeated_alias_same_canonical_is_deduped(self) -> None:
        index = CanonicalRefIndex()
        ref = _resolved("keeper-drive:files:doc1", "UID_DOC1")
        index.register(ref, aliases=("dup", "dup", "other"))
        assert index.resolve_native_uid("dup") == "UID_DOC1"
        assert index.resolve_native_uid("other") == "UID_DOC1"

    def test_single_string_aliases_rejected_atomically(self) -> None:
        index = CanonicalRefIndex()
        ref = _resolved("keeper-drive:files:doc1", "UID_DOC1")
        before = _snapshot(index)

        with pytest.raises(CanonicalRefError) as exc_info:
            index.register(ref, aliases="oops")
        assert exc_info.value.kind == "invalid_type"
        assert _snapshot(index) == before

    def test_duplicate_canonical_with_invalid_alias_does_not_tombstone_existing(self) -> None:
        index = CanonicalRefIndex()
        ref = _resolved("keeper-drive:folders:alpha", "UID_ALPHA")
        index.register(ref, aliases=("ok",))
        before = _snapshot(index)

        with pytest.raises(CanonicalRefError) as exc_info:
            index.register(ref, aliases=("ok", "bad alias"))
        assert exc_info.value.kind == "invalid_ref"
        assert _snapshot(index) == before
        assert index.resolve_native_uid("keeper-drive:folders:alpha") == "UID_ALPHA"

    def test_valid_duplicate_canonical_tombstones_entry(self) -> None:
        index = CanonicalRefIndex()
        ref1 = _resolved("keeper-drive:folders:alpha", "UID_1")
        ref2 = _resolved("keeper-drive:folders:alpha", "UID_2")
        index.register(ref1)

        with pytest.raises(CanonicalRefError) as exc_info:
            index.register(ref2)
        assert exc_info.value.kind == "ambiguous_ref"

        with pytest.raises(CanonicalRefError) as lookup_exc:
            index.lookup("keeper-drive:folders:alpha")
        assert lookup_exc.value.kind == "ambiguous_ref"

    def test_valid_alias_collision_across_distinct_refs_fails_closed(self) -> None:
        index = CanonicalRefIndex()
        index.register(_resolved("keeper-drive:folders:one", "UID_1"), aliases=("shared-alias",))
        index.register(_resolved("keeper-drive:folders:two", "UID_2"), aliases=("shared-alias",))

        with pytest.raises(CanonicalRefError) as exc_info:
            index.lookup("shared-alias")
        assert exc_info.value.kind == "ambiguous_ref"

        assert index.resolve_native_uid("keeper-drive:folders:one") == "UID_1"
        assert index.resolve_native_uid("keeper-drive:folders:two") == "UID_2"


class TestAliasLeafShadowingInvariants:
    def test_alias_with_colon_or_canonical_shape_rejected_atomically(self) -> None:
        index = CanonicalRefIndex()
        ref_a = _resolved("keeper-drive:files:A", "UID_A")
        ref_b = _resolved("keeper-drive:files:B", "UID_B")
        index.register(ref_b)
        before = _snapshot(index)

        for bad_alias in ("keeper-drive:files:B", "ns:key", ":leading", "trailing:"):
            with pytest.raises(CanonicalRefError) as exc_info:
                index.register(ref_a, aliases=("safe", bad_alias))
            assert exc_info.value.kind == "invalid_ref"
            assert _snapshot(index) == before

        # Full canonical lookup for files:B remains unaffected.
        assert index.resolve_native_uid("keeper-drive:files:B") == "UID_B"
        # Retry with clean alias succeeds.
        index.register(ref_a, aliases=("safe",))
        assert index.resolve_native_uid("safe") == "UID_A"

    def test_alias_vs_leaf_order_1_tombstones_shared_bare_key(self) -> None:
        index = CanonicalRefIndex()
        index.register(_resolved("keeper-drive:files:A", "UID_A"), aliases=("B",))
        index.register(_resolved("keeper-drive:files:B", "UID_B"))

        for allow_bare in (False, True):
            with pytest.raises(CanonicalRefError) as exc_info:
                index.lookup("B", allow_bare_leaf=allow_bare)
            assert exc_info.value.kind == "ambiguous_ref"

        # Full canonical refs still resolve cleanly.
        assert index.resolve_native_uid("keeper-drive:files:A") == "UID_A"
        assert index.resolve_native_uid("keeper-drive:files:B") == "UID_B"

    def test_leaf_vs_alias_order_2_tombstones_shared_bare_key(self) -> None:
        index = CanonicalRefIndex()
        index.register(_resolved("keeper-drive:files:B", "UID_B"))
        index.register(_resolved("keeper-drive:files:A", "UID_A"), aliases=("B",))

        for allow_bare in (False, True):
            with pytest.raises(CanonicalRefError) as exc_info:
                index.lookup("B", allow_bare_leaf=allow_bare)
            assert exc_info.value.kind == "ambiguous_ref"

        assert index.resolve_native_uid("keeper-drive:files:A") == "UID_A"
        assert index.resolve_native_uid("keeper-drive:files:B") == "UID_B"

    def test_same_canonical_alias_matching_own_leaf_is_benign(self) -> None:
        index = CanonicalRefIndex()
        index.register(_resolved("keeper-drive:files:self", "UID_SELF"), aliases=("self",))
        assert index.resolve_native_uid("self") == "UID_SELF"
        assert index.resolve_native_uid("self", allow_bare_leaf=True) == "UID_SELF"


class TestCanonicalRefHelpersAndWiring:
    def test_embedded_colons_preserved_and_unknown_prefixes_rejected(self) -> None:
        assert canonical_ref_key("keeper-drive:folders:a:b") == "a:b"
        assert canonical_ref_key("keeper-drive:folders:a:b:c") == "a:b:c"
        assert canonical_ref_key("keeper-privileged-access:users:ns:alice") == "ns:alice"
        assert canonical_ref_key("keeper-saas-rotation:rotations:env:okta") == "env:okta"
        assert canonical_ref_key("keeper-tunnel:tunnels:region:ssh") == "region:ssh"
        assert canonical_ref_key("keeper-workflow:approvers:team:lead") == "team:lead"
        assert canonical_ref_key("pam-environment:gateways:eu:gw1") == "eu:gw1"
        assert canonical_ref_key("bare-leaf") == "bare-leaf"
        assert canonical_key_leaf("alpha:shared") == "shared"

        with pytest.raises(CanonicalRefError) as exc_info:
            canonical_ref_key("unknown-ns:folders:a:b")
        assert exc_info.value.kind == "unknown_prefix"

        with pytest.raises(CanonicalRefError) as bare_exc:
            canonical_ref_key("bare-leaf", allow_bare=False)
        assert bare_exc.value.kind == "unknown_prefix"

        # Core corpus prefix tuple remains unchanged.
        assert set(KNOWN_REF_PREFIXES).isdisjoint(DOMAIN_EXTRA_REF_PREFIXES)
        assert ALL_REF_PREFIXES == KNOWN_REF_PREFIXES + DOMAIN_EXTRA_REF_PREFIXES

    def test_domain_ref_helpers_preserve_embedded_colons_and_reject_unknown(self) -> None:
        assert models_privileged_access._ref_uid("keeper-privileged-access:users:a:b") == "a:b"
        assert models_saas_rotation._ref_uid("keeper-saas-rotation:rotations:a:b") == "a:b"
        assert models_tunnel._ref_uid("keeper-tunnel:tunnels:a:b") == "a:b"
        assert models_workflow._workflow_uid_ref("keeper-workflow:workflows:a:b") == "a:b"
        assert models_workflow._approver_uid_ref("keeper-workflow:approvers:a:b") == "a:b"
        assert workflow_diff._ref_leaf("keeper-workflow:approvers:a:b") == "a:b"
        assert workflow_gate_diff._ref_leaf("pam-environment:pam_configurations:a:b") == "a:b"
        assert mock_family_apply._ref_leaf("keeper-vault:records:a:b") == "a:b"

        for fn in (
            models_privileged_access._ref_uid,
            models_saas_rotation._ref_uid,
            models_tunnel._ref_uid,
            models_workflow._workflow_uid_ref,
            workflow_diff._ref_leaf,
            workflow_gate_diff._ref_leaf,
            mock_family_apply._ref_leaf,
        ):
            with pytest.raises(CanonicalRefError) as exc_info:
                fn("bogus:prefix:x")
            assert exc_info.value.kind == "unknown_prefix"

    def test_pending_create_ref_rejected_at_mutation_sinks(self) -> None:
        pending = PendingCreateRef(CanonicalRef(ns="keeper-vault", block="folders", key="new-f"))
        assert pending.formatted == "pending-create:keeper-vault:folders:new-f"

        with pytest.raises(CanonicalRefError) as exc_info:
            require_resolved_native_ref(pending)
        assert exc_info.value.kind == "unresolved_ref"

        with pytest.raises(CanonicalRefError) as type_exc:
            require_resolved_native_ref("FOLDER_UID")
        assert type_exc.value.kind == "invalid_type"

        # Gateway _issue rejects PendingCreateRef on a write contract.
        from keeper_manifest.core.boundaries.identity import verify_numeric_id_first

        params = types.SimpleNamespace(
            enterprise_id="tenant-a",
            user="owner@example.com",
            mc_id="mc-a",
        )
        scope = startup_scope_from_params(params)
        ev = issue_provider_evidence(
            tenant_id=scope.tenant_id,
            mc_context_id=scope.mc_context_id,
            resource_type="record",
            native_uid="REC1",
            observed_revision="1",
            owner_proof=True,
        )
        target = verify_numeric_id_first(
            [{"id": "REC1", "name": "r"}],
            id_key=lambda r: r["id"],
            name_key=lambda r: r["name"],
            evidence=ev,
            target_id="REC1",
        )
        lease = issue_write_lease(target, "update")
        intent = VaultRecordUpdateIntent(
            target_uid="REC1",
            expected_title="renamed",
            target_mc=scope.mc_context_id,
        )
        with pytest.raises(CanonicalRefError) as gw_exc:
            IntentAuthorityIssuer._issue(
                intent,
                issuer_kind="prepared_plan",
                canonical_bytes=b"{}",
                params=params,
                scope=scope,
                lease=lease,
                observed_revision="1",
                target_id_override=pending,
            )
        assert gw_exc.value.kind == "unresolved_ref"


class TestUniqueUidRefLookups:
    def test_rotation_config_ref_rejects_duplicate_uid_ref(self) -> None:
        source = {
            "pam_configurations": [
                {"uid_ref": "cfg.dup", "title": "First"},
                {"uid_ref": "cfg.dup", "title": "Second"},
            ]
        }
        with pytest.raises(ValueError, match="ambiguous"):
            _rotation_config_ref(source, {"pam_configuration_uid_ref": "cfg.dup"})

    def test_ksm_governance_rejects_duplicate_uid_ref(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "keeper_manifest.governance.proposals.propose_rotation",
            lambda record_uid, md, reason="": {"plan": [], "receipt": {}, "applied": False},
        )
        mixin = KeeperKsmGovernanceMixin()
        md = {
            "records": [
                {"uid_ref": "rec.dup", "target_mc": "mc-1"},
                {"uid_ref": "rec.dup", "target_mc": "mc-2"},
            ]
        }
        with pytest.raises(ValueError, match="ambiguous"):
            mixin.propose_rotation("rec.dup", manifest_data=md)

    def test_msp_bootstrap_governance_rejects_duplicate_uid_ref(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "keeper_manifest.governance.proposals.propose_rotation",
            lambda record_uid, md, reason="": {"plan": [], "receipt": {}, "applied": False},
        )
        mixin = MspTargetAdminBootstrapGovernanceMixin()
        md = {
            "records": [
                {"uid_ref": "rec.dup", "admin": True},
                {"uid_ref": "rec.dup", "admin": False},
            ]
        }
        with pytest.raises(ValueError, match="ambiguous"):
            mixin.propose_rotation("rec.dup", manifest_data=md)
