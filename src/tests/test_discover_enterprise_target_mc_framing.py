"""``discover_enterprise`` ``target_mc`` framing tests - Phase E gap closure.

Background
----------
Phase D apply revealed that ``discover_enterprise()`` always runs at the
MSP-parent session scope regardless of ``manifest.target_mc``. The
apply path already wraps the inner apply in ``_with_mc_context`` when
``manifest.target_mc`` is set (see ``apply_enterprise_plan``), but
plan-time ``discover_enterprise`` runs unconditionally against the
MSP-parent session - producing a "false-CREATE + MSP-parent-skip-row"
plan output.

These tests pin the contract for the discover-side fix:

1. When ``manifest.target_mc`` is set on a ``keeper-enterprise.v1`` plan
   path, the discover invocation runs inside ``_with_mc_context`` so the
   underlying ``EnterpriseInfoCommand`` executes against MC-scoped
   ``KeeperParams`` (mirrors :meth:`apply_enterprise_plan`).
2. When ``target_mc`` is unset, discover runs against the MSP/direct
   session params and ``_with_mc_context`` is NOT invoked.
3. Dry-run short-circuits the switch (mirrors apply_enterprise_plan
   dry-run semantics) - no live Commander tenant state is touched.
4. Integration-shaped: when discover only returns MC-scope objects (no
   MSP-parent leakage), the resulting plan emits no MSP-parent skip
   rows (the symptom diagnosed in
   ``demo/msp-lab/evidence/12-phase-d-plan-summary-2026-05-14.md``).
"""

from __future__ import annotations

from typing import Any

import pytest

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.models_enterprise import EnterpriseManifestV1
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers.commander_cli import CommanderCliProvider


def _provider(monkeypatch: pytest.MonkeyPatch, msp_params: object) -> CommanderCliProvider:
    """Build a CommanderCliProvider with auth + version checks neutered for unit tests."""
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(provider, "_get_keeper_params", lambda: msp_params)
    monkeypatch.setattr(provider, "_with_keeper_session_refresh", lambda operation: operation())
    return provider


def test_discover_enterprise_wraps_in_mc_context_when_target_mc_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When manifest.target_mc is set, plan-time discover must run inside _with_mc_context.

    Asserts the switch is called with the manifest's target_mc value AND that the inner
    discover received the MC-scoped params (not msp_params) - proving the params actually
    reach the in-process EnterpriseInfoCommand call.
    """
    msp_params = object()
    mc_params_obj = object()
    switch_calls: list[str | int] = []
    discover_params_seen: list[Any] = []

    def fake_with_mc_context(mc: str | int, fn: Any) -> Any:
        switch_calls.append(mc)
        return fn(mc_params_obj)

    def fake_discover(*, mc_params: Any | None = None) -> dict[str, Any]:
        discover_params_seen.append(mc_params)
        return {"nodes": [], "users": [], "roles": [], "teams": []}

    provider = _provider(monkeypatch, msp_params)
    monkeypatch.setattr(provider, "_with_mc_context", fake_with_mc_context)
    monkeypatch.setattr(provider, "discover_enterprise", fake_discover)

    manifest = EnterpriseManifestV1.model_validate(
        {"schema": "keeper-enterprise.v1", "target_mc": 329108}
    )

    out = provider.discover_enterprise_for_target_mc(manifest.target_mc, dry_run=False)

    assert switch_calls == [329108], "target_mc must route through _with_mc_context"
    assert discover_params_seen == [mc_params_obj], (
        "discover must run with MC-scoped params from the switch, not msp_params"
    )
    assert out == {"nodes": [], "users": [], "roles": [], "teams": []}


def test_discover_enterprise_does_not_wrap_when_target_mc_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When manifest.target_mc is None, no switch happens and discover uses MSP/direct params."""
    msp_params = object()
    discover_params_seen: list[Any] = []

    def _must_not_switch(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("_with_mc_context must not run when target_mc is unset")

    def fake_discover(*, mc_params: Any | None = None) -> dict[str, Any]:
        discover_params_seen.append(mc_params)
        return {"nodes": [], "users": [], "roles": [], "teams": []}

    provider = _provider(monkeypatch, msp_params)
    monkeypatch.setattr(provider, "_with_mc_context", _must_not_switch)
    monkeypatch.setattr(provider, "discover_enterprise", fake_discover)

    manifest = EnterpriseManifestV1.model_validate({"schema": "keeper-enterprise.v1"})
    assert manifest.target_mc is None

    out = provider.discover_enterprise_for_target_mc(manifest.target_mc, dry_run=False)

    assert discover_params_seen == [None], (
        "no target_mc → discover called with mc_params=None (MSP/direct path)"
    )
    assert out == {"nodes": [], "users": [], "roles": [], "teams": []}


def test_discover_enterprise_dry_run_with_target_mc_does_not_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dry-run short-circuits the switch - mirrors apply_enterprise_plan dry-run semantics.

    The plan command itself is not "dry-run" (plan does live discover), but for symmetry
    with ``apply_enterprise_plan`` we expose a dry_run kwarg so callers can opt out of the
    MC switch (e.g. unit tests, mock provider paths). When dry_run=True, no
    ``SwitchToMcCommand`` runs; discover falls through to MSP/direct params.
    """
    msp_params = object()
    discover_params_seen: list[Any] = []

    def _must_not_switch(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("_with_mc_context must not run when dry_run=True")

    def fake_discover(*, mc_params: Any | None = None) -> dict[str, Any]:
        discover_params_seen.append(mc_params)
        return {"nodes": [], "users": [], "roles": [], "teams": []}

    provider = _provider(monkeypatch, msp_params)
    monkeypatch.setattr(provider, "_with_mc_context", _must_not_switch)
    monkeypatch.setattr(provider, "discover_enterprise", fake_discover)

    manifest = EnterpriseManifestV1.model_validate(
        {"schema": "keeper-enterprise.v1", "target_mc": 329108}
    )

    out = provider.discover_enterprise_for_target_mc(manifest.target_mc, dry_run=True)

    assert discover_params_seen == [None], (
        "dry_run=True must skip the MC switch and use MSP/direct params"
    )
    assert out == {"nodes": [], "users": [], "roles": [], "teams": []}


def test_plan_against_target_mc_does_not_emit_msp_parent_skip_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Integration-shaped: framed-discover output → plan with no MSP-parent skip rows.

    Pre-fix the plan emitted 1×CREATE + 8×skip rows (the 8 skips are MSP-parent
    enterprise objects: 2 nodes, 1 user, 4 roles, 1 team - see evidence file
    ``14-commander-plan-acme-corp-admin-postfix-2026-05-14.json``). Post-fix the framed
    discover returns ONLY MC-scope objects (here: a minimal MC root node with no leakage),
    so the plan should report exactly 1×CREATE + 0×skip rows for the MSP-parent uid_refs.
    """
    msp_params = object()
    mc_params_obj = object()

    def fake_with_mc_context(mc: str | int, fn: Any) -> Any:
        return fn(mc_params_obj)

    mc_only_live = {
        "nodes": [
            {
                "uid_ref": "node.999000",
                "name": "acme-corp root",
                "keeper_uid": "999000",
            }
        ],
        "users": [],
        "roles": [],
        "teams": [],
    }

    def fake_discover(*, mc_params: Any | None = None) -> dict[str, Any]:
        assert mc_params is mc_params_obj, "fake discover must run inside the MC switch"
        return mc_only_live

    provider = _provider(monkeypatch, msp_params)
    monkeypatch.setattr(provider, "_with_mc_context", fake_with_mc_context)
    monkeypatch.setattr(provider, "discover_enterprise", fake_discover)

    manifest = EnterpriseManifestV1.model_validate(
        {
            "schema": "keeper-enterprise.v1",
            "target_mc": 329108,
            "users": [
                {
                    "uid_ref": "acme-corp-admin",
                    "email": "admin+acme-corp-admin@acme.com",
                    "name": "Acme Corp Admin",
                }
            ],
        }
    )

    live_enterprise = provider.discover_enterprise_for_target_mc(manifest.target_mc, dry_run=False)
    changes = compute_enterprise_diff(manifest, live_enterprise, manifest_name="acme-corp")

    msp_parent_uid_refs = {
        "node.1403011196780546",
        "user.1403011196780547",
        "role.1403011196780548",
        "role.1403011196780549",
        "role.1403011196780551",
        "role.1403011196780552",
        "team.1403011196780553",
        "node.1403011196780550",
    }
    skip_uid_refs = {c.uid_ref for c in changes if c.kind is ChangeKind.SKIP}
    create_count = sum(1 for c in changes if c.kind is ChangeKind.CREATE)
    msp_parent_in_skips = msp_parent_uid_refs & skip_uid_refs

    assert create_count == 1, "manifest declares one admin user → plan must emit one CREATE"
    assert msp_parent_in_skips == set(), (
        f"framed discover must not surface MSP-parent skip rows, found: {msp_parent_in_skips}"
    )
