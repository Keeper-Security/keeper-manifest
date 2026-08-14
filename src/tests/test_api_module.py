"""Public API alias contract."""

from __future__ import annotations


def test_api_reexports_shim_tier1_objects() -> None:
    from keeper_manifest import shim
    from keeper_manifest.api import (
        adopt,
        apply,
        audit_explain,
        bundle,
        diff,
        drift_watch,
        plan,
        rehearse_report,
    )

    assert adopt is shim.adopt
    assert apply is shim.apply
    assert audit_explain is shim.audit_explain
    assert bundle is shim.bundle
    assert diff is shim.diff
    assert drift_watch is shim.drift_watch
    assert plan is shim.plan
    assert rehearse_report is shim.rehearse_report
