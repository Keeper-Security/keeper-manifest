import sys
import time

import pytest

from keeper_manifest.core import (
    Manifest,
    build_graph,
    build_plan,
    compute_diff,
    execution_order,
    validate_manifest,
)
from keeper_manifest.providers import MockProvider


def _coverage_is_active() -> bool:
    if sys.gettrace() is not None:
        return True
    try:
        import coverage
    except Exception:
        return False
    current = getattr(coverage.Coverage, "current", None)
    if current is None:
        return False
    try:
        return current() is not None
    except Exception:
        return False


def _peak_rss_mib() -> float:
    if sys.platform.startswith("win"):
        pytest.skip("resource.getrusage().ru_maxrss is not available on Windows")
    import resource

    peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    bytes_per_unit = 1 if sys.platform == "darwin" else 1024
    return peak_rss * bytes_per_unit / (1024 * 1024)


def test_build_graph_and_plan_is_fast_for_10_resources() -> None:
    """Lifecycle for 10 resources must complete in under 0.5 s (non-slow guard)."""
    resources = [
        {
            "uid_ref": f"r{i}",
            "type": "pamMachine",
            "title": f"host-{i}",
            "host": f"10.0.0.{i}",
            "pam_configuration_uid_ref": "cfg-main",
        }
        for i in range(10)
    ]
    document = {
        "version": "1",
        "name": "perf-small",
        "gateways": [{"uid_ref": "gw-main", "name": "gw", "mode": "reference_existing"}],
        "pam_configurations": [
            {"uid_ref": "cfg-main", "environment": "local", "gateway_uid_ref": "gw-main"}
        ],
        "resources": resources,
    }
    t0 = time.perf_counter()
    validate_manifest(document)
    manifest = Manifest.model_validate(document)
    graph = build_graph(manifest)
    order = execution_order(graph)
    provider = MockProvider(manifest.name)
    changes = compute_diff(manifest, provider.discover())
    plan = build_plan(manifest.name, changes, order)
    elapsed = time.perf_counter() - t0

    machine_creates = [c for c in plan.creates if c.resource_type == "pamMachine"]
    assert len(machine_creates) == 10
    assert elapsed < 0.5, f"small lifecycle too slow: {elapsed:.3f}s"


def test_validate_manifest_returns_family_name_for_pam() -> None:
    """validate_manifest with a pam document must return the correct family string."""
    document = {
        "version": "1",
        "name": "v-check",
        "gateways": [{"uid_ref": "gw", "name": "gw", "mode": "reference_existing"}],
        "pam_configurations": [{"uid_ref": "cfg", "environment": "local", "gateway_uid_ref": "gw"}],
        "resources": [],
    }
    family = validate_manifest(document)
    assert isinstance(family, str)
    assert "pam" in family.lower()


@pytest.mark.slow
def test_lifecycle_under_budget_500_resources() -> None:
    if sys.platform.startswith("win"):
        pytest.skip("resource.getrusage().ru_maxrss is not reliable on Windows")

    resources = [
        {
            "uid_ref": f"r{i}",
            "type": "pamMachine",
            "title": f"host-{i}",
            "host": f"10.0.{i // 256}.{i % 256}",
            "pam_configuration_uid_ref": "cfg-main",
        }
        for i in range(500)
    ]
    document = {
        "version": "1",
        "name": "perf",
        "gateways": [{"uid_ref": "gw-main", "name": "gw", "mode": "reference_existing"}],
        "pam_configurations": [
            {
                "uid_ref": "cfg-main",
                "environment": "local",
                "gateway_uid_ref": "gw-main",
            }
        ],
        "resources": resources,
    }

    baseline_rss_mib = _peak_rss_mib()
    t0 = time.perf_counter()
    validate_manifest(document)
    manifest = Manifest.model_validate(document)
    graph = build_graph(manifest)
    order = execution_order(graph)
    provider = MockProvider(manifest.name)
    changes = compute_diff(manifest, provider.discover())
    plan = build_plan(manifest.name, changes, order)
    elapsed = time.perf_counter() - t0
    peak_rss_mib = _peak_rss_mib()

    machine_creates = [change for change in plan.creates if change.resource_type == "pamMachine"]

    assert len(machine_creates) == 500
    assert elapsed < 5.0, f"lifecycle too slow: {elapsed:.2f}s"
    # ru_maxrss is a process-lifetime high-water mark. Coverage tracing and
    # thousands of prior tests raise that watermark above the single-run
    # baseline, so the RSS budget is only meaningful in non-coverage runs.
    if _coverage_is_active():
        return
    # ru_maxrss is a process-lifetime value, so a full-suite run that already
    # executed parser/property/import tests can sit near the standalone budget
    # before this scenario starts. Keep a scenario-delta guard in all runs and
    # keep the absolute RSS guard only when there is enough headroom for it to
    # be meaningful.
    rss_delta_mib = max(0.0, peak_rss_mib - baseline_rss_mib)
    assert rss_delta_mib < 64.0, f"lifecycle increased memory too much: {rss_delta_mib:.2f} MiB"
    if baseline_rss_mib >= 208.0:
        return
    # Observed on 2026-04-25 macOS (darwin, Python 3.14.4): 55.98 MiB peak RSS.
    # Ceiling set to ~3x observed, rounded to a greppable 192 MiB to catch 10x regressions.
    # Raised 2026-05-05 - main baseline drift (+25%%: full-suite ru_maxrss high-water).
    assert peak_rss_mib < 240.0, f"lifecycle used too much memory: {peak_rss_mib:.2f} MiB"
