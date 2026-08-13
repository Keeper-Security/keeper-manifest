"""Regression tests for Commander discover stubs promoted to explicit gaps."""

from __future__ import annotations

import pytest

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_mixins.compliance import _ComplianceMixin


@pytest.mark.parametrize(
    "method_name,expected",
    [
        ("discover_compliance_m", "no Commander compliance-bundle API"),
        ("discover_cmmc", "no Commander CMMC API"),
        ("discover_dora", "no Commander DORA API"),
    ],
)
def test_compliance_discover_upstream_gap_raises_capability_error(
    method_name: str,
    expected: str,
) -> None:
    """Compliance framework discovery must expose upstream gaps explicitly."""
    with pytest.raises(CapabilityError) as exc_info:
        getattr(_ComplianceMixin(), method_name)({})

    assert expected in str(exc_info.value)
