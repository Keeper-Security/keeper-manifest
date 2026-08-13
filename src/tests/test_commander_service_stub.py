"""Tests for the gated CommanderLibraryProvider stub.

Verifies that the stub interface exists, raises NotImplementedError correctly,
and that the gate conditions are documented.
"""

from __future__ import annotations

import sys

import pytest

from keeper_manifest.providers.commander_library_provider import (
    _PROMOTION_GATE_CONDITIONS,
    CommanderLibraryProvider,
)


def test_instantiation_raises_not_implemented() -> None:
    """Constructing the stub must raise NotImplementedError immediately."""
    with pytest.raises(NotImplementedError):
        CommanderLibraryProvider(api_key="token")


def test_promotion_gate_conditions_listed() -> None:
    """At least 4 gate conditions must be documented in _PROMOTION_GATE_CONDITIONS."""
    assert len(_PROMOTION_GATE_CONDITIONS) >= 4


def test_module_docstring_mentions_gate() -> None:
    """The provider module docstring must mention the gating posture."""
    module = sys.modules[CommanderLibraryProvider.__module__]
    assert module.__doc__ is not None, "Module is missing a docstring"
    doc = module.__doc__.lower()
    assert "gated" in doc or "scaffold" in doc
