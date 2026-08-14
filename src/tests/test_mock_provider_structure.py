"""Architecture checks for MockProvider split helpers."""

from __future__ import annotations

import importlib


def test_msp_enterprise_state_algorithms_are_extracted() -> None:
    module = importlib.import_module("keeper_manifest.providers.mock_enterprise_msp")

    assert module.MockEnterpriseMspMixin.__name__ == "MockEnterpriseMspMixin"
    assert callable(module.apply_msp_plan_to_state)
    assert callable(module.apply_enterprise_plan_to_state)
    assert callable(module.stable_mock_uid)


def test_family_apply_methods_are_extracted_to_mixin() -> None:
    module = importlib.import_module("keeper_manifest.providers.mock_family_methods")

    assert module.MockFamilyApplyMixin.__name__ == "MockFamilyApplyMixin"
    assert "apply_siem_plan" in module.MockFamilyApplyMixin.__dict__


def test_discovery_methods_are_extracted_to_mixin() -> None:
    module = importlib.import_module("keeper_manifest.providers.mock_discovery")

    assert module.MockDiscoveryMixin.__name__ == "MockDiscoveryMixin"
    assert "discover_email_configs" in module.MockDiscoveryMixin.__dict__
