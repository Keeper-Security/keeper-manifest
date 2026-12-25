"""Historical provider overrides remain visible inside extracted handlers."""

import pytest

from keeper_manifest.providers.commander_cli import CommanderCliProvider

ROUTES = [
    ("_ksm_handler", "apply_ksm_token_add", "_apply_ksm_token_add"),
    ("_automator_handler", "apply_automator_create", "_apply_automator_create"),
    (
        "_enterprise_api_key_handler",
        "apply_enterprise_api_key_create",
        "_apply_enterprise_api_key_create",
    ),
    ("_siem_handler", "apply_siem_alert", "_apply_siem_alert"),
    (
        "_compliance_handler",
        "apply_compliance_evidence_export",
        "_apply_compliance_evidence_export",
    ),
    (
        "_msp_target_admin_bootstrap_handler",
        "_write_totp_to_stash_record",
        "_write_totp_to_stash_record",
    ),
    ("_vault_handler", "vault_add_shared_folder", "_vault_add_shared_folder"),
    ("_workflow_epm_handler", "_apply_privileged_user", "_apply_privileged_user"),
]


@pytest.mark.parametrize("factory,helper,provider_method", ROUTES)
@pytest.mark.parametrize("level", ["instance", "class"])
def test_existing_provider_override_is_used_by_handler(
    monkeypatch, factory, helper, provider_method, level
):
    provider = CommanderCliProvider.__new__(CommanderCliProvider)
    target = provider if level == "instance" else CommanderCliProvider
    monkeypatch.setattr(target, provider_method, lambda *a, **k: "override")
    handler = getattr(provider, factory)()
    assert getattr(handler, helper)() == "override"


def test_recording_override_can_delegate_to_captured_default_wrapper():
    from keeper_manifest.providers._commander.provider_routes import bind_provider_overrides

    class Handler:
        def work(self):
            return "native"

    class Mixin:
        def _work(self):
            return bind_provider_overrides(Handler(), self, Mixin).work()

    provider = Mixin()
    original = provider._work
    calls = []

    def recording_probe():
        calls.append("probe")
        return "probe:" + original()

    provider._work = recording_probe
    assert original() == "probe:native"
    assert calls == ["probe"]
    assert original() == "probe:native"
    assert calls == ["probe", "probe"]
