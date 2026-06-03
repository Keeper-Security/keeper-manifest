"""Offline guards for PAM live-smoke scenario manifests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

_SMOKE_DIR = Path(__file__).resolve().parents[1] / "scripts" / "smoke"
sys.path.insert(0, str(_SMOKE_DIR))

import scenarios as smoke_scenarios  # noqa: E402

from keeper_manifest.core.sealed import find_credential_values  # noqa: E402

TITLE_PREFIX = "sdk-smoke"
PAM_CONFIG_UID_REF = "pam-config"


@pytest.mark.parametrize("scenario_name", ["pamUserNested", "pamUserNestedRotation"])
def test_nested_pam_user_smoke_scenarios_do_not_embed_plaintext_credentials(
    scenario_name: str,
) -> None:
    scenario = smoke_scenarios.get(scenario_name)

    manifest = {
        "schema": "pam-environment.v1",
        "resources": scenario.build_resources(PAM_CONFIG_UID_REF, TITLE_PREFIX),
    }

    assert find_credential_values(manifest) == []


def test_nested_pam_user_smoke_uses_generated_credential() -> None:
    scenario = smoke_scenarios.get("pamUserNested")

    user = scenario.build_resources(PAM_CONFIG_UID_REF, TITLE_PREFIX)[0]["users"][0]

    assert user["generate"] is True
    assert "password" not in user


def test_nested_rotation_smoke_omits_seed_credential() -> None:
    scenario = smoke_scenarios.get("pamUserNestedRotation")

    user = scenario.build_resources(PAM_CONFIG_UID_REF, TITLE_PREFIX)[0]["users"][0]

    assert "rotation_settings" in user
    assert "password" not in user
    assert "generate" not in user


def test_nested_rotation_smoke_uses_commander_six_field_cron() -> None:
    scenario = smoke_scenarios.get("pamUserNestedRotation")

    user = scenario.build_resources(PAM_CONFIG_UID_REF, TITLE_PREFIX)[0]["users"][0]
    cron = user["rotation_settings"]["schedule"]["cron"]

    assert cron == "0 30 18 * * ?"
    assert len(cron.split()) == 6


def test_machine_attachment_smoke_prepares_and_cleans_runtime_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(smoke_scenarios.Path, "home", lambda: tmp_path)
    scenario = smoke_scenarios.get("pamMachineWithAttach")

    prepared = scenario.prepare_runtime_files()

    assert len(prepared) == 1
    assert prepared[0].is_file()
    assert prepared[0].name == "keeper-manifest-smoke-test-attach.txt"

    smoke_scenarios.cleanup_runtime_files(prepared)

    assert not prepared[0].exists()
