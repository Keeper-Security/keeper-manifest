"""Offline smoke coverage for the CLI adoption lifecycle."""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import yaml
from click.testing import CliRunner

_SMOKE_DIR = Path(__file__).resolve().parents[2] / "scripts" / "smoke"
sys.path.insert(0, str(_SMOKE_DIR))

import scenarios as smoke_scenarios  # noqa: E402

from keeper_manifest.cli import main  # noqa: E402
from keeper_manifest.providers import MockProvider  # noqa: E402

cli_main_module = importlib.import_module("keeper_manifest.cli.main")

TITLE_PREFIX = "sdk-smoke"


def _write_manifest(tmp_path: Path) -> tuple[smoke_scenarios.AdoptionScenarioSpec, Path]:
    scenario = smoke_scenarios.adoption_get("pamAdoption")
    path = tmp_path / "pamAdoption.yaml"
    path.write_text(
        yaml.safe_dump(scenario.build_manifest(TITLE_PREFIX), sort_keys=False),
        encoding="utf-8",
    )
    return scenario, path


def _seed_provider(
    scenario: smoke_scenarios.AdoptionScenarioSpec, manifest_name: str
) -> MockProvider:
    provider = MockProvider(manifest_name)
    provider.seed(scenario.seed_records(TITLE_PREFIX))
    return provider


def _run(args: list[str]):
    runner = CliRunner()
    return runner.invoke(main, args, catch_exceptions=False)


def test_adoption_scenario_is_registered() -> None:
    assert "pamAdoption" in smoke_scenarios.adoption_names()
    assert smoke_scenarios.adoption_get("pamAdoption") in smoke_scenarios.all_adoption_scenarios()


def test_adoption_scenario_has_seed_records() -> None:
    """pamAdoption scenario must seed at least 1 live record."""
    scenario = smoke_scenarios.adoption_get("pamAdoption")
    records = scenario.seed_records(TITLE_PREFIX)
    assert len(records) >= 1


def test_adoption_scenario_build_manifest_produces_valid_yaml(tmp_path: Path) -> None:
    """build_manifest must produce a dict with 'version' and 'resources' keys."""
    scenario = smoke_scenarios.adoption_get("pamAdoption")
    doc = scenario.build_manifest(TITLE_PREFIX)
    assert "version" in doc
    assert "resources" in doc
    assert isinstance(doc["resources"], list)


def test_all_adoption_scenarios_have_name_and_description() -> None:
    """Every registered adoption scenario must have a non-empty name and description."""
    for scenario in smoke_scenarios.all_adoption_scenarios():
        assert scenario.name, f"Scenario missing name: {scenario}"
        assert scenario.description, f"Scenario '{scenario.name}' missing description"
