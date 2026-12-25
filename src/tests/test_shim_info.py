"""Tests for the Keeper Manifest shim discovery descriptor."""

from __future__ import annotations

import json
import tomllib

import pytest
from click.testing import CliRunner
from packaging.version import Version

from keeper_manifest.cli.main import main
from keeper_manifest.shim import (
    OUTPUT_CONTRACT_VERSIONS_SUPPORTED,
    SIGNATURE_BACKENDS,
    SUPPORTED_VERBS,
    shim_info,
    shim_info_json,
)


def test_shim_info_top_level_contract_values() -> None:
    info = shim_info()

    assert info["shim_contract_version"] == "1.0"
    assert info["keeper_manifest_version"]
    assert info["supported_verbs"] == SUPPORTED_VERBS
    assert info["output_contract_versions_supported"] == OUTPUT_CONTRACT_VERSIONS_SUPPORTED
    assert info["signature_backends"] == SIGNATURE_BACKENDS


def test_shim_info_has_required_descriptor_for_each_verb() -> None:
    info = shim_info()
    required = {
        "name",
        "signature",
        "cli_signature",
        "library_signature",
        "contract_inputs",
        "contract_outputs",
        "click_params",
        "is_idempotent",
        "requires_keeper_session",
        "migrate_subset",
        "standalone_only",
    }

    for verb in SUPPORTED_VERBS:
        assert verb in info["verbs"]
        assert required <= set(info["verbs"][verb])


def test_shim_info_json_matches_dict_descriptor() -> None:
    assert json.loads(shim_info_json()) == shim_info()


def test_shim_info_negotiates_old_contract_version() -> None:
    info = shim_info("1.0")

    assert info["negotiated_output_contract_version"] == "1.0"


def test_shim_info_rejects_unsupported_contract_version() -> None:
    with pytest.raises(ValueError, match="unsupported output contract version"):
        shim_info("0.9")


def test_cli_shim_info_outputs_valid_json() -> None:
    result = CliRunner().invoke(main, ["shim-info"], catch_exceptions=False)

    assert result.exit_code == 0
    info = json.loads(result.output)
    assert info["shim_contract_version"] == "1.0"
    assert info["verbs"]["adopt"]["cli_signature"].startswith("keeper-manifest adopt")
    assert info["verbs"]["verify"]["migrate_subset"] is False
    assert info["verbs"]["verify"]["standalone_only"] is True


def test_cli_shim_info_negotiates_requested_version() -> None:
    result = CliRunner().invoke(
        main,
        ["shim-info", "--output-contract-version", "1.0"],
        catch_exceptions=False,
    )

    assert result.exit_code == 0
    assert json.loads(result.output)["negotiated_output_contract_version"] == "1.0"


def test_cli_shim_info_rejects_unknown_version() -> None:
    result = CliRunner().invoke(main, ["shim-info", "--output-contract-version", "0.9"])

    assert result.exit_code == 2
    assert "unsupported output contract version" in result.output


@pytest.mark.parametrize(
    ("project_version", "package_version"),
    [
        pytest.param(None, None, id="current-package"),
        pytest.param("1.0.0", "1.0.0", id="ga"),
        pytest.param("1.0.0-rc3", "1.0.0rc3", id="normalized-rc"),
        pytest.param("1.0.0-rc3", "1.0.0-rc3", id="hyphenated-rc"),
    ],
)
def test_km29_version_fallback_uses_package_version(
    monkeypatch: pytest.MonkeyPatch,
    project_version: str | None,
    package_version: str | None,
) -> None:
    from importlib import metadata
    from pathlib import Path

    import keeper_manifest
    from keeper_manifest.shim import _info

    pyproject_path = Path(__file__).resolve().parents[2] / "pyproject.toml"
    expected_version = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))["project"][
        "version"
    ]
    if project_version is not None:
        expected_version = project_version
    if package_version is not None:
        monkeypatch.setattr(keeper_manifest, "__version__", package_version)
    shim_pyproject_path = Path(_info.__file__).resolve().parents[2] / "pyproject.toml"
    actual_exists = Path.exists
    metadata_queries = []
    pyproject_queries = []

    def exists(path):
        if path == shim_pyproject_path:
            pyproject_queries.append(path)
        return False if path == shim_pyproject_path else actual_exists(path)

    def missing_distribution(name):
        assert name == "keeper-manifest"
        metadata_queries.append(name)
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(Path, "exists", exists)
    monkeypatch.setattr(metadata, "version", missing_distribution)

    assert Version(keeper_manifest.__version__) == Version(expected_version)
    version = _info._keeper_manifest_version()
    assert pyproject_queries == [shim_pyproject_path]
    assert metadata_queries == ["keeper-manifest"]
    assert version == keeper_manifest.__version__


def test_km29_shim_all_exports_prepared_types_and_public_utilities() -> None:
    from keeper_manifest import shim

    required = {
        "PreparedPlan",
        "PreparedStep",
        "VerificationState",
        "VerifiedOutcome",
        "discover",
        "bundle",
        "drift_watch",
        "rehearse_report",
        "Bundle",
        "WatchConfig",
        "DEFAULT_DRIFT_WATCH_INTERVAL_SECONDS",
    }
    assert required <= set(shim.__all__)
    for name in required:
        assert getattr(shim, name) is not None
