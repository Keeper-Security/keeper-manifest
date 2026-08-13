from __future__ import annotations

import tomllib
from pathlib import Path


def test_mypy_uses_per_module_missing_import_overrides() -> None:
    pyproject = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    mypy = pyproject["tool"]["mypy"]

    assert mypy.get("ignore_missing_imports") is not True
    assert mypy["mypy_path"] == "src/typings"

    overrides = pyproject["tool"]["mypy"]["overrides"]
    ignored_modules = {
        module
        for override in overrides
        if override.get("ignore_missing_imports") is True
        for module in (
            override["module"] if isinstance(override["module"], list) else [override["module"]]
        )
    }
    assert "keepercommander.*" in ignored_modules
    assert "keeper_secrets_manager_core.*" in ignored_modules
