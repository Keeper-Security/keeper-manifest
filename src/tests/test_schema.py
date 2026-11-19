"""JSON Schema + semantic-rule validation."""

from __future__ import annotations

import builtins
import json
from pathlib import Path

import pytest

import keeper_manifest.core.schema as schema_module
from keeper_manifest.core import (
    RefError,
    SchemaError,
    load_manifest,
    validate_manifest,
)

_INVALID_CASES = [
    pytest.param(
        {
            "version": "1",
            "name": "invalid",
            "resources": [{"uid_ref": "host", "type": "pamMachine"}],
        },
        SchemaError,
        "resources/0",
        None,
        id="resource-missing-title",
    ),
    pytest.param(
        {
            "version": "1",
            "name": "invalid",
            "gateways": [
                {"uid_ref": "same", "name": "One", "mode": "reference_existing"},
                {"uid_ref": "same", "name": "Two", "mode": "reference_existing"},
            ],
        },
        RefError,
        "Duplicate uid_ref 'same'",
        None,
        id="duplicate-identity",
    ),
    pytest.param(
        {
            "version": "1",
            "name": "invalid",
            "resources": [
                {
                    "uid_ref": "host",
                    "type": "pamMachine",
                    "title": "Host",
                    "pam_configuration_uid_ref": "missing",
                }
            ],
        },
        RefError,
        "reference to unknown uid_ref 'missing'",
        "host",
        id="unknown-configuration-reference",
    ),
]
assert _INVALID_CASES, "invalid manifest cases must not be empty"


@pytest.fixture(autouse=True)
def _clear_schema_cache():
    schema_module.load_schema_for_family.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()


def _raise_file_not_found(_name: str):
    raise FileNotFoundError(_name)


def _without_jsonschema(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "jsonschema":
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)


@pytest.mark.parametrize(("document", "error_type", "detail", "uid_ref"), _INVALID_CASES)
def test_schema_rejects_invalid(
    tmp_path: Path, document: dict, error_type: type[Exception], detail: str, uid_ref: str | None
) -> None:
    """Local invalid files must fail at the correct validation stage."""
    import yaml

    from keeper_manifest.core import build_graph

    path = tmp_path / "invalid.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    if error_type is SchemaError:
        with pytest.raises(SchemaError) as caught:
            load_manifest(path)
        assert caught.value.context["location"] == detail
    else:
        manifest = load_manifest(path)
        with pytest.raises(RefError, match=detail) as caught:
            build_graph(manifest)
        assert caught.value.uid_ref == uid_ref


@pytest.mark.parametrize(
    ("schema_parent_parts", "title"),
    [
        (("keeper-pam-declarative",), "sibling-parent"),
        (("pkg", "keeper-pam-declarative"), "sibling-child"),
    ],
)
def test_schema_load_schema_uses_workspace_fallbacks(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    schema_parent_parts: tuple[str, ...],
    title: str,
) -> None:
    package_file = tmp_path / "workspace" / "pkg" / "schema.py"
    package_file.parent.mkdir(parents=True)
    schema_file = (
        tmp_path / "workspace" / Path(*schema_parent_parts) / "manifests" / schema_module.SCHEMA_ID
    )
    schema_file.parent.mkdir(parents=True)
    schema_file.write_text(json.dumps({"type": "object", "title": title}), encoding="utf-8")
    monkeypatch.setattr(schema_module.resources, "files", _raise_file_not_found)
    monkeypatch.setattr(schema_module, "__file__", str(package_file))

    assert schema_module.load_schema()["title"] == title


def test_schema_load_schema_uses_env_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    schema_file = tmp_path / schema_module.SCHEMA_ID
    schema_file.parent.mkdir(parents=True, exist_ok=True)
    schema_file.write_text(json.dumps({"type": "object", "title": "override"}), encoding="utf-8")
    monkeypatch.setattr(schema_module.resources, "files", _raise_file_not_found)
    monkeypatch.setattr(schema_module, "__file__", str(tmp_path / "pkg" / "schema.py"))
    monkeypatch.setenv("KEEPER_DECLARATIVE_SCHEMA", str(schema_file))

    assert schema_module.load_schema()["title"] == "override"


def test_schema_load_schema_raises_when_no_source_available(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(schema_module.resources, "files", _raise_file_not_found)
    monkeypatch.setattr(schema_module, "__file__", str(tmp_path / "pkg" / "schema.py"))
    monkeypatch.delenv("KEEPER_DECLARATIVE_SCHEMA", raising=False)

    with pytest.raises(SchemaError) as exc:
        schema_module.load_schema()

    assert exc.value.reason == "manifest schema not found"


def test_schema_pydantic_fallback_accepts_valid_manifest(monkeypatch: pytest.MonkeyPatch) -> None:
    _without_jsonschema(monkeypatch)

    validate_manifest({"version": "1", "name": "lab"})


def test_schema_pydantic_fallback_raises_schema_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _without_jsonschema(monkeypatch)

    with pytest.raises(SchemaError) as exc:
        validate_manifest({"version": "1", "name": "lab", "resources": "not-a-list"})

    assert exc.value.context["error_count"] >= 1


def test_schema_rejects_unknown_top_level_key_with_field_name_in_message() -> None:
    with pytest.raises(SchemaError) as exc:
        validate_manifest({"version": "1", "name": "lab", "unexpected": True})

    assert "failed" in exc.value.reason.lower() or "unexpected" in exc.value.reason.lower()


def test_schema_rejects_missing_required_field_with_field_name_in_message() -> None:
    with pytest.raises(SchemaError) as exc:
        validate_manifest({"version": "1"})

    assert "name" in exc.value.reason


def test_schema_rejects_type_mismatch_with_field_location() -> None:
    with pytest.raises(SchemaError) as exc:
        validate_manifest({"version": "1", "name": "lab", "gateways": {}})

    assert exc.value.context["location"] == "gateways"


def test_schema_rejects_one_of_failure_with_item_location() -> None:
    with pytest.raises(SchemaError) as exc:
        validate_manifest(
            {
                "version": "1",
                "name": "lab",
                "resources": [{"uid_ref": "res.bad", "type": "notReal", "title": "bad"}],
            }
        )

    assert exc.value.context["location"] == "resources/0"
