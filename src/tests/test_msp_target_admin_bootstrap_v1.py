"""G1 tests: schema + Pydantic model + family registry for ``msp-target-admin-bootstrap.v1``.

Scope (G1): JSON Schema validation, typed model load, registry recognition, validate CLI
dispatch fall-through. NO provider wire, NO apply, NO Commander. Those land in G2+.

See ``demo/msp-lab/evidence/33-create-user-admin-bootstrap-investigation-2026-05-14.md`` for the
design backing this family.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner, Result
from pydantic import ValidationError

import keeper_manifest.core.schema as schema_module
from keeper_manifest.cli import main as cli_main_cmd
from keeper_manifest.cli.main import EXIT_OK, EXIT_SCHEMA
from keeper_manifest.core.errors import SchemaError
from keeper_manifest.core.manifest import (
    load_declarative_manifest,
    load_declarative_manifest_string,
)
from keeper_manifest.core.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    MspTargetAdminBootstrapManifestV1,
    MspTargetAdminBootstrapRow,
    load_msp_target_admin_bootstrap_manifest,
)
from keeper_manifest.core.schema import (
    SCHEMA_RESOURCE_BY_FAMILY,
    resolve_manifest_family,
    validate_manifest,
)


@pytest.fixture(autouse=True)
def _clear_schema_cache() -> None:
    """Schema cache leaks between tests if multiple families touch the same key."""
    schema_module.load_schema_for_family.cache_clear()
    yield
    schema_module.load_schema_for_family.cache_clear()


def _minimal_doc() -> dict[str, Any]:
    return {
        "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "target_mc": 329108,
        "admin_bootstraps": [
            {
                "uid_ref": "acme-corp-admin",
                "email": "admin+acme-corp-admin@acme.com",
            }
        ],
    }


def _full_doc() -> dict[str, Any]:
    return {
        "schema": MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
        "target_mc": 329108,
        "metadata": {"author": "g1-test"},
        "admin_bootstraps": [
            {
                "uid_ref": "acme-corp-admin",
                "email": "admin+acme-corp-admin@acme.com",
                "name": "Acme Corp Admin",
                "node": "node.root",
                "folder": "/Admin Bootstrap/Acme",
                "verbose": True,
            }
        ],
    }


def _run_cli(args: list[str]) -> Result:
    return CliRunner().invoke(cli_main_cmd, args, catch_exceptions=False)


def _write_minimal_yaml(tmp_path: Path) -> Path:
    body = textwrap.dedent(
        f"""\
        schema: {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY}
        target_mc: 329108
        admin_bootstraps:
          - uid_ref: acme-corp-admin
            email: admin+acme-corp-admin@acme.com
        """
    )
    path = tmp_path / "bootstrap.yaml"
    path.write_text(body, encoding="utf-8")
    return path


# -----------------------------------------------------------------------
# Block 1.A - JSON Schema validation
# -----------------------------------------------------------------------


def test_minimal_valid_manifest_loads() -> None:
    """Minimal envelope + one bootstrap row → typed parse, one row."""
    doc = _minimal_doc()
    parsed = load_msp_target_admin_bootstrap_manifest(doc)
    assert isinstance(parsed, MspTargetAdminBootstrapManifestV1)
    assert parsed.bootstrap_schema == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY
    assert parsed.target_mc == 329108
    assert len(parsed.admin_bootstraps) == 1
    assert parsed.admin_bootstraps[0].uid_ref == "acme-corp-admin"
    assert parsed.admin_bootstraps[0].email == "admin+acme-corp-admin@acme.com"


def test_missing_uid_ref_rejected_by_schema() -> None:
    doc = _minimal_doc()
    del doc["admin_bootstraps"][0]["uid_ref"]
    with pytest.raises(SchemaError) as exc:
        validate_manifest(doc)
    assert "uid_ref" in str(exc.value)


def test_missing_email_rejected_by_schema() -> None:
    doc = _minimal_doc()
    del doc["admin_bootstraps"][0]["email"]
    with pytest.raises(SchemaError) as exc:
        validate_manifest(doc)
    assert "email" in str(exc.value)


def test_missing_target_mc_rejected_by_schema() -> None:
    doc = _minimal_doc()
    del doc["target_mc"]
    with pytest.raises(SchemaError) as exc:
        validate_manifest(doc)
    assert "target_mc" in str(exc.value)


def test_uid_ref_pattern_enforced() -> None:
    doc = _minimal_doc()
    doc["admin_bootstraps"][0]["uid_ref"] = "UPPER_CASE"
    with pytest.raises(SchemaError):
        validate_manifest(doc)


def test_email_pattern_basic() -> None:
    doc = _minimal_doc()
    doc["admin_bootstraps"][0]["email"] = "not-an-email"
    with pytest.raises(SchemaError):
        validate_manifest(doc)


def test_target_mc_accepts_integer() -> None:
    doc = _minimal_doc()
    doc["target_mc"] = 123456
    family = validate_manifest(doc)
    assert family == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_target_mc_accepts_msp_string() -> None:
    doc = _minimal_doc()
    doc["target_mc"] = "msp"
    family = validate_manifest(doc)
    assert family == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_unknown_field_rejected_extra_forbid() -> None:
    doc = _minimal_doc()
    doc["admin_bootstraps"][0]["totally_made_up"] = True
    with pytest.raises(SchemaError) as exc:
        validate_manifest(doc)
    assert "totally_made_up" in str(exc.value) or "additional" in str(exc.value).lower()


# -----------------------------------------------------------------------
# Block 1.B - Pydantic model
# -----------------------------------------------------------------------


def test_model_defaults() -> None:
    row = MspTargetAdminBootstrapRow(uid_ref="x-y", email="a@b.eu")
    assert row.verbose is False
    assert row.name is None
    assert row.node is None
    assert row.folder is None
    assert row.keeper_uid is None
    assert row.stashed_record_uid is None


def test_model_accepts_full_payload() -> None:
    doc = _full_doc()
    parsed = MspTargetAdminBootstrapManifestV1.model_validate(doc)
    row = parsed.admin_bootstraps[0]
    assert row.uid_ref == "acme-corp-admin"
    assert row.email == "admin+acme-corp-admin@acme.com"
    assert row.name == "Acme Corp Admin"
    assert row.node == "node.root"
    assert row.folder == "/Admin Bootstrap/Acme"
    assert row.verbose is True


def test_model_observable_state_optional() -> None:
    """``keeper_uid`` and ``stashed_record_uid`` are populated by the apply path (G2).

    Operator-authored manifests never carry them (JSON Schema rejects them under
    ``additionalProperties: false``). The Pydantic model accepts them so the
    apply path can populate them on the model after a successful Commander
    provision, and they survive ``model_dump`` round-trips.
    """
    row = MspTargetAdminBootstrapRow(
        uid_ref="x-y",
        email="a@b.eu",
        keeper_uid="USER_UID_xxx",
        stashed_record_uid="REC_UID_yyy",
    )
    dumped = row.model_dump()
    assert dumped["keeper_uid"] == "USER_UID_xxx"
    assert dumped["stashed_record_uid"] == "REC_UID_yyy"
    rebuilt = MspTargetAdminBootstrapRow.model_validate(dumped)
    assert rebuilt.keeper_uid == "USER_UID_xxx"
    assert rebuilt.stashed_record_uid == "REC_UID_yyy"


def test_model_rejects_password_field_in_manifest() -> None:
    """Defence-in-depth: operator-supplied master passwords must never enter a manifest.

    The temp master password is generated by Commander server-side
    (``EnterpriseUsersProvision.authVerifier`` + ``encryptionParams``) during
    apply and stashed in the MSP admin's vault. There is no path by which a
    YAML-author should ever express it. ``extra='forbid'`` plus this explicit
    smoke test guard the contract.
    """
    for forbidden in ("password", "temp_password", "master_password"):
        with pytest.raises(ValidationError):
            MspTargetAdminBootstrapRow.model_validate(
                {"uid_ref": "x-y", "email": "a@b.eu", forbidden: "hunter2"}
            )


def test_envelope_target_mc_propagates_to_dispatcher() -> None:
    """Envelope-level ``target_mc`` matches keeper-enterprise.v1 semantics."""
    parsed = MspTargetAdminBootstrapManifestV1.model_validate(_minimal_doc())
    assert parsed.target_mc == 329108

    parsed_msp = MspTargetAdminBootstrapManifestV1.model_validate(
        {**_minimal_doc(), "target_mc": "msp"}
    )
    assert parsed_msp.target_mc == "msp"


def test_envelope_family_version_strict() -> None:
    """``schema`` must be exactly ``msp-target-admin-bootstrap.v1`` (case-sensitive)."""
    doc = _minimal_doc()
    doc["schema"] = "MSP-target-admin-bootstrap.v1"
    with pytest.raises((SchemaError, ValidationError)):
        load_msp_target_admin_bootstrap_manifest(doc)

    doc2 = _minimal_doc()
    doc2["schema"] = "msp-target-admin-bootstrap.v2"
    with pytest.raises((SchemaError, ValidationError)):
        load_msp_target_admin_bootstrap_manifest(doc2)


# -----------------------------------------------------------------------
# Block 1.C - Family loader / registry
# -----------------------------------------------------------------------


def test_family_registered_in_schema_resource_map() -> None:
    """Family is wired into ``SCHEMA_RESOURCE_BY_FAMILY`` (Phase-0 registry)."""
    assert MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY in SCHEMA_RESOURCE_BY_FAMILY
    rel = SCHEMA_RESOURCE_BY_FAMILY[MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY]
    assert rel.endswith(".schema.json")
    # Confirm the packaged schema file actually exists at the registered path.
    repo_schemas = Path(schema_module.__file__).resolve().parent / "schemas"
    assert (repo_schemas / rel).is_file()


def test_resolve_manifest_family_recognises_new_family() -> None:
    doc = _minimal_doc()
    assert resolve_manifest_family(doc) == MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY


def test_load_declarative_manifest_returns_typed_model(tmp_path: Path) -> None:
    path = _write_minimal_yaml(tmp_path)
    parsed = load_declarative_manifest(path)
    assert isinstance(parsed, MspTargetAdminBootstrapManifestV1)
    assert parsed.admin_bootstraps[0].uid_ref == "acme-corp-admin"


def test_validate_cli_recognizes_new_family(tmp_path: Path) -> None:
    """Parent CLI's validate path must not reject this family with 'unknown family'."""
    path = _write_minimal_yaml(tmp_path)
    result = _run_cli(["validate", str(path)])
    assert result.exit_code == EXIT_OK, result.output
    assert MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY in result.output


def test_validate_cli_rejects_malformed_manifest(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        textwrap.dedent(
            f"""\
            schema: {MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY}
            target_mc: 329108
            admin_bootstraps:
              - uid_ref: NO_UPPERCASE_ALLOWED
                email: bad@example.com
            """
        ),
        encoding="utf-8",
    )
    result = _run_cli(["validate", str(bad)])
    assert result.exit_code == EXIT_SCHEMA, result.output


def test_load_declarative_manifest_string_dispatches() -> None:
    raw = json.dumps(_minimal_doc())
    parsed = load_declarative_manifest_string(raw, suffix=".json")
    assert isinstance(parsed, MspTargetAdminBootstrapManifestV1)
