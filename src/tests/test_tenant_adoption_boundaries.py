"""Holdout tests for boundary-clean tenant export/import and cross-manifest conflicts."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import cmd_misc, family_import
from keeper_manifest.cli.main import cli
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.vault_diff import compute_vault_diff
from keeper_manifest.core.vault_models import load_vault_manifest
from keeper_manifest.providers._commander import msp_ownership

_SYNTH_SECRET = "correct-horse-synth-42"  # pragma: allowlist secret
_SYNTH_SHARE_KEY = "Zk3vQw8LpT5nXy2BdR7mHc4JsF6gUa9E"  # pragma: allowlist secret
_SYNTH_SHARE_LINK = f"https://keepersecurity.eu/vault/share/#{_SYNTH_SHARE_KEY}"
_SYNTH_OTP = "otpauth://totp/Example:svc?secret=JBSWY3DPEHPK3PXP&issuer=Example"


def _uid(tag: str) -> str:
    return (tag + "0" * 22)[:22]


def _synthetic_inventory() -> dict[str, Any]:
    return {
        "folders": {
            _uid("fld"): {
                "uid": _uid("fld"),
                "name": "Apps",
                "path": "Apps",
                "type": "user_folder",
                "parent_uid": None,
                "root_uid": _uid("fld"),
            }
        },
        "records": [
            LiveRecord(
                keeper_uid=_uid("rec1"),
                title="App Entry",
                resource_type="login",
                folder_uid=_uid("fld"),
                owned=True,
                payload={
                    "title": "App Entry",
                    "type": "login",
                    "notes": f"do not export {_SYNTH_SECRET}",
                    "fields": [
                        {"type": "login", "value": ["alice"]},
                        {"type": "password", "value": [_SYNTH_SECRET]},
                        {"type": "url", "value": ["https://app.example.com"]},
                    ],
                    "custom": [
                        {"type": "text", "label": "Owner", "value": ["platform"]},
                        {"type": "text", "label": "RefUID", "value": [_uid("refuid")]},
                        {"type": "text", "label": "API key", "value": [_SYNTH_SECRET]},
                        {"type": "url", "label": "One-Time Share", "value": [_SYNTH_SHARE_LINK]},
                        {
                            "type": "url",
                            "label": "Hook",
                            "value": [f"https://svc:{_SYNTH_SECRET}@hook.example.com"],
                        },
                        {"type": "text", "label": "TOTP URI", "value": [_SYNTH_OTP]},
                    ],
                },
            ),
        ],
        "legacy_records": 0,
        "unavailable": {},
    }


def _fake_provider_factory(inventory: dict[str, Any]) -> Any:
    return lambda _ctx, _path: SimpleNamespace(tenant_inventory=lambda _families: inventory)


def test_export_tenant_scrubs_secrets_keeps_uid_and_sets_0600(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(
        cmd_misc.cli_main, "_make_provider", _fake_provider_factory(_synthetic_inventory())
    )
    out = tmp_path / "exported"
    result = CliRunner().invoke(
        cli,
        [
            "--provider",
            "commander",
            "export",
            "--tenant",
            "--family",
            "keeper-vault.v1",
            "-o",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    written = list(out.iterdir())
    assert written
    combined = "".join(p.read_text(encoding="utf-8") for p in written)
    assert _SYNTH_SECRET not in combined
    assert _SYNTH_SHARE_KEY not in combined
    assert "JBSWY3DPEHPK3PXP" not in combined
    assert _uid("refuid") in combined
    if os.name == "posix":
        for path in written:
            assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.parametrize("kind", ["symlink", "non_empty", "git_dir"])
def test_export_tenant_rejects_unsafe_output_targets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: str
) -> None:
    monkeypatch.setattr(
        cmd_misc.cli_main, "_make_provider", _fake_provider_factory(_synthetic_inventory())
    )
    if kind == "symlink":
        real = tmp_path / "real"
        real.mkdir()
        target = tmp_path / "link"
        target.symlink_to(real)
    elif kind == "non_empty":
        target = tmp_path / "existing"
        target.mkdir()
        (target / "keep.txt").write_text("x", encoding="utf-8")
    else:
        target = tmp_path / ".git" / "dump"

    result = CliRunner().invoke(
        cli, ["--provider", "commander", "export", "--tenant", "-o", str(target)]
    )
    assert result.exit_code != 0


@pytest.mark.parametrize("bad_entry", ["../outside.yaml", "/etc/passwd", "link.yaml"])
def test_import_folder_rejects_index_traversal_and_symlinks(tmp_path: Path, bad_entry: str) -> None:
    folder = tmp_path / "bundle"
    folder.mkdir()
    outside = tmp_path / "outside.yaml"
    outside.write_text("schema: keeper-vault.v1\nrecords: []\n", encoding="utf-8")
    if bad_entry == "link.yaml":
        (folder / "link.yaml").symlink_to(outside)
    (folder / family_import.INDEX_NAME).write_text(
        yaml.safe_dump({"manifests": [{"file": bad_entry}]}),
        encoding="utf-8",
    )
    ctx = SimpleNamespace(obj={"folder_uid": None, "renderer": None})
    with pytest.raises(Exception, match="outside|symlink|unsafe|escapes"):
        family_import.import_folder(ctx, folder, auto_approve=True, dry_run=True)  # type: ignore[arg-type]


def test_import_folder_rejects_symlink_root(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    ctx = SimpleNamespace(obj={"folder_uid": None, "renderer": None})
    with pytest.raises(Exception, match="symlink"):
        family_import.import_folder(ctx, link, auto_approve=True, dry_run=True)  # type: ignore[arg-type]


def test_import_family_exits_4_on_cross_manifest_ownership_conflict(tmp_path: Path) -> None:
    manifest_file = tmp_path / "ksm.yaml"
    manifest_file.write_text("schema: keeper-ksm.v1\napps: []\n", encoding="utf-8")
    app_uid = _uid("app1")
    fake_app = SimpleNamespace(uid_ref="app.one", name="One")
    fake_ksm = SimpleNamespace(apps=[fake_app])
    fake_provider = SimpleNamespace(
        owned_ksm_apps=lambda: {app_uid},
        claimed_by_other_manifests=lambda _fam, _name: {app_uid: "other-manifest"},
    )
    bundle = SimpleNamespace(
        pam=None,
        vault=None,
        sharing=None,
        ksm=fake_ksm,
        enterprise=None,
        msp=None,
        manifest_name="mine",
        order=["app.one"],
        provider=fake_provider,
        live_ksm={"apps": [{"uid_ref": "app.one", "keeper_uid": app_uid, "name": "One"}]},
    )
    renderer = SimpleNamespace(render_plan=lambda _plan: "plan")
    ctx = SimpleNamespace(obj={"folder_uid": None, "renderer": renderer})
    code = family_import.import_family(
        ctx,  # type: ignore[arg-type]
        manifest_file,
        auto_approve=True,
        dry_run=True,
        load_plan_context=lambda _c, _p: bundle,
    )
    assert code == family_import.EXIT_CONFLICT


def test_keeper_uid_disambiguates_duplicate_titles() -> None:
    manifest = load_vault_manifest(
        {
            "schema": "keeper-vault.v1",
            "records": [
                {"uid_ref": "rec.a", "type": "login", "title": "Same", "keeper_uid": _uid("rec2")},
                {"uid_ref": "rec.b", "type": "login", "title": "Same", "keeper_uid": _uid("rec3")},
            ],
        }
    )
    live = [
        LiveRecord(keeper_uid=_uid("rec2"), title="Same", resource_type="login", payload={}),
        LiveRecord(keeper_uid=_uid("rec3"), title="Same", resource_type="login", payload={}),
    ]
    claimed = {
        c.uid_ref: c.keeper_uid
        for c in compute_vault_diff(manifest, live, adopt=True, manifest_name="demo")
    }
    assert claimed == {"rec.a": _uid("rec2"), "rec.b": _uid("rec3")}


def test_msp_ownership_fails_closed_on_malformed_or_non_mapping_note() -> None:
    title = "km_sidecar_index::msp::123"
    for raw_notes in ("not-json{", json.dumps(["unexpected-list"])):
        params = SimpleNamespace(
            enterprise={"enterprise_id": "123"},
            record_cache={
                "SIDE1": {"data_unencrypted": json.dumps({"title": title, "notes": raw_notes})}
            },
            record_owner_cache={"SIDE1": SimpleNamespace(owner=True)},
        )
        with pytest.raises(CapabilityError, match="unreadable"):
            msp_ownership.load_msp_markers(params)


def test_msp_ownership_round_trip_uses_expected_marker() -> None:
    marker = msp_ownership.msp_marker(name="Acme", manifest="msp-main")
    rows = [{"mc_enterprise_id": "77", "name": "Acme"}]
    title = "km_sidecar_index::msp::123"
    notes = json.dumps(
        {
            "kind": "km_sidecar_index",
            "family": "msp-environment.v1",
            "managed_companies": {"77": marker},
        }
    )
    params = SimpleNamespace(
        enterprise={"enterprise_id": "123"},
        record_cache={"SIDE1": {"data_unencrypted": json.dumps({"title": title, "notes": notes})}},
        record_owner_cache={"SIDE1": SimpleNamespace(owner=True)},
    )
    out = msp_ownership.apply_msp_markers(rows, params)
    assert out[0]["manager"] == "msp-main"
    assert out[0]["marker"]["uid_ref"] == "Acme"
    assert (
        encode_marker(uid_ref="Acme", manifest="msp-main", resource_type="managed_company")[
            "manifest"
        ]
        == "msp-main"
    )


def test_tenant_export_vault_file_strips_secret_notes_even_when_notes_enabled() -> None:
    from keeper_manifest.cli.tenant_export import TenantExport, _vault_file

    export = TenantExport()
    root = {"uid": _uid("fld"), "path": "Apps"}
    rows = [
        LiveRecord(
            keeper_uid=_uid("recnote1"),
            title="Note Secret Share",
            resource_type="login",
            folder_uid=_uid("fld"),
            owned=True,
            payload={
                "title": "Note Secret Share",
                "type": "login",
                "notes": f"share link {_SYNTH_SHARE_LINK}",
                "fields": [{"type": "login", "value": ["alice"]}],
                "custom": [],
            },
        ),
        LiveRecord(
            keeper_uid=_uid("recnote2"),
            title="Plain Note Safe",
            resource_type="login",
            folder_uid=_uid("fld"),
            owned=True,
            payload={
                "title": "Plain Note Safe",
                "type": "login",
                "notes": "non-secret runbook pointer",
                "fields": [{"type": "login", "value": ["bob"]}],
                "custom": [],
            },
        ),
    ]

    exported = _vault_file(export, rows, root, notes=True)
    assert exported is not None
    by_title = {r["title"]: r for r in exported.document["records"]}
    assert "notes" not in by_title["Note Secret Share"]
    assert _SYNTH_SHARE_KEY not in json.dumps(exported.document)
    assert by_title["Plain Note Safe"]["notes"] == "non-secret runbook pointer"
    assert any("notes" in item["reason"] for item in export.skipped)


def test_tenant_export_vault_file_preserves_safe_notes_on_fields_hit_and_reports_custom_skip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from keeper_manifest.cli import tenant_export
    from keeper_manifest.cli.tenant_export import TenantExport, _vault_file

    def _fake_find(doc: Any) -> list[str]:
        hits: list[str] = []
        for rec in doc.get("records", []):
            for item in rec.get("fields", []):
                if "CRED_FIELD_HIT" in str(item.get("value", "")):
                    hits.append("fields")
            for item in rec.get("custom", []):
                if "CRED_CUSTOM_HIT" in str(item.get("value", "")):
                    hits.append("custom")
        return hits

    monkeypatch.setattr(tenant_export, "find_credential_values", _fake_find)
    export = TenantExport()
    root = {"uid": _uid("fld"), "path": "Apps"}
    rows = [
        LiveRecord(
            keeper_uid=_uid("recfld1"),
            title="Fields Only Hit",
            resource_type="login",
            folder_uid=_uid("fld"),
            owned=True,
            payload={
                "title": "Fields Only Hit",
                "type": "login",
                "notes": "safe operational notes",
                "fields": [{"type": "login", "value": ["CRED_FIELD_HIT"]}],
                "custom": [{"type": "text", "label": "Env", "value": ["prod"]}],
            },
        ),
        LiveRecord(
            keeper_uid=_uid("reccust1"),
            title="Custom Hit",
            resource_type="login",
            folder_uid=_uid("fld"),
            owned=True,
            payload={
                "title": "Custom Hit",
                "type": "login",
                "notes": "safe operational notes",
                "fields": [{"type": "login", "value": ["alice"]}],
                "custom": [{"type": "text", "label": "Misc", "value": ["CRED_CUSTOM_HIT"]}],
            },
        ),
    ]

    exported = _vault_file(export, rows, root, notes=True)
    assert exported is not None
    by_title = {r["title"]: r for r in exported.document["records"]}
    assert by_title["Fields Only Hit"]["notes"] == "safe operational notes"
    assert "fields" not in by_title["Fields Only Hit"]
    assert "Custom Hit" not in by_title
    assert any(
        item["title"] == "Custom Hit" and "custom fields" in item["reason"]
        for item in export.skipped
    )
