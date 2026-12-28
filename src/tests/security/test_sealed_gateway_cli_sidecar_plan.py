"""Whole-stack Click CLI tests for first-class sidecar plan/apply operations.

Covers:
1. Same-path script byte edit (Option A: sole-link GC warning + notification):
   ``plan`` -> ``apply`` (``--plan`` + ``--expected-plan-sha256``) -> edit bytes
   in place at the same script path -> ``plan`` (non-clean exit 2, actionable
   ``pam_rotation_script`` UPDATE, changed SHA-256, GC warning rendered) ->
   mutate staged bytes after ``plan`` before ``apply`` (fail-closed refusal,
   0 writes/unlinks) -> restore matching bytes -> ``apply`` (v2 uploaded, old
   unlinked, Option A GC warning observed) -> final ``plan`` (exit 0 clean).
2. Same-path script byte edit (Option B: ``script_archive_record_uid``):
   pre-apply plan displays ``script_archive_record_uid`` and
   ``retention=archived_to_private_record``; apply archives old script before
   unlink; final ``plan`` is clean.
3. Sibling holdouts through the full Click CLI stack:
   - Filename swap (``rot-v1.sh`` -> ``rot-v2.sh``).
   - ``attachments`` byte edit (non-clean plan + apply-time drift refusal + apply).
   - ``pam_folder_permission`` drift (standalone sidecar plan + apply).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import plan_context as cli_plan_context
from keeper_manifest.cli.main import EXIT_CAPABILITY
from keeper_manifest.cli.main import cli as cli_group
from keeper_manifest.core.apply_state import DurableContextIdentity
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.providers import commander_cli
from keeper_manifest.providers._commander_handlers import _vault_records
from keeper_manifest.providers._commander_handlers.pam_core import PamCoreHandler
from keeper_manifest.providers.commander_cli import CommanderCliProvider

UID_FOLDER = "F" * 22
UID_USERS_FOLDER = "G" * 22
UID_CFG = "C" * 22
UID_RES = "R" * 22
UID_USER = "U" * 22
UID_ARCHIVE = "Q" * 22


def _make_v3_user_record(entries: list[dict[str, Any]], *, revision: int = 1) -> dict[str, Any]:
    return {
        "record_uid": UID_USER,
        "version": 3,
        "revision": revision,
        "data_unencrypted": json.dumps(
            {
                "type": "pamUser",
                "title": "dbadmin",
                "fields": [
                    {"type": "login", "value": ["dbadmin"]},
                    {"type": "script", "value": list(entries)},
                ],
            }
        ),
    }


def _make_v4_file_record(uid: str, *, name: str, data: bytes, revision: int = 1) -> dict[str, Any]:
    return {
        "record_uid": uid,
        "version": 4,
        "revision": revision,
        "data_unencrypted": json.dumps(
            {
                "name": name,
                "title": name,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        ),
    }


def _make_archive_v3_record(uid: str, *, file_refs: list[str] | None = None) -> dict[str, Any]:
    fields: list[dict[str, Any]] = [{"type": "login", "value": ["archive"]}]
    if file_refs:
        fields.append({"type": "fileRef", "value": list(file_refs)})
    return {
        "record_uid": uid,
        "version": 3,
        "revision": 1,
        "shared": False,
        "record_key_unencrypted": b"\x07" * 32,
        "shares": {
            "shared_folder_permissions": [],
            "user_permissions": [{"username": "owner@example.com", "owner": True}],
        },
        "data_unencrypted": json.dumps(
            {
                "type": "login",
                "title": "script-archive",
                "notes": "",
                "fields": fields,
                "custom": [],
            }
        ).encode("utf-8"),
    }


def _make_resource_v3_record(
    uid: str,
    *,
    attachments: list[dict[str, Any]] | None = None,
    revision: int = 1,
) -> dict[str, Any]:
    return {
        "record_uid": uid,
        "version": 3,
        "revision": revision,
        "attachments": list(attachments or []),
        "data_unencrypted": json.dumps(
            {
                "type": "pamMachine",
                "title": "app-host",
                "fields": [{"type": "pamHostname", "value": [{"hostName": "host.example"}]}],
                "attachments": list(attachments or []),
            }
        ),
    }


def _write_manifest(
    path: Path,
    *,
    scripts: list[dict[str, Any]] | None = None,
    archive_uid: str | None = None,
    attachments: list[str] | None = None,
    folder_permissions: list[dict[str, Any]] | None = None,
) -> None:
    user_doc: dict[str, Any] = {
        "uid_ref": "u.app",
        "type": "pamUser",
        "title": "dbadmin",
        "login": "dbadmin",
    }
    if scripts is not None:
        user_doc["scripts"] = scripts
    if archive_uid is not None:
        user_doc["script_archive_record_uid"] = archive_uid

    res_doc: dict[str, Any] = {
        "uid_ref": "res.app",
        "type": "pamMachine",
        "title": "app-host",
        "host": "host.example",
        "pam_configuration_uid_ref": "cfg.main",
        "shared_folder": "resources",
        "users": [user_doc],
    }
    if attachments is not None:
        res_doc["attachments"] = attachments

    sf_res: dict[str, Any] = {
        "uid_ref": "sf.resources",
        "keeper_uid": UID_FOLDER,
        "manage_users": True,
        "manage_records": True,
    }
    if folder_permissions is not None:
        sf_res["permissions"] = folder_permissions

    manifest = {
        "schema": "pam-environment.v1",
        "version": "1",
        "name": "cli-sidecar-test",
        "shared_folders": {
            "resources": sf_res,
            "users": {
                "uid_ref": "sf.users",
                "keeper_uid": UID_USERS_FOLDER,
                "manage_users": True,
                "manage_records": True,
            },
        },
        "gateways": [
            {
                "uid_ref": "gw.main",
                "name": "gw-main",
                "mode": "reference_existing",
            }
        ],
        "pam_configurations": [
            {
                "uid_ref": "cfg.main",
                "environment": "local",
                "title": "cfg-main",
                "gateway_uid_ref": "gw.main",
                "options": {
                    "connections": "on",
                    "rotation": "on",
                    "tunneling": "on",
                    "remote_browser_isolation": "off",
                    "graphical_session_recording": "off",
                    "text_session_recording": "off",
                    "ai_threat_detection": "off",
                    "ai_terminate_session_on_detection": "off",
                },
                "network_id": "cli-test-net",
                "network_cidr": "10.60.0.0/24",
            }
        ],
        "resources": [res_doc],
    }
    path.write_text(yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8")


def _install_cli_vault(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    manifest_name: str = "cli-sidecar-test",
    with_archive: bool = False,
    drop_file_record_on_delete: bool = True,
    initial_folder_users: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    monkeypatch.setattr(
        commander_cli, "resolve_safe_keeper_executable", lambda _bin: "/usr/bin/keeper"
    )
    monkeypatch.setattr(commander_cli, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setattr(
        PamCoreHandler,
        "_apply_pam_import_or_extend",
        lambda *_a, **_kw: pytest.fail("must not invoke pam project import/extend"),
    )
    monkeypatch.delenv("KEEPER_DECLARATIVE_FOLDER", raising=False)
    monkeypatch.setenv("KEEPER_MANIFEST_ALLOW_PLAINTEXT_CREDENTIALS", "1")

    script_entries: list[dict[str, Any]] = []
    script_blobs: dict[str, bytes] = {}
    att_blobs: dict[str, bytes] = {}
    att_meta: list[dict[str, Any]] = []
    dispatches: list[list[str]] = []
    share_calls: list[dict[str, Any]] = []
    archive_links: list[tuple[str, str]] = []
    minted: list[str] = []
    pending_script_uploads: list[tuple[str, str, bytes, str, list[str]]] = []
    pending_script_deletes: list[str] = []
    pending_att_uploads: list[tuple[str, bytes]] = []

    record_cache: dict[str, Any] = {
        UID_USER: _make_v3_user_record(script_entries),
        UID_RES: _make_resource_v3_record(UID_RES, attachments=att_meta),
    }
    owner_cache: dict[str, Any] = {
        UID_USER: SimpleNamespace(owner=True),
        UID_RES: SimpleNamespace(owner=True),
    }
    if with_archive:
        record_cache[UID_ARCHIVE] = _make_archive_v3_record(UID_ARCHIVE)
        owner_cache[UID_ARCHIVE] = SimpleNamespace(owner=True)

    shared_folder_cache: dict[str, Any] = {
        UID_FOLDER: {
            "shared_folder_uid": UID_FOLDER,
            "users": list(initial_folder_users or []),
        },
        UID_USERS_FOLDER: {
            "shared_folder_uid": UID_USERS_FOLDER,
            "users": [],
        },
    }
    params = SimpleNamespace(
        enterprise_id="tenant-cli-test",
        mc_context_id="mc-cli-test",
        record_cache=record_cache,
        record_owner_cache=owner_cache,
        record_rotation_cache={},
        subfolder_record_cache={},
        folder_cache={},
        shared_folder_cache=shared_folder_cache,
        root_folder=None,
    )

    def _build_live_records() -> list[LiveRecord]:
        return [
            LiveRecord(
                keeper_uid=UID_CFG,
                title="cfg-main",
                resource_type="pam_configuration",
                marker=encode_marker(
                    uid_ref="cfg.main",
                    manifest=manifest_name,
                    resource_type="pam_configuration",
                ),
                payload={
                    "environment": "local",
                    "title": "cfg-main",
                    "gateway_uid_ref": "gw.main",
                    "options": {
                        "connections": "on",
                        "rotation": "on",
                        "tunneling": "on",
                        "remote_browser_isolation": "off",
                        "graphical_session_recording": "off",
                        "text_session_recording": "off",
                        "ai_threat_detection": "off",
                        "ai_terminate_session_on_detection": "off",
                    },
                    "network_id": "cli-test-net",
                    "network_cidr": "10.60.0.0/24",
                },
                owned=True,
                revision=1,
            ),
            LiveRecord(
                keeper_uid=UID_RES,
                title="app-host",
                resource_type="pamMachine",
                marker=encode_marker(
                    uid_ref="res.app",
                    manifest=manifest_name,
                    resource_type="pamMachine",
                ),
                payload={
                    "type": "pamMachine",
                    "title": "app-host",
                    "host": "host.example",
                    "pam_configuration_uid_ref": "cfg.main",
                    "shared_folder": "resources",
                },
                owned=True,
                revision=int(record_cache[UID_RES].get("revision", 1)),
            ),
            LiveRecord(
                keeper_uid=UID_USER,
                title="dbadmin",
                resource_type="pamUser",
                marker=encode_marker(
                    uid_ref="u.app",
                    manifest=manifest_name,
                    resource_type="pamUser",
                ),
                payload={
                    "type": "pamUser",
                    "title": "dbadmin",
                    "login": "dbadmin",
                },
                owned=True,
                revision=int(record_cache[UID_USER].get("revision", 1)),
            ),
        ]

    def _sync_down(p: Any) -> None:
        user_changed = False
        while pending_script_uploads:
            uid, name, data, cmd_val, cred_vals = pending_script_uploads.pop(0)
            script_blobs[uid] = data
            script_entries.append({"fileRef": uid, "command": cmd_val, "recordRef": cred_vals})
            p.record_cache[uid] = _make_v4_file_record(uid, name=name, data=data)
            p.record_owner_cache[uid] = SimpleNamespace(owner=True)
            user_changed = True
        while pending_script_deletes:
            del_uid = pending_script_deletes.pop(0)
            script_entries[:] = [e for e in script_entries if e.get("fileRef") != del_uid]
            if drop_file_record_on_delete:
                linked_in_archive = with_archive and any(del_uid == ref for _, ref in archive_links)
                if not linked_in_archive:
                    p.record_cache.pop(del_uid, None)
            user_changed = True
        if user_changed:
            cur_rev = int(p.record_cache[UID_USER].get("revision", 1)) + 1
            p.record_cache[UID_USER] = _make_v3_user_record(script_entries, revision=cur_rev)

        res_changed = False
        while pending_att_uploads:
            name, data = pending_att_uploads.pop(0)
            att_blobs[name] = data
            att_meta[:] = [m for m in att_meta if m.get("name") != name]
            att_meta.append(
                {
                    "id": f"att-{name}",
                    "name": name,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            )
            res_changed = True
        if res_changed:
            cur_rev = int(p.record_cache[UID_RES].get("revision", 1)) + 1
            p.record_cache[UID_RES] = _make_resource_v3_record(
                UID_RES, attachments=att_meta, revision=cur_rev
            )

    class _FakeDownload:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def download_to_stream(self, _p: Any, sink: Any) -> int:
            sink.write(self._data)
            return len(self._data)

    def _prepare_dl(_p: Any, uid: str, name: str | None = None) -> list[_FakeDownload]:
        if name is not None:
            blob = att_blobs.get(name)
            return [_FakeDownload(blob)] if blob is not None else []
        blob = script_blobs.get(uid)
        return [_FakeDownload(blob)] if blob is not None else []

    monkeypatch.setattr(
        _vault_records,
        "keeper_api_module",
        lambda: SimpleNamespace(sync_down=_sync_down),
    )
    monkeypatch.setattr(
        _vault_records,
        "commander_module",
        lambda mod_name: (
            SimpleNamespace(prepare_attachment_download=_prepare_dl)
            if mod_name == "keepercommander.attachment"
            else None
        ),
    )

    # Mock Option B archive-link SDK transport (exercising real gateway code).
    def _serialize_typed_record(rec: Any) -> bytes:
        def _dump_field(f: Any) -> dict[str, Any]:
            out: dict[str, Any] = {"type": f.type, "value": list(f.value)}
            if getattr(f, "label", None):
                out["label"] = f.label
            return out

        return json.dumps(
            {
                "type": rec.type_name,
                "title": rec.title,
                "notes": rec.notes,
                "fields": [_dump_field(f) for f in rec.fields],
                "custom": [_dump_field(f) for f in rec.custom],
            }
        ).encode("utf-8")

    def _fake_update_record(p: Any, record: Any, skip_extra: bool = False) -> None:
        _ = skip_extra
        raw_bytes = _serialize_typed_record(record)
        parsed = json.loads(raw_bytes.decode("utf-8"))
        for fld in parsed.get("fields") or []:
            if fld.get("type") == "fileRef":
                for ref in fld.get("value") or []:
                    pair = (record.record_uid, str(ref))
                    if pair not in archive_links:
                        archive_links.append(pair)
        existing = dict(p.record_cache[record.record_uid])
        existing["data_unencrypted"] = raw_bytes
        existing["revision"] = int(existing.get("revision", 1)) + 1
        p.record_cache[record.record_uid] = existing

    from keepercommander import vault as kc_vault  # noqa: PLC0415

    fake_api = SimpleNamespace(sync_down=_sync_down, get_record_shares=None)
    fake_rm = SimpleNamespace(update_record=_fake_update_record)
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_vault_module",
        lambda: kc_vault,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_record_management_module",
        lambda: fake_rm,
    )
    monkeypatch.setattr(
        "keeper_manifest.providers._commander_facade.keeper_api_module",
        lambda: fake_api,
    )
    monkeypatch.setattr(_vault_records, "keeper_api_module", lambda: fake_api)

    def _make_provider(*args: Any, **kwargs: Any) -> CommanderCliProvider:
        prov = CommanderCliProvider(*args, **kwargs)
        prov._keeper_params = params
        prov._last_in_process_params = params
        if prov._apply_manifest_path is None:
            prov._apply_manifest_path = str(tmp_path / "manifest.yaml")
        monkeypatch.setattr(prov, "_get_keeper_params", lambda: params)
        monkeypatch.setattr(prov, "_with_keeper_session_refresh", lambda fn: fn())
        prov._require_vault_record_owner = lambda *_a, **_kw: None  # type: ignore[method-assign]
        monkeypatch.setattr(prov, "discover", _build_live_records)
        prov._durable_context_identity = lambda: DurableContextIdentity(  # type: ignore[attr-defined]
            provider="commander",
            principal="owner@example.com",
            tenant_id="tenant-cli-test",
            target_mc="mc-cli-test",
            folder_uid=UID_FOLDER,
            account_binding_verified=True,
        )

        def _run_cmd(argv: list[str]) -> str:
            dispatches.append(list(argv))
            if argv[:4] == ["pam", "rotation", "script", "delete"]:
                ref = next(t for t in argv if t.startswith("--script=")).removeprefix("--script=")
                pending_script_deletes.append(ref)
                return ""
            if argv[:4] == ["pam", "rotation", "script", "add"]:
                p_arg = next(t for t in argv if t.startswith("--script=")).removeprefix("--script=")
                cmd_val = next(
                    (
                        t.removeprefix("--script-command=")
                        for t in argv
                        if t.startswith("--script-command=")
                    ),
                    "",
                )
                creds = [
                    t.removeprefix("--add-credential=")
                    for t in argv
                    if t.startswith("--add-credential=")
                ]
                sp = Path(p_arg)
                new_uid = f"Z{len(minted):021d}"
                minted.append(new_uid)
                pending_script_uploads.append((new_uid, sp.name, sp.read_bytes(), cmd_val, creds))
                return ""
            if argv[:1] == ["upload-attachment"]:
                file_arg = next(
                    (t.removeprefix("--file=") for t in argv if t.startswith("--file=")),
                    None,
                )
                if file_arg is None:
                    file_idx = argv.index("--file") + 1
                    file_arg = argv[file_idx]
                fp = Path(file_arg)
                pending_att_uploads.append((fp.name, fp.read_bytes()))
                return ""
            raise AssertionError(f"unexpected argv in CLI sidecar test: {argv!r}")

        prov._run_cmd = _run_cmd  # type: ignore[method-assign]

        def _share_folder_to_grantee(
            *,
            shared_folder_uid: str,
            grantee_kind: str,
            identifier: str,
            manage_records: bool,
            manage_users: bool,
        ) -> None:
            share_calls.append(
                {
                    "shared_folder_uid": shared_folder_uid,
                    "grantee_kind": grantee_kind,
                    "identifier": identifier,
                    "manage_records": manage_records,
                    "manage_users": manage_users,
                }
            )
            users = shared_folder_cache[shared_folder_uid]["users"]
            for u in users:
                if u["username"].casefold() == identifier.casefold():
                    u["manage_records"] = manage_records
                    u["manage_users"] = manage_users
                    return
            users.append(
                {
                    "username": identifier,
                    "manage_records": manage_records,
                    "manage_users": manage_users,
                }
            )

        prov._share_folder_to_grantee = _share_folder_to_grantee  # type: ignore[method-assign]
        return prov

    monkeypatch.setattr(cli_plan_context, "CommanderCliProvider", _make_provider)
    return {
        "params": params,
        "script_entries": script_entries,
        "script_blobs": script_blobs,
        "att_blobs": att_blobs,
        "dispatches": dispatches,
        "share_calls": share_calls,
        "archive_links": archive_links,
        "minted": minted,
    }


def _extract_plan_sha(output: str, plan_path: Path) -> str:
    assert plan_path.exists()
    match = re.search(r"sha256:\s*([0-9a-f]{64})", output)
    assert match is not None, f"missing sha256 digest in plan --out output:\n{output}"
    return match.group(1)


def test_cli_same_path_script_edit_option_a_full_cycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Full Click CLI cycle: plan -> apply -> edit bytes -> plan -> drift refuse -> apply -> clean."""
    runner = CliRunner()
    manifest_path = tmp_path / "manifest.yaml"
    script_path = tmp_path / "rot.sh"
    body_v1 = b"#!/bin/sh\necho v1\n"
    body_v2 = b"#!/bin/sh\necho v2-updated\n"
    body_tampered = b"#!/bin/sh\necho tampered-after-plan\n"
    script_path.write_bytes(body_v1)
    _write_manifest(manifest_path, scripts=[{"file": "rot.sh"}])
    vault = _install_cli_vault(tmp_path, monkeypatch, with_archive=False)

    # 1. Initial plan -> actionable CREATE for pam_rotation_script.
    plan1 = tmp_path / "plan1.json"
    res = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--out", str(plan1), str(manifest_path)],
        env={"COLUMNS": "240"},
    )
    assert res.exit_code == 2, res.output
    p1_data = json.loads(plan1.read_text(encoding="utf-8"))
    sha1 = _extract_plan_sha(res.output, plan1)
    assert any(
        op["resource_type"] == "pam_rotation_script"
        and op["kind"] == "create"
        and op["step_digest"]
        for op in p1_data["operations"]
    )
    res_j1 = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--json", str(manifest_path)],
    )
    assert res_j1.exit_code == 2, res_j1.output
    j1_changes = json.loads(res_j1.output)["changes"]
    assert any(
        ch["resource_type"] == "pam_rotation_script"
        and ch["kind"] == "create"
        and ch["after"]["source_sha256"] == hashlib.sha256(body_v1).hexdigest()
        for ch in j1_changes
    )

    # 2. Apply plan1 -> uploads v1.
    res = runner.invoke(
        cli_group,
        [
            "apply",
            "--provider",
            "commander",
            "--plan",
            str(plan1),
            "--expected-plan-sha256",
            sha1,
            "--auto-approve",
            str(manifest_path),
        ],
    )
    assert res.exit_code == 0, res.output
    assert len(vault["script_entries"]) == 1
    v1_uid = vault["script_entries"][0]["fileRef"]
    assert vault["script_blobs"][v1_uid] == body_v1

    # 3. Clean plan after initial apply.
    res = runner.invoke(cli_group, ["plan", "--provider", "commander", str(manifest_path)])
    assert res.exit_code == 0, res.output

    # 4. Edit bytes IN PLACE at the SAME script path.
    script_path.write_bytes(body_v2)
    plan2 = tmp_path / "plan2.json"
    res = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--out", str(plan2), str(manifest_path)],
        env={"COLUMNS": "240"},
    )
    assert res.exit_code == 2, res.output
    assert "script_archive_record_uid" in res.output
    assert "sole-link" in res.output.lower()
    p2_data = json.loads(plan2.read_text(encoding="utf-8"))
    sha2 = _extract_plan_sha(res.output, plan2)
    assert p2_data["intent_digest"] != p1_data["intent_digest"]
    p2_script_ops = [
        op for op in p2_data["operations"] if op["resource_type"] == "pam_rotation_script"
    ]
    assert len(p2_script_ops) == 1
    assert p2_script_ops[0]["kind"] == "update"
    res_j2 = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--json", str(manifest_path)],
    )
    assert res_j2.exit_code == 2, res_j2.output
    j2_script = [
        ch
        for ch in json.loads(res_j2.output)["changes"]
        if ch["resource_type"] == "pam_rotation_script"
    ]
    assert len(j2_script) == 1
    assert j2_script[0]["kind"] == "update"
    assert j2_script[0]["before"]["sha256"] == hashlib.sha256(body_v1).hexdigest()
    assert j2_script[0]["after"]["source_sha256"] == hashlib.sha256(body_v2).hexdigest()
    assert j2_script[0]["after"]["retention"] == "unlink_sole_link_gc_risk"

    # 5. Mutate staged bytes AFTER plan2, BEFORE apply -> MUST fail closed with 0 writes/unlinks.
    dispatches_before = len(vault["dispatches"])
    script_path.write_bytes(body_tampered)
    res = runner.invoke(
        cli_group,
        [
            "apply",
            "--provider",
            "commander",
            "--plan",
            str(plan2),
            "--expected-plan-sha256",
            sha2,
            "--auto-approve",
            str(manifest_path),
        ],
    )
    assert res.exit_code == EXIT_CAPABILITY, res.output
    assert "intent_digest drifted" in res.output
    assert len(vault["dispatches"]) == dispatches_before
    assert vault["script_entries"][0]["fileRef"] == v1_uid

    # 6. Restore matching v2 bytes -> apply succeeds (v2 uploaded, v1 unlinked, GC warning emitted).
    script_path.write_bytes(body_v2)
    with caplog.at_level(logging.WARNING):
        res = runner.invoke(
            cli_group,
            [
                "apply",
                "--provider",
                "commander",
                "--plan",
                str(plan2),
                "--expected-plan-sha256",
                sha2,
                "--auto-approve",
                str(manifest_path),
            ],
        )
    assert res.exit_code == 0, res.output
    assert len(vault["script_entries"]) == 1
    v2_uid = vault["script_entries"][0]["fileRef"]
    assert v2_uid != v1_uid
    assert vault["script_blobs"][v2_uid] == body_v2
    assert v1_uid not in vault["params"].record_cache
    assert any("Keeper Cloud" in r.getMessage() for r in caplog.records)

    # 7. Final plan is clean.
    res = runner.invoke(cli_group, ["plan", "--provider", "commander", str(manifest_path)])
    assert res.exit_code == 0, res.output


def test_cli_same_path_script_edit_option_b_archive_uid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Option B renders script_archive_record_uid pre-apply and archives old script before unlink."""
    runner = CliRunner()
    manifest_path = tmp_path / "manifest.yaml"
    script_path = tmp_path / "rot.sh"
    body_v1 = b"#!/bin/sh\necho archive-v1\n"
    body_v2 = b"#!/bin/sh\necho archive-v2\n"
    script_path.write_bytes(body_v1)
    _write_manifest(manifest_path, scripts=[{"file": "rot.sh"}], archive_uid=UID_ARCHIVE)
    vault = _install_cli_vault(tmp_path, monkeypatch, with_archive=True)

    plan1 = tmp_path / "plan1.json"
    res = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--out", str(plan1), str(manifest_path)],
    )
    assert res.exit_code == 2, res.output
    p1_sha = _extract_plan_sha(res.output, plan1)
    res = runner.invoke(
        cli_group,
        [
            "apply",
            "--provider",
            "commander",
            "--plan",
            str(plan1),
            "--expected-plan-sha256",
            p1_sha,
            "--auto-approve",
            str(manifest_path),
        ],
    )
    assert res.exit_code == 0, res.output
    v1_uid = vault["script_entries"][0]["fileRef"]

    # Edit bytes in place -> plan must show archive UID and retention.
    script_path.write_bytes(body_v2)
    plan2 = tmp_path / "plan2.json"
    res = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--out", str(plan2), str(manifest_path)],
        env={"COLUMNS": "240"},
    )
    assert res.exit_code == 2, res.output
    assert "QQ***QQ" in res.output
    assert "archived_to_private_record" in res.output
    res_j2 = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--json", str(manifest_path)],
    )
    assert res_j2.exit_code == 2, res_j2.output
    j2_script = next(
        ch
        for ch in json.loads(res_j2.output)["changes"]
        if ch["resource_type"] == "pam_rotation_script"
    )
    assert j2_script["after"]["script_archive_record_uid"] == "QQ***QQ"
    assert j2_script["after"]["retention"] == "archived_to_private_record"

    # Apply archives old script before unlink and retains it in record_cache.
    p2_sha = _extract_plan_sha(res.output, plan2)
    res = runner.invoke(
        cli_group,
        [
            "apply",
            "--provider",
            "commander",
            "--plan",
            str(plan2),
            "--expected-plan-sha256",
            p2_sha,
            "--auto-approve",
            str(manifest_path),
        ],
    )
    assert res.exit_code == 0, res.output
    assert (UID_ARCHIVE, v1_uid) in vault["archive_links"]
    assert v1_uid in vault["params"].record_cache
    assert vault["script_blobs"][vault["script_entries"][0]["fileRef"]] == body_v2

    # Final plan is clean.
    res = runner.invoke(cli_group, ["plan", "--provider", "commander", str(manifest_path)])
    assert res.exit_code == 0, res.output


def test_cli_sibling_holdouts_filename_swap_attachment_and_folder_perm(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Filename swap, attachment byte edit + drift refusal, and folder permission drift via CLI."""
    runner = CliRunner()
    manifest_path = tmp_path / "manifest.yaml"
    (tmp_path / "rot-v1.sh").write_bytes(b"#!/bin/sh\necho s1\n")
    (tmp_path / "rot-v2.sh").write_bytes(b"#!/bin/sh\necho s2\n")
    att_path = tmp_path / "cert.pem"
    att_path.write_bytes(b"CERT-V1")

    _write_manifest(
        manifest_path,
        scripts=[{"file": "rot-v1.sh"}],
        attachments=["cert.pem"],
        folder_permissions=[
            {"name": "ops@example.com", "manage_records": False, "manage_users": False}
        ],
    )
    vault = _install_cli_vault(
        tmp_path,
        monkeypatch,
        initial_folder_users=[
            {"username": "ops@example.com", "manage_records": False, "manage_users": False}
        ],
    )

    # Initial apply creates rot-v1.sh and uploads cert.pem.
    p1 = tmp_path / "p1.json"
    res = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--out", str(p1), str(manifest_path)],
    )
    assert res.exit_code == 2, res.output
    p1_sha = _extract_plan_sha(res.output, p1)
    res = runner.invoke(
        cli_group,
        [
            "apply",
            "--provider",
            "commander",
            "--plan",
            str(p1),
            "--expected-plan-sha256",
            p1_sha,
            "--auto-approve",
            str(manifest_path),
        ],
    )
    assert res.exit_code == 0, res.output
    assert (
        runner.invoke(cli_group, ["plan", "--provider", "commander", str(manifest_path)]).exit_code
        == 0
    )

    # Sibling 1: filename swap (rot-v1.sh -> rot-v2.sh).
    # Sibling 2: attachment byte edit (CERT-V1 -> CERT-V2).
    # Sibling 3: folder permission drift (manage_records: False -> True).
    att_path.write_bytes(b"CERT-V2")
    _write_manifest(
        manifest_path,
        scripts=[{"file": "rot-v2.sh"}],
        attachments=["cert.pem"],
        folder_permissions=[
            {"name": "ops@example.com", "manage_records": True, "manage_users": False}
        ],
    )
    p2 = tmp_path / "p2.json"
    res = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--out", str(p2), str(manifest_path)],
        env={"COLUMNS": "240"},
    )
    assert res.exit_code == 2, res.output
    p2_sha = _extract_plan_sha(res.output, p2)
    p2_ops = json.loads(p2.read_text(encoding="utf-8"))["operations"]
    op_types = {op["resource_type"]: op for op in p2_ops}
    assert op_types["pam_rotation_script"]["kind"] == "create"
    assert op_types["pam_resource_attachment"]["kind"] == "update"
    assert op_types["pam_folder_permission"]["kind"] == "update"
    res_j2 = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--json", str(manifest_path)],
    )
    assert res_j2.exit_code == 2, res_j2.output
    j2_types = {
        ch["resource_type"]: ch
        for ch in json.loads(res_j2.output)["changes"]
        if ch["kind"] in ("create", "update")
    }
    assert j2_types["pam_rotation_script"]["after"]["logical_key"] == "rot-v2.sh"
    assert j2_types["pam_resource_attachment"]["after"]["source_sha256"] == (
        hashlib.sha256(b"CERT-V2").hexdigest()
    )
    assert j2_types["pam_folder_permission"]["after"]["manage_records"] is True

    # Mutate attachment bytes after plan -> fail closed with 0 uploads/dispatches.
    dispatches_before = len(vault["dispatches"])
    att_path.write_bytes(b"CERT-TAMPERED")
    res = runner.invoke(
        cli_group,
        [
            "apply",
            "--provider",
            "commander",
            "--plan",
            str(p2),
            "--expected-plan-sha256",
            p2_sha,
            "--auto-approve",
            str(manifest_path),
        ],
    )
    assert res.exit_code == EXIT_CAPABILITY, res.output
    assert "intent_digest drifted" in res.output
    assert len(vault["dispatches"]) == dispatches_before
    assert vault["att_blobs"]["cert.pem"] == b"CERT-V1"

    # Restore attachment bytes -> apply succeeds for all 3 sibling sidecars.
    att_path.write_bytes(b"CERT-V2")
    res = runner.invoke(
        cli_group,
        [
            "apply",
            "--provider",
            "commander",
            "--plan",
            str(p2),
            "--expected-plan-sha256",
            p2_sha,
            "--auto-approve",
            str(manifest_path),
        ],
    )
    assert res.exit_code == 0, res.output
    assert vault["att_blobs"]["cert.pem"] == b"CERT-V2"
    assert len(vault["share_calls"]) == 1
    assert vault["share_calls"][0]["manage_records"] is True

    # Final plan is clean.
    res = runner.invoke(cli_group, ["plan", "--provider", "commander", str(manifest_path)])
    assert res.exit_code == 0, res.output


def test_cli_duplicate_script_case_collision_conflicts_zero_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Equal-byte a/rot.sh and b/ROT.SH under one pamUser.scripts conflict with zero dispatches."""
    runner = CliRunner()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    payload = b"#!/bin/sh\necho same-bytes\n"
    (tmp_path / "a" / "rot.sh").write_bytes(payload)
    (tmp_path / "b" / "ROT.SH").write_bytes(payload)

    manifest_path = tmp_path / "manifest.yaml"
    _write_manifest(
        manifest_path,
        scripts=[{"file": "a/rot.sh"}, {"file": "b/ROT.SH"}],
    )
    vault = _install_cli_vault(tmp_path, monkeypatch)

    res_j = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--json", str(manifest_path)],
    )
    assert res_j.exit_code != 0, res_j.output
    changes = json.loads(res_j.output)["changes"]
    script_rows = [c for c in changes if c["resource_type"] == "pam_rotation_script"]
    assert len(script_rows) == 1
    assert script_rows[0]["kind"] == "conflict"
    assert script_rows[0]["uid_ref"] == "u.app:script:rot.sh"
    assert "duplicate" in (script_rows[0]["reason"] or "").lower()

    res_apply = runner.invoke(
        cli_group,
        ["apply", "--provider", "commander", "--auto-approve", str(manifest_path)],
    )
    assert res_apply.exit_code != 0, res_apply.output
    assert vault["dispatches"] == []
    assert vault["script_entries"] == []


def test_cli_duplicate_attachment_case_collision_conflicts_zero_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Equal-byte a/cfg.txt and b/CFG.TXT under one pamMachine.attachments conflict with zero dispatches."""
    runner = CliRunner()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    payload = b"same-attachment-bytes\n"
    (tmp_path / "a" / "cfg.txt").write_bytes(payload)
    (tmp_path / "b" / "CFG.TXT").write_bytes(payload)

    manifest_path = tmp_path / "manifest.yaml"
    _write_manifest(
        manifest_path,
        attachments=["a/cfg.txt", "b/CFG.TXT"],
    )
    vault = _install_cli_vault(tmp_path, monkeypatch)

    res_j = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--json", str(manifest_path)],
    )
    assert res_j.exit_code != 0, res_j.output
    changes = json.loads(res_j.output)["changes"]
    att_rows = [c for c in changes if c["resource_type"] == "pam_resource_attachment"]
    assert len(att_rows) == 1
    assert att_rows[0]["kind"] == "conflict"
    assert att_rows[0]["uid_ref"] == "res.app:attachment:cfg.txt"
    assert "duplicate" in (att_rows[0]["reason"] or "").lower()

    res_apply = runner.invoke(
        cli_group,
        ["apply", "--provider", "commander", "--auto-approve", str(manifest_path)],
    )
    assert res_apply.exit_code != 0, res_apply.output
    assert vault["dispatches"] == []
    assert vault["att_blobs"] == {}


def test_cli_duplicate_folder_permission_conflicts_zero_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Duplicate pam_folder_permission entries differing only in case conflict with zero dispatches."""
    runner = CliRunner()
    manifest_path = tmp_path / "manifest.yaml"
    _write_manifest(
        manifest_path,
        folder_permissions=[
            {"name": "ops@example.com", "manage_records": True, "manage_users": False},
            {"name": "OPS@example.com", "manage_records": False, "manage_users": False},
        ],
    )
    vault = _install_cli_vault(tmp_path, monkeypatch)

    res_j = runner.invoke(
        cli_group,
        ["plan", "--provider", "commander", "--json", str(manifest_path)],
    )
    assert res_j.exit_code != 0, res_j.output
    changes = json.loads(res_j.output)["changes"]
    perm_rows = [c for c in changes if c["resource_type"] == "pam_folder_permission"]
    assert len(perm_rows) == 1
    assert perm_rows[0]["kind"] == "conflict"
    assert perm_rows[0]["uid_ref"] == "sf.resources:permission:ops@example.com"
    assert "duplicate" in (perm_rows[0]["reason"] or "").lower()

    res_apply = runner.invoke(
        cli_group,
        ["apply", "--provider", "commander", "--auto-approve", str(manifest_path)],
    )
    assert res_apply.exit_code != 0, res_apply.output
    assert vault["share_calls"] == []
    assert vault["dispatches"] == []


def test_index_planned_sidecar_rows_rejects_duplicates() -> None:
    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.errors import CapabilityError

    c1 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="res.app:attachment:cfg.txt",
        resource_type="pam_resource_attachment",
        title="app: cfg.txt",
    )
    c2 = Change(
        kind=ChangeKind.CREATE,
        uid_ref="res.app:attachment:CFG.TXT",
        resource_type="pam_resource_attachment",
        title="app: CFG.TXT",
    )
    with pytest.raises(CapabilityError, match="duplicate planned"):
        _vault_records._index_planned_sidecar_rows(
            [c1, c2],
            resource_type="pam_resource_attachment",
            family_label="attachments",
        )


def test_apply_sidecars_reject_duplicate_planned_and_manifest_entries_zero_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Direct apply_rotation_scripts and apply_resource_attachments fail closed on collisions."""
    from keeper_manifest.core.diff import Change, ChangeKind
    from keeper_manifest.core.errors import CapabilityError

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "rot.sh").write_bytes(b"#!/bin/sh\necho x\n")
    (tmp_path / "b" / "ROT.SH").write_bytes(b"#!/bin/sh\necho x\n")
    (tmp_path / "a" / "cfg.txt").write_bytes(b"same")
    (tmp_path / "b" / "CFG.TXT").write_bytes(b"same")
    manifest_path = tmp_path / "manifest.yaml"
    _write_manifest(
        manifest_path,
        scripts=[{"file": "a/rot.sh"}, {"file": "b/ROT.SH"}],
        attachments=["a/cfg.txt", "b/CFG.TXT"],
    )
    vault = _install_cli_vault(tmp_path, monkeypatch)
    manifest_data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    prov = cli_plan_context.CommanderCliProvider(
        apply_manifest_path=str(manifest_path),
        manifest_source=manifest_data,
    )
    live = prov.discover()
    vh = prov._vault_handler()

    # Duplicate manifest scripts against a single planned row must fail closed with 0 dispatches.
    one_script_row = Change(
        kind=ChangeKind.CREATE,
        uid_ref="u.app:script:rot.sh",
        resource_type="pam_rotation_script",
        title="dbadmin: rot.sh",
        keeper_uid=UID_USER,
        after={
            "target_uid": UID_USER,
            "source_sha256": hashlib.sha256(b"#!/bin/sh\necho x\n").hexdigest(),
            "source_size": 17,
        },
    )
    with pytest.raises(CapabilityError, match="duplicate"):
        vh.apply_rotation_scripts(live, planned_changes=[one_script_row])
    assert vault["dispatches"] == []

    # Duplicate planned script rows must fail closed with 0 dispatches.
    with pytest.raises(CapabilityError, match="duplicate planned"):
        vh.apply_rotation_scripts(live, planned_changes=[one_script_row, one_script_row])
    assert vault["dispatches"] == []

    # Duplicate manifest attachments against a single planned row must fail closed with 0 dispatches.
    one_att_row = Change(
        kind=ChangeKind.CREATE,
        uid_ref="res.app:attachment:cfg.txt",
        resource_type="pam_resource_attachment",
        title="app-host: cfg.txt",
        keeper_uid=UID_RES,
        after={
            "target_uid": UID_RES,
            "source_sha256": hashlib.sha256(b"same").hexdigest(),
            "source_size": 4,
        },
    )
    with pytest.raises(CapabilityError, match="duplicate"):
        vh.apply_resource_attachments(live, planned_changes=[one_att_row])
    assert vault["dispatches"] == []

    # Duplicate planned attachment rows must fail closed with 0 dispatches.
    with pytest.raises(CapabilityError, match="duplicate planned"):
        vh.apply_resource_attachments(live, planned_changes=[one_att_row, one_att_row])
    assert vault["dispatches"] == []
