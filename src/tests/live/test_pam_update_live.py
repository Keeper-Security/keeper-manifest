"""Live PAM lifecycle: create, change, rename and add, each as its own apply.

Covers what mocks could not show: a changed host must reach the vault, a rename
must not create a second record, a generated password must exist and survive
every later apply, and a repeated apply must still resolve local references.

Creates one uniquely named project with its own gateway, application and folder,
and removes only those. Use a lab tenant. Passwords are compared, never printed.

Skipped unless ``KEEPER_LIVE_TENANT=1`` and the KSM login helper variables are set.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import uuid
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
import yaml

_REQUIRES = ("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID", "KEEPER_MANIFEST_KSM_CONFIG")


class _Project:
    def __init__(self, params: Any, workdir: Path) -> None:
        self.params, self.workdir = params, workdir
        self.tag = "km-live-pam-" + uuid.uuid4().hex[:8]
        self.gateway_uid = self.folder_uid = self.app_uid = ""
        self.pre_record_uids: set[str] = set()
        self.pre_folder_uids: set[str] = set()
        self.pre_gateway_uids: set[str] = set()
        self.pre_app_uids: set[str] = set()
        self.created_record_uids: set[str] = set()
        self.created_folder_uids: set[str] = set()

    def _fresh_params(self) -> Any:
        """Open a fresh Commander session after separate CLI subprocess logins."""
        from keepercommander import api as _api

        from keeper_manifest.auth import KsmLoginHelper

        record_uid = (
            os.environ.get("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID")
            or os.environ.get("KEEPER_LIVE_KSM_RECORD_UID")
            or ""
        ).strip()
        ksm_cfg = (
            os.environ.get("KEEPER_MANIFEST_KSM_CONFIG")
            or os.environ.get("KEEPER_LIVE_KSM_CONFIG")
            or ""
        ).strip()
        if not record_uid or not ksm_cfg:
            raise RuntimeError("KSM env vars required for fresh live Commander session")
        helper = KsmLoginHelper(record_uid=record_uid, config_path=ksm_cfg)
        creds = helper.load_keeper_creds()
        cfg_path = os.environ.get("KEEPER_CONFIG", "").strip()
        if cfg_path and "config_path" not in creds:
            creds["config_path"] = str(Path(cfg_path).expanduser())
        fresh = helper.keeper_login(**creds)
        _api.sync_down(fresh)
        _api.query_enterprise(fresh)
        return fresh

    def _snapshot_folder_uids(self, params: Any) -> set[str]:
        uids: set[str] = set()
        for attr in ("folder_cache", "shared_folder_cache"):
            cache = getattr(params, attr, None)
            if isinstance(cache, dict):
                uids.update(str(uid) for uid in cache)
        return uids

    def _snapshot_gateway_uids(self, params: Any) -> set[str]:
        from keepercommander import utils
        from keepercommander.commands.pam import gateway_helper

        return {
            utils.base64_url_encode(row.controllerUid)
            for row in gateway_helper.get_all_gateways(params)
        }

    def _snapshot_app_uids(self, params: Any) -> set[str]:
        cache = getattr(params, "record_cache", None)
        if not isinstance(cache, dict):
            return set()
        return {
            str(uid)
            for uid, rec in cache.items()
            if isinstance(rec, dict) and rec.get("version") == 5
        }

    def _collect_records_in_folder_subtree(
        self, params: Any, target_folders: set[str]
    ) -> list[str]:
        if not target_folders:
            return []
        found: set[str] = set()
        sf_cache = getattr(params, "subfolder_record_cache", None)
        if isinstance(sf_cache, dict):
            for fuid in target_folders:
                entries = sf_cache.get(fuid)
                if isinstance(entries, (set, list, tuple, dict)):
                    for ruid in entries:
                        if ruid:
                            found.add(str(ruid))
        rec_cache = getattr(params, "record_cache", None)
        if isinstance(rec_cache, dict):
            for ruid, rec in rec_cache.items():
                if not ruid or not isinstance(rec, dict):
                    continue
                parent = rec.get("folder_uid") or rec.get("parent_uid")
                if isinstance(parent, str) and parent in target_folders:
                    found.add(str(ruid))
        return sorted(found)

    def _record_apply_outcomes(self, outcomes: list[dict[str, Any]]) -> None:
        """C371: Record ONLY exact native UIDs returned by this run's CREATE apply outcomes."""
        for entry in outcomes:
            if not isinstance(entry, dict):
                continue
            if entry.get("action") != "create":
                continue
            if entry.get("accepted") is not True or entry.get("observed") is not True:
                continue
            keeper_uid = str(entry.get("keeper_uid") or "").strip()
            uid_ref = str(entry.get("uid_ref") or "").strip()
            details = entry.get("details") if isinstance(entry.get("details"), dict) else {}
            if keeper_uid and uid_ref:
                if details.get("resource_type") == "folder" or details.get("is_folder") is True:
                    self.created_folder_uids.add(keeper_uid)
                else:
                    self.created_record_uids.add(keeper_uid)
            raw_folders = details.get("created_folder_uids")
            if isinstance(raw_folders, (list, tuple, set)):
                for fuid in raw_folders:
                    token = str(fuid or "").strip()
                    if token:
                        self.created_folder_uids.add(token)
            for key in ("resources_folder_uid", "users_folder_uid", "project_folder_uid"):
                token = str(details.get(key) or "").strip()
                if token:
                    self.created_folder_uids.add(token)

    def _folder_uids_postorder(self, params: Any, target_uids: set[str]) -> list[str]:
        folder_cache = getattr(params, "folder_cache", None)
        children: dict[str, list[str]] = {}
        if isinstance(folder_cache, dict):
            for uid in target_uids:
                node = folder_cache.get(uid)
                parent = str(getattr(node, "parent_uid", "") or "").strip() if node else ""
                if parent in target_uids:
                    children.setdefault(parent, []).append(uid)
        order: list[str] = []
        seen: set[str] = set()

        def _visit(uid: str) -> None:
            if uid in seen:
                return
            seen.add(uid)
            for child in sorted(children.get(uid, ())):
                _visit(child)
            order.append(uid)

        roots = sorted(uid for uid in target_uids if not any(uid in cs for cs in children.values()))
        for root in roots:
            _visit(root)
        for uid in sorted(target_uids):
            _visit(uid)
        return order

    def keeper(self, command: str, *, params: Any = None) -> None:
        """Run one Commander command. Its output can hold a token, so drop it."""
        from keepercommander import cli

        target = self.params if params is None else params
        sink = io.StringIO()
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            cli.do_command(target, command)

    def setup(self) -> None:
        from keepercommander import api as _api
        from keepercommander import utils
        from keepercommander.commands.pam import gateway_helper

        _api.sync_down(self.params)
        self.pre_record_uids = {str(uid) for uid in getattr(self.params, "record_cache", {})}
        self.pre_folder_uids = self._snapshot_folder_uids(self.params)
        self.pre_gateway_uids = self._snapshot_gateway_uids(self.params)
        self.pre_app_uids = self._snapshot_app_uids(self.params)

        self.keeper(f'secrets-manager app create "{self.tag}-app"')
        self.keeper("sync-down")
        app_deltas = self._snapshot_app_uids(self.params) - self.pre_app_uids
        tagged_app_uids = []
        rec_cache = getattr(self.params, "record_cache", {}) or {}
        for uid in sorted(app_deltas):
            rec = rec_cache.get(uid)
            title = ""
            if isinstance(rec, dict):
                raw_data = rec.get("data_unencrypted")
                if isinstance(raw_data, (str, bytes)):
                    import json as _json

                    try:
                        parsed = _json.loads(raw_data)
                        if isinstance(parsed, dict):
                            title = str(parsed.get("title") or "")
                    except (ValueError, TypeError):
                        title = ""
                elif isinstance(raw_data, dict):
                    title = str(raw_data.get("title") or "")
            if title == f"{self.tag}-app":
                tagged_app_uids.append(uid)
        assert len(tagged_app_uids) == 1, (
            f"expected 1 new KSM app UID tagged {self.tag}-app, got {sorted(tagged_app_uids)}"
        )
        self.app_uid = tagged_app_uids[0]

        self.keeper(f'pam gateway new --name "{self.tag}-gw" --application "{self.tag}-app" -r')
        self.keeper(f'mkdir -sf "{self.tag}-sf"')
        self.keeper("sync-down")
        gw_matches = [
            utils.base64_url_encode(row.controllerUid)
            for row in gateway_helper.get_all_gateways(self.params)
            if row.controllerName == f"{self.tag}-gw"
            and utils.base64_url_encode(row.controllerUid) not in self.pre_gateway_uids
        ]
        assert len(gw_matches) == 1, f"expected 1 new gateway UID, got {sorted(gw_matches)}"
        self.gateway_uid = gw_matches[0]

        sf_matches = [
            str(uid)
            for uid, row in self.params.shared_folder_cache.items()
            if row.get("name_unencrypted") == f"{self.tag}-sf"
            and str(uid) not in self.pre_folder_uids
        ]
        assert len(sf_matches) == 1, f"expected 1 new shared folder UID, got {sorted(sf_matches)}"
        self.folder_uid = sf_matches[0]
        self.created_folder_uids.add(self.folder_uid)

    def teardown(self) -> None:
        from keepercommander import utils
        from keepercommander.commands.folder import FolderRemoveCommand
        from keepercommander.commands.ksm import KSMCommand
        from keepercommander.commands.pam import gateway_helper
        from keepercommander.commands.record import RecordRemoveCommand

        errors: list[str] = []
        try:
            params = self._fresh_params()
        except Exception as exc:
            raise AssertionError(
                f"live PAM test failed to obtain fresh session for teardown: {type(exc).__name__}: {exc}"
            ) from exc

        # C371: Delete ONLY exact native UIDs recorded from this run's create outcomes
        # (never whole-cache deltas).
        target_records = sorted(self.created_record_uids)
        if target_records:
            try:
                sink = io.StringIO()
                with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                    RecordRemoveCommand().execute(params, records=target_records, force=True)
            except Exception as exc:
                errors.append(f"records {target_records}: {type(exc).__name__}: {exc}")

        target_folders = set(self.created_folder_uids)
        if self.folder_uid:
            target_folders.add(self.folder_uid)
        allowed_in_folders = set(self.created_record_uids)
        if self.app_uid:
            allowed_in_folders.add(self.app_uid)
        folder_order = self._folder_uids_postorder(params, target_folders)
        present_in_folders = self._collect_records_in_folder_subtree(params, target_folders)
        untracked_in_folders = [uid for uid in present_in_folders if uid not in allowed_in_folders]
        if untracked_in_folders:
            errors.append(
                f"refusing --force folder removal for {sorted(target_folders)}: "
                f"untracked record UIDs remain in subtree {untracked_in_folders} (C371)"
            )
        else:
            for folder_uid in folder_order:
                try:
                    cmd = FolderRemoveCommand()
                    parsed = vars(cmd.get_parser().parse_args(["--force", folder_uid]))
                    sink = io.StringIO()
                    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                        cmd.execute(params, **parsed)
                except Exception as exc:
                    errors.append(f"folder {folder_uid}: {type(exc).__name__}: {exc}")

        if self.gateway_uid:
            try:
                self.keeper(f'pam gateway remove --gateway "{self.gateway_uid}"', params=params)
            except Exception as exc:
                errors.append(f"gateway {self.gateway_uid}: {type(exc).__name__}: {exc}")

        if self.app_uid:
            try:
                sink = io.StringIO()
                with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
                    KSMCommand.remove_v5_app(params, self.app_uid, True, True)
            except Exception as exc:
                errors.append(f"app {self.app_uid}: {type(exc).__name__}: {exc}")

        verify_params = self._fresh_params()
        leftover_records = sorted(
            uid for uid in target_records if uid in getattr(verify_params, "record_cache", {})
        )
        verify_folders = self._snapshot_folder_uids(verify_params)
        leftover_folders = sorted(uid for uid in target_folders if uid in verify_folders)
        verify_gws = {
            utils.base64_url_encode(row.controllerUid)
            for row in gateway_helper.get_all_gateways(verify_params)
        }
        leftover_gws = (
            [self.gateway_uid] if self.gateway_uid and self.gateway_uid in verify_gws else []
        )
        leftover_apps = (
            [self.app_uid]
            if self.app_uid and self.app_uid in getattr(verify_params, "record_cache", {})
            else []
        )
        if errors or leftover_records or leftover_folders or leftover_gws or leftover_apps:
            raise AssertionError(
                "live PAM test teardown incomplete: "
                f"leftover_records={leftover_records} "
                f"leftover_folders={leftover_folders} "
                f"leftover_gateways={leftover_gws} "
                f"leftover_apps={leftover_apps} "
                f"errors={errors}"
            )

    def records(self) -> dict[str, Any]:
        from keepercommander.vault import KeeperRecord

        self.params = self._fresh_params()
        found: dict[str, Any] = {}
        for uid in list(self.params.record_cache):
            record = KeeperRecord.load(self.params, uid)
            title = getattr(record, "title", "") or ""
            if title.startswith(self.tag) and not title.endswith("-app"):
                found[title.removeprefix(self.tag + "-")] = record
        return found

    def manifest(self, *, host: str, login: str, title: str = "m1", extra: int = 0) -> Path:
        machine = {
            "type": "pamMachine",
            "pam_configuration_uid_ref": "cfg",
            "shared_folder": "resources",
            "port": "22",
        }
        first = {
            **machine,
            "uid_ref": "m1",
            "title": f"{self.tag}-{title}",
            "host": host,
            "pam_settings": {
                "options": {"connections": "on"},
                "connection": {"protocol": "ssh", "administrative_credentials_uid_ref": "u1"},
            },
            "users": [
                {
                    "uid_ref": "u1",
                    "type": "pamUser",
                    "title": f"{self.tag}-u1",
                    "login": login,
                    "distinguished_name": f"cn={login}",
                    "generate": True,
                }
            ],
        }
        document = {
            "version": "1",
            "name": self.tag,
            "shared_folders": {"resources": {"uid_ref": "sf", "manage_records": True}},
            "gateways": [
                {
                    "uid_ref": "gw",
                    "name": f"{self.tag}-gw",
                    "mode": "reference_existing",
                    "keeper_uid": self.gateway_uid,
                }
            ],
            "pam_configurations": [
                {
                    "uid_ref": "cfg",
                    "environment": "local",
                    "title": f"{self.tag}-cfg",
                    "gateway_uid_ref": "gw",
                }
            ],
            "resources": [
                first,
                *(
                    {
                        **machine,
                        "uid_ref": f"extra{i}",
                        "title": f"{self.tag}-extra{i}",
                        "host": f"192.0.2.{100 + i}",
                    }
                    for i in range(extra)
                ),
            ],
        }
        path = self.workdir / "pam.yaml"
        path.write_text(yaml.safe_dump(document, sort_keys=False))
        return path

    def run_capture(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = {
            **os.environ,
            "KEEPER_MANIFEST_LOGIN_HELPER": "ksm",
            "KEEPER_DECLARATIVE_FOLDER": self.folder_uid,
        }
        command = [sys.executable, "-P", "-m", "keeper_manifest.cli", "--provider", "commander"]
        return subprocess.run(
            [*command, *args],
            env=env,
            cwd=self.workdir,
            capture_output=True,
            text=True,
            timeout=600,
        )

    def run(self, *args: str) -> int:
        return self.run_capture(*args).returncode

    def apply_clean(self, path: Path) -> dict[str, Any]:
        import json
        import re
        import stat
        import tempfile

        from keeper_manifest.core.boundaries.untrusted_input import compute_canonical_sha256

        with tempfile.TemporaryDirectory(prefix="km-pam-live-plan-", dir=self.workdir) as tmp:
            os.chmod(tmp, 0o700)
            plan_file = Path(tmp) / "prepared-plan.json"
            planned = self.run_capture("plan", "--json", "--out", str(plan_file), str(path))
            assert planned.returncode in (0, 2), (
                f"plan failed rc={planned.returncode}\nstderr={planned.stderr[-600:]}"
            )
            st = os.lstat(plan_file)
            assert stat.S_ISREG(st.st_mode), "prepared plan must be a regular non-symlink file"
            assert (st.st_mode & 0o077) == 0, "prepared plan must have mode 0600"
            plan_json = json.loads(planned.stdout)
            plan_sha256 = plan_json.get("plan_sha256", "")
            assert isinstance(plan_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", plan_sha256)
            payload = json.loads(plan_file.read_text(encoding="utf-8"))
            assert compute_canonical_sha256(payload) == plan_sha256
            applied = self.run_capture(
                "apply",
                "--json",
                "--plan",
                str(plan_file),
                "--expected-plan-sha256",
                plan_sha256,
                "--auto-approve",
                str(path),
            )
            if applied.stdout:
                try:
                    apply_payload = json.loads(applied.stdout)
                except ValueError:
                    apply_payload = None
                if isinstance(apply_payload, dict) and isinstance(
                    apply_payload.get("outcomes"), list
                ):
                    self._record_apply_outcomes(apply_payload["outcomes"])
            assert applied.returncode == 0, (
                f"apply failed rc={applied.returncode}\nstderr={applied.stderr[-600:]}"
            )
        assert self.run("plan", str(path)) == 0, "a second plan must show no changes"
        return self.records()


def _value(record: Any, field_type: str, label: str | None = None) -> Any:
    for field in record.fields:
        if field.type == field_type and (label is None or field.label == label):
            return field.value[0] if field.value else None
    return None


@pytest.fixture
def pam_project(keeper_manifest_params: Any, tmp_path: Path) -> Generator[_Project]:
    project = _Project(keeper_manifest_params, tmp_path)
    try:
        project.setup()
        yield project
    finally:
        project.teardown()


@pytest.mark.live(requires=_REQUIRES)
def test_pam_records_change_in_place_and_keep_their_password(pam_project: _Project) -> None:
    live = pam_project.apply_clean(pam_project.manifest(host="192.0.2.10", login="svc-a"))
    machine_uid, user_uid = live["m1"].record_uid, live["u1"].record_uid
    password = _value(live["u1"], "password") or ""
    assert len(password) >= 42, "generate: true must create a password"

    live = pam_project.apply_clean(pam_project.manifest(host="192.0.2.99", login="svc-b"))
    assert (live["m1"].record_uid, live["u1"].record_uid) == (machine_uid, user_uid)
    assert _value(live["m1"], "pamHostname")["hostName"] == "192.0.2.99"
    assert _value(live["u1"], "login") == "svc-b"
    assert _value(live["u1"], "text", "distinguishedName") == "cn=svc-b"
    kept = _value(live["u1"], "password") == password
    assert kept, "an update must not change the password"

    changed = {"host": "192.0.2.99", "login": "svc-b", "title": "renamed"}
    live = pam_project.apply_clean(pam_project.manifest(**changed))
    assert "m1" not in live, "a rename must not leave a second machine"
    assert live["renamed"].record_uid == machine_uid

    for extra in (1, 2):
        live = pam_project.apply_clean(pam_project.manifest(**changed, extra=extra))
        assert f"extra{extra - 1}" in live
    kept = _value(live["u1"], "password") == password
    assert kept, "adding a machine must not change the password"
