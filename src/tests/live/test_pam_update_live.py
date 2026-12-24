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
        self.gateway_uid = self.folder_uid = ""

    def keeper(self, command: str) -> None:
        """Run one Commander command. Its output can hold a token, so drop it."""
        from keepercommander import cli

        sink = io.StringIO()
        with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
            cli.do_command(self.params, command)

    def setup(self) -> None:
        from keepercommander import utils
        from keepercommander.commands.pam import gateway_helper

        self.keeper(f'secrets-manager app create "{self.tag}-app"')
        self.keeper("sync-down")
        self.keeper(f'pam gateway new --name "{self.tag}-gw" --application "{self.tag}-app" -r')
        self.keeper(f'mkdir -sf "{self.tag}-sf"')
        self.keeper("sync-down")
        self.gateway_uid = next(
            utils.base64_url_encode(row.controllerUid)
            for row in gateway_helper.get_all_gateways(self.params)
            if row.controllerName == f"{self.tag}-gw"
        )
        self.folder_uid = next(
            uid
            for uid, row in self.params.shared_folder_cache.items()
            if row.get("name_unencrypted") == f"{self.tag}-sf"
        )

    def teardown(self) -> None:
        for command in (
            f'rmdir -f "PAM Environments/{self.tag}"',
            f'rmdir -f "{self.tag}-sf"',
            f'pam gateway remove --gateway "{self.tag}-gw"',
            f'secrets-manager app remove "{self.tag}-app" --purge -f',
        ):
            with contextlib.suppress(Exception):
                self.keeper(command)
        assert self.records() == {}, "live PAM test left records behind"

    def records(self) -> dict[str, Any]:
        from keepercommander.vault import KeeperRecord

        self.keeper("sync-down")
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

    def run(self, *args: str) -> int:
        env = {
            **os.environ,
            "KEEPER_MANIFEST_LOGIN_HELPER": "ksm",
            "KEEPER_DECLARATIVE_FOLDER": self.folder_uid,
        }
        command = [sys.executable, "-P", "-m", "keeper_manifest.cli", "--provider", "commander"]
        return subprocess.run(
            [*command, *args], env=env, cwd=self.workdir, capture_output=True, timeout=600
        ).returncode

    def apply_clean(self, path: Path) -> dict[str, Any]:
        assert self.run("apply", str(path), "--auto-approve") == 0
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
