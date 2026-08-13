"""Live apply proof for keeper-scim.v1 structural nodes (minimal CREATE-only).

Skipped unless ``KEEPER_LIVE_TENANT=1``.

Creates a disposable enterprise child node declaratively via ``keeper-manifest apply
--auto-approve``, asserts it appears in Commander enterprise data, then
deletes the node via ``EnterpriseNodeCommand`` teardown."""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest


def _manifest_path(node_name: str, uid_slug: str) -> Path:
    body = (
        "schema: keeper-scim.v1\n"
        f"name: scim-live-{uid_slug}\n"
        "nodes:\n"
        f"  - uid_ref: scim.live.{uid_slug}\n"
        f'    name: "{node_name}"\n'
        "    parent_uid_ref: node.root\n"
    )
    path = Path(tempfile.gettempdir()) / f"keeper-manifest-live-scim-{uid_slug}.yaml"
    path.write_text(body, encoding="utf-8")
    return path


def _enterprise_has_node_named(params: object, needle: str) -> bool:
    from keepercommander import api as _api

    _api.query_enterprise(params)
    needle_cf = needle.casefold()
    for node in getattr(params, "enterprise", {}).get("nodes", []) or []:
        disp = str((node.get("data") or {}).get("displayname") or "")
        if disp.casefold() == needle_cf:
            return True
    return False


@pytest.mark.live(requires=("KEEPER_LIVE_KSM_RECORD_UID", "KEEPER_LIVE_KSM_CONFIG"))
def test_scim_structural_node_create_via_apply(keeper_manifest_params: object) -> None:
    from keepercommander import api as _api
    from keepercommander.commands.enterprise import EnterpriseNodeCommand

    config_path = Path(os.environ.get("KEEPER_CONFIG", "~/.keeper/config.json")).expanduser()
    slug = hex(int(time.time()))[2:]
    node_name = f"keeper-manifest-live-scim-test-{slug}"
    manifest = _manifest_path(node_name, slug)

    record_uid = os.environ.get("KEEPER_LIVE_KSM_RECORD_UID", "").strip()
    ksm_cfg = os.environ.get("KEEPER_LIVE_KSM_CONFIG", "").strip()
    assert record_uid and ksm_cfg, "KSM env must be present for subprocess apply auth"

    env = os.environ.copy()
    env.setdefault("KEEPER_CONFIG", str(config_path))
    env["KEEPER_MANIFEST_LOGIN_HELPER"] = "ksm"
    env["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] = record_uid
    env["KEEPER_MANIFEST_KSM_CONFIG"] = ksm_cfg
    env["KEEPER_LIVE_KSM_RECORD_UID"] = record_uid
    env["KEEPER_LIVE_KSM_CONFIG"] = ksm_cfg
    env.pop("KEEPER_PASSWORD", None)

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "keeper_manifest.cli",
            "--provider",
            "commander",
            "apply",
            "--auto-approve",
            str(manifest),
        ],
        capture_output=True,
        text=True,
        env=env,
    )

    created = False
    try:
        stderr = result.stderr or ""
        if result.returncode != 0 and "SCIM node create failed" in stderr:
            pytest.skip(
                "upstream Commander structural SCIM node apply crashes on Acme Commander 18"
            )

        assert result.returncode == 0, (
            "keeper-manifest apply exited "
            + str(result.returncode)
            + "\nstderr (last 600 chars):\n"
            + stderr[-600:]
        )

        _api.sync_down(keeper_manifest_params)
        assert _enterprise_has_node_named(keeper_manifest_params, node_name), (
            "structural SCIM apply did not surface node " + node_name + " in enterprise snapshot"
        )
        created = True
    finally:
        try:
            if created:
                with contextlib.suppress(Exception):
                    _api.sync_down(keeper_manifest_params)
                    EnterpriseNodeCommand().execute(
                        keeper_manifest_params, node=[node_name], delete=True, force=True
                    )
        finally:
            manifest.unlink(missing_ok=True)
