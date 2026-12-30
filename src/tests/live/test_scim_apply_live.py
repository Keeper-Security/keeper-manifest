"""Live apply proof for keeper-scim.v1 structural nodes (minimal CREATE-only).

Skipped unless ``KEEPER_LIVE_TENANT=1``.

Creates a disposable enterprise child node declaratively via ``keeper-manifest plan --json --out``
followed by ``keeper-manifest apply --plan <file> --expected-plan-sha256 <sha> --auto-approve``,
asserts it appears in Commander enterprise data, then deletes the newly created node by exact
``node_id`` via ``EnterpriseNodeCommand`` teardown."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

from keeper_manifest.core.boundaries.untrusted_input import compute_canonical_sha256


def _fresh_live_params() -> Any:
    """Authenticate a fresh Commander session after separate CLI subprocess logins."""
    from keepercommander import api as _api

    from keeper_manifest.auth import KsmLoginHelper

    record_uid = (
        os.environ.get("KEEPER_LIVE_KSM_RECORD_UID")
        or os.environ.get("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID")
        or ""
    ).strip()
    ksm_cfg = (
        os.environ.get("KEEPER_LIVE_KSM_CONFIG")
        or os.environ.get("KEEPER_MANIFEST_KSM_CONFIG")
        or ""
    ).strip()
    if not record_uid or not ksm_cfg:
        raise RuntimeError("KSM env vars required for fresh live Commander session")
    helper = KsmLoginHelper(record_uid=record_uid, config_path=ksm_cfg)
    creds = helper.load_keeper_creds()
    cfg_path = os.environ.get("KEEPER_CONFIG", "").strip()
    if cfg_path and "config_path" not in creds:
        creds["config_path"] = str(Path(cfg_path).expanduser())
    params = helper.keeper_login(**creds)
    _api.sync_down(params)
    _api.query_enterprise(params)
    return params


def _enterprise_node_ids(params: object) -> set[int]:
    from keepercommander import api as _api

    _api.query_enterprise(params)
    ids: set[int] = set()
    for node in getattr(params, "enterprise", {}).get("nodes", []) or []:
        node_id = node.get("node_id")
        if isinstance(node_id, int) and not isinstance(node_id, bool):
            ids.add(node_id)
    return ids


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


def _matching_node_ids(params: object, needle: str) -> list[int]:
    from keepercommander import api as _api

    _api.query_enterprise(params)
    needle_cf = needle.casefold()
    ids: list[int] = []
    for node in getattr(params, "enterprise", {}).get("nodes", []) or []:
        disp = str((node.get("data") or {}).get("displayname") or "")
        node_id = node.get("node_id")
        if (
            disp.casefold() == needle_cf
            and isinstance(node_id, int)
            and not isinstance(node_id, bool)
        ):
            ids.append(node_id)
    return ids


def _enterprise_has_node_named(params: object, needle: str) -> bool:
    return bool(_matching_node_ids(params, needle))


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

    _api.sync_down(keeper_manifest_params)
    preexisting_ids = set(_matching_node_ids(keeper_manifest_params, node_name))
    created_node_ids: list[int] = []
    apply_attempted = False

    try:
        with tempfile.TemporaryDirectory(prefix="km-scim-live-plan-") as tmp:
            os.chmod(tmp, 0o700)
            plan_file = Path(tmp) / "prepared-plan.json"
            plan_result = subprocess.run(
                [
                    sys.executable,
                    "-P",
                    "-m",
                    "keeper_manifest.cli",
                    "--provider",
                    "commander",
                    "plan",
                    "--json",
                    "--out",
                    str(plan_file),
                    str(manifest),
                ],
                capture_output=True,
                text=True,
                env=env,
            )
            plan_stderr = plan_result.stderr or ""
            if plan_result.returncode != 2:
                if "SCIM node" in plan_stderr:
                    pytest.skip(
                        "upstream Commander structural SCIM node plan unsupported on Acme Commander 18"
                    )
                raise AssertionError(
                    "keeper-manifest plan exited "
                    + str(plan_result.returncode)
                    + "\nstderr (last 600 chars):\n"
                    + plan_stderr[-600:]
                )
            st = os.lstat(plan_file)
            assert stat.S_ISREG(st.st_mode), "prepared plan must be a regular non-symlink file"
            if os.name != "nt":
                assert (st.st_mode & 0o077) == 0, "prepared plan must have mode 0600"
            plan_json = json.loads(plan_result.stdout)
            plan_sha256 = plan_json.get("plan_sha256", "")
            assert isinstance(plan_sha256, str) and re.fullmatch(r"[0-9a-f]{64}", plan_sha256)
            payload = json.loads(plan_file.read_text(encoding="utf-8"))
            assert compute_canonical_sha256(payload) == plan_sha256

            apply_attempted = True
            result = subprocess.run(
                [
                    sys.executable,
                    "-P",
                    "-m",
                    "keeper_manifest.cli",
                    "--provider",
                    "commander",
                    "apply",
                    "--plan",
                    str(plan_file),
                    "--expected-plan-sha256",
                    plan_sha256,
                    "--auto-approve",
                    str(manifest),
                ],
                capture_output=True,
                text=True,
                env=env,
            )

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

        readback_params = _fresh_live_params()
        after_ids = _matching_node_ids(readback_params, node_name)
        created_node_ids = [nid for nid in after_ids if nid not in preexisting_ids]
        assert created_node_ids, (
            "structural SCIM apply did not surface node " + node_name + " in enterprise snapshot"
        )
    finally:
        cleanup_errors: list[str] = []
        remaining_ids: list[int] = []
        try:
            if apply_attempted:
                cleanup_params = _fresh_live_params()
                if not created_node_ids:
                    after_ids = _matching_node_ids(cleanup_params, node_name)
                    created_node_ids = [nid for nid in after_ids if nid not in preexisting_ids]
                for node_id in created_node_ids:
                    try:
                        EnterpriseNodeCommand().execute(
                            cleanup_params,
                            node=[str(node_id)],
                            delete=True,
                            force=True,
                        )
                    except Exception as exc:
                        cleanup_errors.append(f"node {node_id}: {type(exc).__name__}: {exc}")
                if created_node_ids:
                    verify_params = _fresh_live_params()
                    present = _enterprise_node_ids(verify_params)
                    remaining_ids = [nid for nid in created_node_ids if nid in present]
        finally:
            manifest.unlink(missing_ok=True)
        if cleanup_errors or remaining_ids:
            raise AssertionError(
                "live SCIM test teardown incomplete: "
                f"remaining_node_ids={remaining_ids} errors={cleanup_errors}"
            )
