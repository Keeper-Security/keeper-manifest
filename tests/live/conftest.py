"""Skip-by-default gate for live-tenant tests.

A test in `tests/live/` runs only if **all** of:

  1. `KEEPER_LIVE_TENANT=1` in env.
  2. The credential env vars the test declares via `@pytest.mark.live(requires=...)`
     are all present (each requires a non-empty string).

Otherwise the test is skipped at collection time so plain
`pytest tests/` (offline default) never touches a tenant.

A test that opts in must additionally pass the parent's pre-flight
checklist in `docs/LIVE_TEST_RUNBOOK.md`. The conftest does NOT
validate the credentials — it only checks they exist.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "live(requires=()): live-tenant test; skipped unless "
        "KEEPER_LIVE_TENANT=1 and listed env vars are all set",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    live_enabled = os.environ.get("KEEPER_LIVE_TENANT") == "1"
    skip_disabled = pytest.mark.skip(
        reason="live-tenant tests skipped (set KEEPER_LIVE_TENANT=1 to run)"
    )

    for item in items:
        marker = item.get_closest_marker("live")
        if marker is None:
            continue
        if not live_enabled:
            item.add_marker(skip_disabled)
            continue
        requires = marker.kwargs.get("requires", ())
        missing = [name for name in requires if not os.environ.get(name)]
        if missing:
            item.add_marker(
                pytest.mark.skip(reason=f"live-tenant test missing env vars: {', '.join(missing)}")
            )


def _expanded(value: str | None) -> str:
    return str(Path(value or "").expanduser()) if value else ""


def _load_profile(name: str) -> dict[str, Any]:
    profile_path = Path("~/.config/keeper-manifest/profiles").expanduser() / f"{name}.json"
    try:
        raw = profile_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        pytest.skip(f"live profile not found: {profile_path}")
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        pytest.fail(f"live profile is not valid JSON: {profile_path}: {exc}")
    if not isinstance(payload, dict):
        pytest.fail(f"live profile must be a JSON object: {profile_path}")
    return payload


@pytest.fixture(scope="session")
def keeper_manifest_params() -> Any:
    """Authenticated Commander KeeperParams for live tests.

    Supports the same two operator modes used by the smoke harness:
    ``KEEPER_MANIFEST_LOGIN_HELPER=ksm`` and ``KEEPER_MANIFEST_LOGIN_HELPER=profile``.
    With no helper set, it falls back to the env-login helper.
    """

    from keeper_manifest.auth import EnvLoginHelper, KsmLoginHelper, load_helper_from_path
    from keeper_manifest.core.errors import CapabilityError

    def _with_sync(params: Any) -> Any:
        """Populate record_cache and enterprise data before tests run."""
        try:
            from keepercommander import api as _api

            _api.sync_down(params)
            _api.query_enterprise(params)
        except Exception:
            pass
        return params

    helper_name = os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER", "").strip()
    try:
        if helper_name == "profile":
            profile_name = os.environ.get("KEEPER_MANIFEST_SMOKE_PROFILE", "default")
            profile = _load_profile(profile_name)
            record_uid = str(profile.get("default_admin_record_uid") or "").strip()
            if not record_uid or record_uid.startswith("<"):
                pytest.skip(
                    f"live profile {profile_name!r} does not define default_admin_record_uid"
                )
            helper = KsmLoginHelper(
                record_uid=record_uid,
                config_path=_expanded(profile.get("ksm_config")),
            )
            creds = helper.load_keeper_creds()
            if profile.get("admin_commander_config"):
                creds["config_path"] = _expanded(profile.get("admin_commander_config"))
            if profile.get("keeper_server"):
                creds["server"] = str(profile["keeper_server"])
            return _with_sync(helper.keeper_login(**creds))

        if helper_name == "ksm":
            record_uid = os.environ.get("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID") or os.environ.get(
                "KEEPER_LIVE_KSM_RECORD_UID"
            )
            if not record_uid:
                pytest.skip(
                    "KEEPER_MANIFEST_LOGIN_HELPER=ksm requires "
                    "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID or KEEPER_LIVE_KSM_RECORD_UID"
                )
            helper = KsmLoginHelper(
                record_uid=record_uid,
                config_path=(
                    os.environ.get("KEEPER_MANIFEST_KSM_CONFIG")
                    or os.environ.get("KEEPER_LIVE_KSM_CONFIG")
                ),
            )
            creds = helper.load_keeper_creds()
            return _with_sync(helper.keeper_login(**creds))

        if helper_name:
            helper = load_helper_from_path(helper_name)
            creds = helper.load_keeper_creds()
            return _with_sync(helper.keeper_login(**creds))

        helper = EnvLoginHelper()
        creds = helper.load_keeper_creds()
        return _with_sync(helper.keeper_login(**creds))
    except CapabilityError as exc:
        pytest.fail(f"live Commander login failed: {exc}")
