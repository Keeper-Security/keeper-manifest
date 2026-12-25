from __future__ import annotations

import atexit
import os
from typing import Any

import _state
import identity
import parallel_guard
import sandbox
import scenarios as smoke_scenarios
import yaml
from _live_ops import (
    _auth_path_message,
    _live_summary,
    _load_admin_creds,
    _load_admin_password,
    _looks_like_tenant_constraint,
    _mark,
    _remove_project_tree,
    _sdk,
    _sdk_allow,
    _share_ksm_app_folder,
    _tenant_fqdn,
)
from _manifests import (
    _assert_active_declarative_manifest,
    _declarative_apply_order,
    _declarative_changes,
    _verify_sharing_plan_clean,
    _write_empty_manifest,
    _write_manifest,
    _write_sharing_companion_vault_manifest,
)
from _scenarios import (
    _active_expected_records,
    _active_vault_scenario,
    _is_declarative_family,
)
from _smoke_types import (
    PreflightError,
    SmokeError,
    SmokeRunContext,
    TenantConstraintError,
    _default_context,
    log,
)

from keeper_manifest.core.manifest import load_declarative_manifest
from keeper_manifest.core.metadata import MANAGER_NAME
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.schema import PAM_FAMILY, SHARING_FAMILY
from keeper_manifest.core.sharing_models import SharingManifestV1
from keeper_manifest.core.vault_models import VAULT_FAMILY, VaultManifestV1
from keeper_manifest.providers.commander_cli import CommanderCliProvider
from keeper_manifest.providers.mock import MockProvider


def _build_smoke_envs(
    *,
    base_env: dict[str, str],
    admin_config_path: str,
    admin_password: str,
    sf_uid: str,
    login_helper: str,
    profile: identity.SmokeProfile,
) -> tuple[dict[str, str], dict[str, str], str]:
    """Build separate environments for keeper_manifest.cli and keeper CLI subprocesses."""
    sdk_env = dict(base_env)
    sdk_env["KEEPER_CONFIG"] = admin_config_path
    sdk_env["KEEPER_DECLARATIVE_FOLDER"] = sf_uid
    keeper_env = dict(sdk_env)
    keeper_env["KEEPER_PASSWORD"] = admin_password
    if login_helper == "env":
        email, _password, totp_secret = _load_admin_creds(profile)
        sdk_env["KEEPER_EMAIL"] = email
        sdk_env["KEEPER_PASSWORD"] = admin_password
        sdk_env["KEEPER_TOTP_SECRET"] = totp_secret
        for var in (
            "KEEPER_MANIFEST_LOGIN_HELPER",
            "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
            "KEEPER_MANIFEST_KSM_CONFIG",
        ):
            sdk_env.pop(var, None)
        auth_path = _auth_path_message("env")
    else:
        for var in ("KEEPER_EMAIL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET"):
            sdk_env.pop(var, None)
        helper_path = (
            str(profile.login_helper_path) if profile.login_helper_path is not None else None
        )
        if helper_path:
            sdk_env["KEEPER_MANIFEST_LOGIN_HELPER"] = helper_path
        else:
            sdk_env["KEEPER_MANIFEST_LOGIN_HELPER"] = "ksm"
            sdk_env["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] = profile.default_admin_record_uid
            sdk_env["KEEPER_MANIFEST_KSM_CONFIG"] = str(profile.ksm_config)
        sdk_env["KEEPER_SERVER"] = profile.keeper_server
        auth_path = _auth_path_message("profile", helper_path=helper_path)
    return sdk_env, keeper_env, auth_path


def run_smoke(
    *,
    keep_sf: bool = True,
    teardown_only: bool = False,
    keep_records: bool = False,
    login_helper: str = "profile",
    parallel_profile: bool = False,
    context: SmokeRunContext | None = None,
    state: dict[str, Any] | None = None,
) -> int:
    del keep_sf  # Shared-folder removal is intentionally not part of this runner.
    run_context = context if context is not None else _default_context()
    sandbox_config = sandbox.config_for_profile(run_context.profile)
    state = state if state is not None else {}
    state["profile_context"] = run_context
    state["sandbox_config"] = sandbox_config

    try:
        admin_params = identity.admin_login(profile=run_context.profile)
        _mark(state, "admin auth OK")
    except Exception as exc:
        raise PreflightError(f"auth bootstrap failed: {exc}") from exc

    state["admin_params"] = admin_params
    if parallel_profile:
        try:
            tenant_fqdn = _tenant_fqdn(admin_params)
            parallel_guard.preflight_check(run_context.profile, tenant_fqdn, sandbox_config)
            lock_path = parallel_guard.acquire(
                run_context.profile,
                tenant_fqdn,
                sandbox_config,
                run_context.project_name,
            )
            state["parallel_lock"] = lock_path
            atexit.register(parallel_guard.release, lock_path)
            _mark(state, f"parallel-profile lock acquired ({lock_path})")
        except parallel_guard.GuardError as exc:
            raise PreflightError(f"parallel profile guard failed: {exc}") from exc

    try:
        ident = identity.ensure_sdktest_identity(profile=run_context.profile)
        _mark(state, f"test identity OK ({ident['email']})")
        admin_params = identity.admin_login(profile=run_context.profile)
        _mark(state, "admin auth refreshed after identity bootstrap")
    except Exception as exc:
        raise PreflightError(f"auth bootstrap failed: {exc}") from exc

    state["admin_params"] = admin_params
    state["ident"] = ident

    try:
        sb = sandbox.ensure_sandbox(
            admin_params,
            testuser_email=ident["email"],
            sandbox=sandbox_config,
        )
        sf_uid = sb["sf_uid"]
        state["sf_uid"] = sf_uid
        _mark(state, f"sandbox ready ({sf_uid})")
    except Exception as exc:
        if _looks_like_tenant_constraint(exc):
            raise TenantConstraintError(str(exc)) from exc
        raise PreflightError(f"sandbox provisioning failed: {exc}") from exc

    try:
        removed = sandbox.teardown_records(
            admin_params,
            sf_uid,
            manager=MANAGER_NAME,
            sandbox=sandbox_config,
        )
        if removed:
            log.info("pre-clean removed %d orphan records: %s", len(removed), removed)
        _mark(state, f"pre-clean complete ({len(removed)} removed)")
    except Exception as exc:
        raise PreflightError(f"pre-clean failed: {exc}") from exc

    if teardown_only:
        log.info("teardown-only mode - done")
        return 0

    try:
        manifest_path = _write_manifest(
            sf_uid,
            context=run_context,
            gateway_uid=sb.get("gateway_uid"),
        )
        empty_manifest_path = _write_empty_manifest(
            sf_uid,
            context=run_context,
            stem=manifest_path.stem if _is_declarative_family() else None,
        )
        companion_vault_path = _write_sharing_companion_vault_manifest(
            sf_uid,
            context=run_context,
        )
        state["manifest_path"] = str(manifest_path)
        state["empty_manifest_path"] = str(empty_manifest_path)
        if companion_vault_path is not None:
            state["companion_vault_path"] = str(companion_vault_path)
        _mark(state, "temp manifests written")
    except Exception as exc:
        raise PreflightError(f"manifest generation failed: {exc}") from exc

    admin_config_path = str(run_context.profile.admin_commander_config)
    admin_password = getattr(admin_params, "password", None)
    if not admin_password:
        admin_password = _load_admin_password(run_context.profile)
    argv_prefix = ["keeper", "--config", admin_config_path]
    env, keeper_env, auth_path = _build_smoke_envs(
        base_env=dict(os.environ),
        admin_config_path=admin_config_path,
        admin_password=admin_password,
        sf_uid=sf_uid,
        login_helper=login_helper,
        profile=run_context.profile,
    )
    for key in (
        "KEEPER_CONFIG",
        "KEEPER_PASSWORD",
        "KEEPER_EMAIL",
        "KEEPER_TOTP_SECRET",
        "KEEPER_MANIFEST_LOGIN_HELPER",
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
        "KEEPER_MANIFEST_KSM_CONFIG",
        "KEEPER_SERVER",
    ):
        if key in env:
            os.environ[key] = env[key]
        else:
            os.environ.pop(key, None)
    log.info(auth_path)
    state["sdk_auth_path"] = auth_path
    _mark(state, auth_path)
    state["keeper_args"] = argv_prefix
    state["admin_config_path"] = admin_config_path
    if _state._ACTIVE_SCENARIO_FAMILY == PAM_FAMILY:
        _remove_project_tree(argv_prefix, env=keeper_env, project_name=run_context.project_name)
        _mark(state, "project tree pre-clean complete")
    else:
        _mark(state, "vault folder pre-clean complete")

    if companion_vault_path is not None:
        _sdk(["validate", str(companion_vault_path)], env=env)
        _mark(state, "companion vault validate OK")

        rc_companion_plan = _sdk_allow([2], ["plan", str(companion_vault_path)], env=env)
        if rc_companion_plan != 2:
            raise SmokeError(
                f"companion vault plan expected 2 (changes present), got {rc_companion_plan}"
            )
        _mark(state, "companion vault plan shows creates")

        _sdk(["apply", "--auto-approve", str(companion_vault_path)], env=env)
        _mark(state, "companion vault apply OK")

    _sdk(["validate", str(manifest_path)], env=env)
    _mark(state, "sdk validate OK")

    rc_plan = _sdk_allow([2], ["plan", str(manifest_path)], env=env)
    if rc_plan != 2:
        raise SmokeError(f"expected plan exit 2 (changes present), got {rc_plan}")
    _mark(state, "initial plan shows creates")

    runtime_files = []
    if _state._ACTIVE_SCENARIO_FAMILY == PAM_FAMILY:
        try:
            runtime_files = list(_state._ACTIVE_SCENARIO.prepare_runtime_files())
        except Exception as exc:
            raise PreflightError(f"runtime file preparation failed: {exc}") from exc
        if runtime_files:
            state["runtime_files"] = [str(path) for path in runtime_files]
            _mark(state, f"runtime files ready ({len(runtime_files)})")
    try:
        _sdk(["apply", "--auto-approve", str(manifest_path)], env=env)
    finally:
        smoke_scenarios.cleanup_runtime_files(runtime_files)
    _mark(state, "apply OK")

    manifest_source = yaml.safe_load(manifest_path.read_text())
    if not isinstance(manifest_source, dict):
        manifest_source = {}
    if _is_declarative_family():
        prov = CommanderCliProvider(
            config_file=admin_config_path,
            keeper_password=admin_password,
            manifest_source=manifest_source,
            folder_uid=sf_uid,
        )
        resolved_sf_uid = sf_uid
        state["managed_folder_uid"] = resolved_sf_uid
        _mark(state, f"vault folder selected ({resolved_sf_uid})")

        live = prov.discover()
        typed = load_declarative_manifest(manifest_path)
        if _state._ACTIVE_SCENARIO_FAMILY == VAULT_FAMILY:
            if not isinstance(typed, VaultManifestV1):
                raise SmokeError("vault verifier loaded a non-vault manifest")
        elif _state._ACTIVE_SCENARIO_FAMILY == SHARING_FAMILY:
            if not isinstance(typed, SharingManifestV1):
                raise SmokeError("sharing verifier loaded a non-sharing manifest")
            _verify_sharing_plan_clean(typed, live, manifest_name=manifest_path.stem)
        else:
            raise SmokeError(
                f"unsupported declarative smoke family {_state._ACTIVE_SCENARIO_FAMILY}"
            )
        try:
            _active_vault_scenario().verify(typed, live, run_context.title_prefix)
        except AssertionError as exc:
            raise SmokeError(f"scenario post-apply verifier failed: {exc}") from exc
        _mark(state, f"marker verification OK ({_active_vault_scenario().name})")
    else:
        prov = CommanderCliProvider(
            config_file=admin_config_path,
            keeper_password=admin_password,
            manifest_source=manifest_source,
        )
        resolved_sf_uid = prov._resolve_project_resources_folder(run_context.project_name)
        state["managed_folder_uid"] = resolved_sf_uid
        _mark(state, f"resources folder resolved ({resolved_sf_uid})")
        _share_ksm_app_folder(
            admin_params,
            app_uid=sb["ksm_app_uid"],
            folder_uid=resolved_sf_uid,
            profile=run_context.profile,
            password=admin_password,
        )
        _mark(state, "resources folder shared to KSM app")

        if prov.last_resolved_folder_uid != resolved_sf_uid:
            raise SmokeError("provider did not cache the resolved Resources shared-folder UID")

        live = prov.discover()
        expected_records = _active_expected_records(run_context)
        expected_count = len(expected_records)
        owned = [
            record
            for record in live
            if (record.resource_type, record.title) in expected_records
            and record.marker
            and record.marker.get("manager") == MANAGER_NAME
        ]
        if len(owned) != expected_count:
            found = {(record.resource_type, record.title) for record in owned}
            missing = sorted(expected_records - found)
            raise SmokeError(
                f"expected {expected_count} SDK-managed scenario records, found {len(owned)}; "
                f"missing={missing}; live={_live_summary(live)}"
            )
        try:
            _state._ACTIVE_SCENARIO.verify(owned)
        except AssertionError as exc:
            raise SmokeError(f"scenario post-apply verifier failed: {exc}") from exc
        _mark(state, f"marker verification OK ({_state._ACTIVE_SCENARIO.name})")

    rc_plan2 = _sdk_allow([0], ["plan", "--json", str(manifest_path)], env=env)
    if rc_plan2 != 0:
        raise SmokeError(f"re-plan expected 0 (noop), got {rc_plan2}; drift present")
    _mark(state, "re-plan clean")

    if keep_records:
        log.info("keep-records mode - skipping destroy phase")
        return 0

    rc_destroy_plan = _sdk_allow([2], ["plan", "--allow-delete", str(empty_manifest_path)], env=env)
    if rc_destroy_plan != 2:
        raise SmokeError(f"destroy plan expected 2 (deletes present), got {rc_destroy_plan}")
    _mark(state, "destroy plan shows deletes")

    _sdk(["apply", "--allow-delete", "--auto-approve", str(empty_manifest_path)], env=env)
    _mark(state, "destroy apply OK")

    for folder_uid in (resolved_sf_uid, prov.last_resolved_users_folder_uid or ""):
        if not folder_uid:
            continue
        try:
            extra = sandbox.teardown_records(
                admin_params,
                folder_uid,
                manager=MANAGER_NAME,
                sandbox=sandbox_config,
            )
        except Exception as exc:
            if "No such folder" in str(exc) or "No such folder or record" in str(exc):
                log.warning(
                    "post-destroy folder sweep skipped %s (%s)", folder_uid, exc.__class__.__name__
                )
                continue
            raise
        if extra:
            log.info(
                "post-destroy folder sweep removed %d SDK-managed record(s) under %s",
                len(extra),
                folder_uid,
            )

    empty_src = yaml.safe_load(empty_manifest_path.read_text())
    if not isinstance(empty_src, dict):
        empty_src = {}
    prov_verify = CommanderCliProvider(
        config_file=admin_config_path,
        keeper_password=admin_password,
        manifest_source=empty_src,
        folder_uid=sf_uid if _is_declarative_family() else None,
    )
    live_after = prov_verify.discover()
    still_ours = [
        record
        for record in live_after
        if record.marker and record.marker.get("manager") == MANAGER_NAME
    ]
    if still_ours:
        raise SmokeError(
            f"destroy failed - {len(still_ours)} records still marked SDK-owned: {_live_summary(still_ours)}"
        )
    if _state._ACTIVE_SCENARIO_FAMILY == PAM_FAMILY:
        _remove_project_tree(argv_prefix, env=keeper_env, project_name=run_context.project_name)
        _mark(state, "project tree cleanup OK")
    else:
        _mark(state, "vault folder cleanup OK")

    log.info("SMOKE PASSED: create->verify->destroy cycle clean")
    return 0


def run_offline_smoke(
    *,
    context: SmokeRunContext | None = None,
    state: dict[str, Any] | None = None,
) -> int:
    if _state._ACTIVE_SCENARIO_FAMILY == PAM_FAMILY:
        raise PreflightError("--offline mock smoke supports declarative vault scenarios only")

    run_context = context if context is not None else _default_context()
    state = state if state is not None else {}
    state["profile_context"] = run_context
    sf_uid = "offline-shared-folder"
    manifest_path = _write_manifest(sf_uid, context=run_context)
    empty_manifest_path = _write_empty_manifest(
        sf_uid,
        context=run_context,
        stem=manifest_path.stem,
    )
    state["manifest_path"] = str(manifest_path)
    state["empty_manifest_path"] = str(empty_manifest_path)
    _mark(state, "offline temp manifests written")

    typed = load_declarative_manifest(manifest_path)
    _assert_active_declarative_manifest(typed)
    provider = MockProvider(manifest_path.stem)

    order = _declarative_apply_order(typed)
    plan = build_plan(
        manifest_path.stem,
        _declarative_changes(typed, provider.discover(), manifest_name=manifest_path.stem),
        order,
    )
    if plan.is_clean or not plan.creates:
        raise SmokeError("offline initial plan did not show creates")
    _mark(state, "offline initial plan shows creates")

    provider.apply_plan(plan)
    live = provider.discover()
    if isinstance(typed, SharingManifestV1):
        _verify_sharing_plan_clean(typed, live, manifest_name=manifest_path.stem)
    try:
        _active_vault_scenario().verify(typed, live, run_context.title_prefix)
    except AssertionError as exc:
        raise SmokeError(f"offline scenario verifier failed: {exc}") from exc
    _mark(state, f"offline verifier OK ({_active_vault_scenario().name})")

    replan = build_plan(
        manifest_path.stem,
        _declarative_changes(typed, provider.discover(), manifest_name=manifest_path.stem),
        order,
    )
    if not replan.is_clean:
        raise SmokeError("offline re-plan expected clean; drift present")
    _mark(state, "offline re-plan clean")

    empty_typed = load_declarative_manifest(empty_manifest_path)
    _assert_active_declarative_manifest(empty_typed)
    destroy_plan = build_plan(
        manifest_path.stem,
        _declarative_changes(
            empty_typed,
            provider.discover(),
            manifest_name=manifest_path.stem,
            allow_delete=True,
        ),
        _declarative_apply_order(empty_typed),
    )
    if not destroy_plan.deletes:
        raise SmokeError("offline destroy plan did not show deletes")
    _mark(state, "offline destroy plan shows deletes")

    provider.apply_plan(destroy_plan)
    still_ours = [
        record
        for record in provider.discover()
        if record.marker and record.marker.get("manager") == MANAGER_NAME
    ]
    if still_ours:
        raise SmokeError(
            "offline destroy failed - "
            f"{len(still_ours)} records still marked SDK-owned: {_live_summary(still_ours)}"
        )
    _mark(state, "offline destroy clean")
    log.info("OFFLINE SMOKE PASSED: create->verify->destroy cycle clean")
    return 0
