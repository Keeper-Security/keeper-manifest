#!/usr/bin/env python3
from __future__ import annotations

import argparse
import atexit
import logging
import os
import sys
import types
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

# ruff: noqa: E402
# Backward-compatible global bindings mapping to shared _state
import subprocess

import _state as s
import identity
import parallel_guard
import sandbox
import scenarios as smoke_scenarios
from _live_ops import (
    _auth_path_message,
    _candidate_cleanup_folder_uids,
    _load_admin_password,
    _print_post_mortem,
    _remove_project_tree,
    _sdk_allow,
    _teardown_records_with_fallback,
)
from _manifests import (
    _write_empty_manifest,
    _write_manifest,
    _write_sharing_companion_vault_manifest,
)
from _runner import run_offline_smoke, run_smoke
from _scenarios import (
    _active_scenario_description,
    _active_scenario_name,
    _scenario_choices,
    _scenario_family,
    _set_active_scenario,
)
from _smoke_types import (
    PreflightError,
    SdkCommandError,
    SmokeError,
    SmokeRunContext,
    TenantConstraintError,
    log,
)

from keeper_manifest.core.metadata import MANAGER_NAME

DEFAULT_SCENARIO_NAME = s.DEFAULT_SCENARIO_NAME
__all__ = [
    "DEFAULT_SCENARIO_NAME",
    "MANAGER_NAME",
    "PreflightError",
    "SdkCommandError",
    "SmokeError",
    "SmokeModule",
    "SmokeRunContext",
    "TenantConstraintError",
    "_active_scenario_description",
    "_active_scenario_name",
    "_auth_path_message",
    "_candidate_cleanup_folder_uids",
    "_parse_args",
    "_scenario_choices",
    "_scenario_family",
    "_sdk_allow",
    "_set_active_scenario",
    "_write_empty_manifest",
    "_write_manifest",
    "_write_sharing_companion_vault_manifest",
    "identity",
    "main",
    "sandbox",
    "smoke_scenarios",
    "subprocess",
]


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Live Keeper SDK smoke runner")
    parser.add_argument("--teardown", action="store_true", help="only remove SDK-managed records")
    parser.add_argument(
        "--keep-records", action="store_true", help="skip destroy phase for debugging"
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="logger level for sdk_smoke.smoke",
    )
    parser.add_argument(
        "--scenario",
        default=DEFAULT_SCENARIO_NAME,
        choices=_scenario_choices(),
        help=(
            "Which resource shape to exercise. Each scenario uses the "
            "same identity+sandbox+destroy flow; only the resources[] "
            "payload + post-apply verifier differ. See "
            "scripts/smoke/scenarios.py for the registry."
        ),
    )
    parser.add_argument(
        "--profile",
        default="default",
        help="Smoke profile id from scripts/smoke/profiles/<id>.json",
    )
    parser.add_argument(
        "--provider",
        default="commander",
        choices=["commander", "mock"],
        help="Smoke provider. commander runs the live harness; mock requires --offline.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="run the declarative vault smoke cycle in-process against the mock provider",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "GG5: print pinned rotation/jit/msp/ksm manifest paths and run "
            "validate + plan only (no apply); MSP row uses commander provider"
        ),
    )
    parser.add_argument(
        "--parallel-profile",
        action="store_true",
        help="enable per-profile parallel writer-lane locks; requires --profile != default",
    )
    parser.add_argument(
        "--node",
        dest="node_uid",
        default=None,
        help="Enterprise node UID metadata for this smoke run; not passed to keeper-manifest plan/apply yet",
    )
    parser.add_argument(
        "--login-helper",
        default="profile",
        choices=["profile", "env"],
        help=(
            "How SDK subprocesses authenticate. 'profile' exports "
            "KEEPER_MANIFEST_LOGIN_HELPER from profile/KSM settings; 'env' clears that variable and relies on "
            "KEEPER_EMAIL/KEEPER_PASSWORD/KEEPER_TOTP_SECRET for the "
            "EnvLoginHelper fallback."
        ),
    )
    args = parser.parse_args(argv)
    if args.offline and args.provider != "mock":
        parser.error("--offline requires --provider mock")
    if args.provider == "mock" and not args.offline:
        parser.error("--provider mock requires --offline")
    return args


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    log.setLevel(getattr(logging, args.log_level))
    if args.dry_run:
        log.info("GG5 CLI manifest matrix (validate + plan, no apply):")
        for row in smoke_scenarios.cli_manifest_example_names():
            spec = smoke_scenarios.cli_manifest_example_get(row)
            log.info("  - %s -> %s (%s)", spec.name, spec.manifest_repo_relative, spec.description)
        failures = smoke_scenarios.run_cli_manifest_example_matrix(
            repo_root=ROOT,
            log=log,
            skip_commander_plan_without_env=True,
        )
        if failures:
            for line in failures:
                log.error("GG5 failure: %s", line)
            return 2
        log.info("GG5 matrix: all scenarios passed validate + plan exit-code checks")
        return 0
    scenario_family = _set_active_scenario(args.scenario)
    profile = identity.load_profile(args.profile)
    context = SmokeRunContext(profile=profile, node_uid=args.node_uid)
    from keeper_manifest.core.schema import SHARING_FAMILY

    profile_name = args.profile or "default"
    parallel_profile = args.parallel_profile or (
        scenario_family == SHARING_FAMILY and not args.offline and profile_name != "default"
    )
    log.info(
        "smoke scenario: %s (%s) - %s",
        _active_scenario_name(),
        scenario_family,
        _active_scenario_description(),
    )
    state: dict[str, Any] = {"passed": []}
    exit_code = 0
    needs_cleanup = False

    try:
        if args.offline:
            exit_code = run_offline_smoke(context=context, state=state)
        else:
            exit_code = run_smoke(
                keep_sf=True,
                teardown_only=args.teardown,
                keep_records=args.keep_records,
                login_helper=args.login_helper,
                parallel_profile=parallel_profile,
                context=context,
                state=state,
            )
        return exit_code
    except KeyboardInterrupt as exc:
        needs_cleanup = True
        _print_post_mortem(state, exc)
        return 2
    except TenantConstraintError as exc:
        needs_cleanup = True
        _print_post_mortem(state, exc)
        return 4
    except PreflightError as exc:
        _print_post_mortem(state, exc)
        return 3
    except (SmokeError, SdkCommandError) as exc:
        needs_cleanup = True
        _print_post_mortem(state, exc)
        return 2
    finally:
        from keeper_manifest.core.schema import PAM_FAMILY

        if needs_cleanup and state.get("admin_params") and state.get("sf_uid"):
            try:
                removed = _teardown_records_with_fallback(state)
                if removed:
                    log.info("cleanup removed %d record(s): %s", len(removed), removed)
            except Exception as cleanup_exc:
                print(f"cleanup failed: {cleanup_exc}", file=sys.stderr)
            admin_config_path = state.get("admin_config_path")
            admin_params = state.get("admin_params")
            admin_password = None
            if admin_params:
                admin_password = getattr(admin_params, "password", None)
            if admin_config_path and not admin_password:
                try:
                    admin_password = _load_admin_password(context.profile)
                except Exception:
                    admin_password = None
            if (
                s._ACTIVE_SCENARIO_FAMILY == PAM_FAMILY
                and admin_config_path
                and admin_password
                and not os.environ.get("SMOKE_NO_CLEANUP")
            ):
                try:
                    cleanup_env = dict(os.environ)
                    cleanup_env["KEEPER_CONFIG"] = admin_config_path
                    cleanup_env["KEEPER_DECLARATIVE_FOLDER"] = state.get("sf_uid", "")
                    cleanup_env["KEEPER_PASSWORD"] = admin_password
                    fresh_cleanup_params = identity.admin_login(profile=context.profile)
                    pre_folder_uids = state.get("pre_folder_uids")
                    folder_cache_now = getattr(fresh_cleanup_params, "folder_cache", None)
                    expected_uids = (
                        {str(uid) for uid in folder_cache_now} - set(pre_folder_uids)
                        if isinstance(folder_cache_now, dict) and isinstance(pre_folder_uids, set)
                        else None
                    )
                    _remove_project_tree(
                        ["keeper", "--config", admin_config_path],
                        env=cleanup_env,
                        project_name=context.project_name,
                        admin_params=fresh_cleanup_params,
                        expected_folder_uids=expected_uids,
                        fresh_params_factory=lambda: identity.admin_login(profile=context.profile),
                    )
                except Exception as cleanup_exc:
                    print(f"project cleanup failed: {cleanup_exc}", file=sys.stderr)
            elif os.environ.get("SMOKE_NO_CLEANUP"):
                print(
                    "SMOKE_NO_CLEANUP=1 → skipping project tree cleanup for debugging",
                    file=sys.stderr,
                )
        parallel_lock = state.get("parallel_lock")
        if isinstance(parallel_lock, Path):
            try:
                parallel_guard.release(parallel_lock)
            finally:
                atexit.unregister(parallel_guard.release)


class SmokeModule(types.ModuleType):
    @property
    def _ACTIVE_SCENARIO(self) -> Any:
        return s._ACTIVE_SCENARIO

    @_ACTIVE_SCENARIO.setter
    def _ACTIVE_SCENARIO(self, value: Any) -> None:
        s._ACTIVE_SCENARIO = value

    @property
    def _ACTIVE_VAULT_SCENARIO(self) -> Any:
        return s._ACTIVE_VAULT_SCENARIO

    @_ACTIVE_VAULT_SCENARIO.setter
    def _ACTIVE_VAULT_SCENARIO(self, value: Any) -> None:
        s._ACTIVE_VAULT_SCENARIO = value

    @property
    def _ACTIVE_SCENARIO_FAMILY(self) -> Any:
        return s._ACTIVE_SCENARIO_FAMILY

    @_ACTIVE_SCENARIO_FAMILY.setter
    def _ACTIVE_SCENARIO_FAMILY(self, value: Any) -> None:
        s._ACTIVE_SCENARIO_FAMILY = value


# In-place subclass modification of the module object reference!
sys.modules[__name__].__class__ = SmokeModule

if __name__ == "__main__":
    raise SystemExit(main())
