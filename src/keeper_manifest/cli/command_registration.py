"""Lazy command registration for the keeper-manifest Click root."""

from __future__ import annotations

from typing import Any

import click


def register_commands(main: click.Group) -> dict[str, Any]:
    """Import command modules and attach them to *main* in the legacy order."""
    from keeper_manifest.cli._precommit import precommit_group
    from keeper_manifest.cli._run import run_cmd
    from keeper_manifest.cli.cmd_adopt import adopt_cmd
    from keeper_manifest.cli.cmd_apply import apply
    from keeper_manifest.cli.cmd_audit import audit_cmd
    from keeper_manifest.cli.cmd_audit_refs import audit_refs_cmd
    from keeper_manifest.cli.cmd_bundle import cmd_bundle
    from keeper_manifest.cli.cmd_ci_check import ci_check
    from keeper_manifest.cli.cmd_drift_watch import drift_watch_cmd
    from keeper_manifest.cli.cmd_env import env_cmd
    from keeper_manifest.cli.cmd_generate_compose import generate_compose
    from keeper_manifest.cli.cmd_generate_k8s import generate_k8s_externalsecret
    from keeper_manifest.cli.cmd_generate_workflow import generate_workflow
    from keeper_manifest.cli.cmd_history import history_cmd
    from keeper_manifest.cli.cmd_ksm_ref import ksm_ref_group
    from keeper_manifest.cli.cmd_live_smoke import live_smoke
    from keeper_manifest.cli.cmd_mcp import mcp_cli, mcp_serve
    from keeper_manifest.cli.cmd_migrate import migrate_group
    from keeper_manifest.cli.cmd_misc import (
        _dispatch_run_commander,
        bootstrap_ksm_cmd,
        doctor,
        export_cmd,
        orient,
        run_commander,
        spiffe_verify,
    )
    from keeper_manifest.cli.cmd_orphan_detect import orphan_detect_cmd
    from keeper_manifest.cli.cmd_panic_revoke import panic_revoke
    from keeper_manifest.cli.cmd_plan import diff, import_, plan
    from keeper_manifest.cli.cmd_pull import pull_cmd
    from keeper_manifest.cli.cmd_refusal import refusal_check
    from keeper_manifest.cli.cmd_rehearse_report import rehearse_report_cmd
    from keeper_manifest.cli.cmd_report import _make_provider_from_ctx, report_cli
    from keeper_manifest.cli.cmd_rotation_coverage import rotation_coverage_cmd
    from keeper_manifest.cli.cmd_scan import scan_cmd
    from keeper_manifest.cli.cmd_shim_info import shim_info_cmd
    from keeper_manifest.cli.cmd_snapshot import snapshot_cmd
    from keeper_manifest.cli.cmd_staleness import staleness_report_cmd
    from keeper_manifest.cli.cmd_state import state_group
    from keeper_manifest.cli.cmd_validate import validate
    from keeper_manifest.cli.cmd_verify import verify_cmd
    from keeper_manifest.cli.discover import discover_cmd

    main.add_command(cmd_bundle)
    main.add_command(ci_check)
    main.add_command(drift_watch_cmd)
    main.add_command(generate_compose)
    main.add_command(generate_k8s_externalsecret)
    main.add_command(generate_workflow)
    main.add_command(snapshot_cmd)
    main.add_command(history_cmd)
    main.add_command(discover_cmd)
    main.add_command(scan_cmd)
    main.add_command(run_cmd, name="run")
    main.add_command(verify_cmd, name="verify")
    main.add_command(pull_cmd, name="pull")
    main.add_command(audit_cmd, name="audit")
    main.add_command(adopt_cmd, name="adopt")
    main.add_command(shim_info_cmd, name="shim-info")
    main.add_command(precommit_group)
    main.add_command(live_smoke)
    main.add_command(mcp_cli, name="mcp")
    main.add_command(refusal_check, name="refusal")
    main.add_command(panic_revoke, name="panic-revoke")
    main.add_command(ksm_ref_group, name="ksm-ref")
    main.add_command(staleness_report_cmd, name="staleness-report")
    main.add_command(orphan_detect_cmd, name="orphan-detect")
    main.add_command(audit_refs_cmd, name="audit-refs")
    main.add_command(rotation_coverage_cmd, name="rotation-coverage")
    main.add_command(env_cmd, name="env")
    main.add_command(migrate_group, name="migrate")
    main.add_command(report_cli, name="report")
    main.add_command(rehearse_report_cmd, name="rehearse-report")
    main.add_command(validate)  # type: ignore[has-type]
    main.add_command(doctor)  # type: ignore[has-type]
    main.add_command(orient)  # type: ignore[has-type]
    main.add_command(spiffe_verify)  # type: ignore[has-type]
    main.add_command(export_cmd)  # type: ignore[has-type]
    main.add_command(bootstrap_ksm_cmd)  # type: ignore[has-type]
    main.add_command(run_commander)  # type: ignore[has-type]
    main.add_command(plan)  # type: ignore[has-type]
    main.add_command(diff)  # type: ignore[has-type]
    main.add_command(import_)  # type: ignore[has-type]
    main.add_command(apply)  # type: ignore[has-type]
    main.add_command(state_group, name="state")

    return {
        "precommit_group": precommit_group,
        "run_cmd": run_cmd,
        "adopt_cmd": adopt_cmd,
        "apply": apply,
        "audit_cmd": audit_cmd,
        "audit_refs_cmd": audit_refs_cmd,
        "cmd_bundle": cmd_bundle,
        "ci_check": ci_check,
        "drift_watch_cmd": drift_watch_cmd,
        "env_cmd": env_cmd,
        "generate_compose": generate_compose,
        "generate_k8s_externalsecret": generate_k8s_externalsecret,
        "generate_workflow": generate_workflow,
        "history_cmd": history_cmd,
        "ksm_ref_group": ksm_ref_group,
        "live_smoke": live_smoke,
        "mcp_cli": mcp_cli,
        "mcp_serve": mcp_serve,
        "migrate_group": migrate_group,
        "_dispatch_run_commander": _dispatch_run_commander,
        "bootstrap_ksm_cmd": bootstrap_ksm_cmd,
        "doctor": doctor,
        "export_cmd": export_cmd,
        "orient": orient,
        "run_commander": run_commander,
        "spiffe_verify": spiffe_verify,
        "orphan_detect_cmd": orphan_detect_cmd,
        "panic_revoke": panic_revoke,
        "diff": diff,
        "import_": import_,
        "plan": plan,
        "pull_cmd": pull_cmd,
        "refusal_check": refusal_check,
        "_make_provider_from_ctx": _make_provider_from_ctx,
        "report_cli": report_cli,
        "rehearse_report_cmd": rehearse_report_cmd,
        "rotation_coverage_cmd": rotation_coverage_cmd,
        "scan_cmd": scan_cmd,
        "shim_info_cmd": shim_info_cmd,
        "snapshot_cmd": snapshot_cmd,
        "staleness_report_cmd": staleness_report_cmd,
        "validate": validate,
        "verify_cmd": verify_cmd,
        "discover_cmd": discover_cmd,
    }
