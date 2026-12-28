"""Lazy Click command registration for the keeper-manifest CLI root."""

from __future__ import annotations

import importlib
from collections.abc import Iterator
from typing import Any

import click

# Map CLI command name -> (module_path, attr_name, short_help)
# Exact short help strings preserve ``keeper-manifest --help`` output without
# importing any subcommand module.
_COMMAND_SPECS: dict[str, tuple[str, str, str]] = {
    "bundle": (
        "keeper_manifest.cli.cmd_bundle",
        "cmd_bundle",
        "Generate a compliance evidence bundle from a compliance-bundle.v1 manifest.",
    ),
    "ci-check": (
        "keeper_manifest.cli.cmd_ci_check",
        "ci_check",
        "Run a plan and exit 2 when drift is detected.",
    ),
    "drift-watch": (
        "keeper_manifest.cli.cmd_drift_watch",
        "drift_watch_cmd",
        "Autonomous PAM drift detection daemon.",
    ),
    "generate-compose": (
        "keeper_manifest.cli.cmd_generate_compose",
        "generate_compose",
        "Generate docker-compose.override.yml and inject-secrets.sh.",
    ),
    "generate-k8s-externalsecret": (
        "keeper_manifest.cli.cmd_generate_k8s",
        "generate_k8s_externalsecret",
        "Generate an ExternalSecret CRD mapping Keeper record fields.",
    ),
    "generate-workflow": (
        "keeper_manifest.cli.cmd_generate_workflow",
        "generate_workflow",
        "Generate a CI workflow file for Keeper Manifest drift checks.",
    ),
    "snapshot": (
        "keeper_manifest.cli.cmd_snapshot",
        "snapshot_cmd",
        "Generate a compliance evidence snapshot across all wired PAM families.",
    ),
    "history": (
        "keeper_manifest.cli.cmd_history",
        "history_cmd",
        "Show keeper-manifest activity from the Commander audit log.",
    ),
    "discover": (
        "keeper_manifest.cli.discover",
        "discover_cmd",
        "List unmanaged PAM resources (no Keeper Manifest marker) and emit a starter manifest.",
    ),
    "scan": (
        "keeper_manifest.cli.cmd_scan",
        "scan_cmd",
        "Surface unmanaged identities and configuration drift.",
    ),
    "run": (
        "keeper_manifest.cli._run",
        "run_cmd",
        "Resolve an ai-token.v1 agent identity and run a command with it.",
    ),
    "verify": (
        "keeper_manifest.cli.cmd_verify",
        "verify_cmd",
        "Verify legacy migration run-dir integrity without importing or writing markers.",
    ),
    "pull": (
        "keeper_manifest.cli.cmd_pull",
        "pull_cmd",
        "Read manifests stored as Keeper vault records back to disk.",
    ),
    "audit": (
        "keeper_manifest.cli.cmd_audit",
        "audit_cmd",
        "Audit log inspection and forensics helpers.",
    ),
    "adopt": (
        "keeper_manifest.cli.cmd_adopt",
        "adopt_cmd",
        "Adopt legacy migrated records under Keeper Manifest ownership.",
    ),
    "shim-info": (
        "keeper_manifest.cli.cmd_shim_info",
        "shim_info_cmd",
        "Emit the Keeper Manifest shim descriptor as JSON.",
    ),
    "pre-commit": (
        "keeper_manifest.cli._precommit",
        "precommit_group",
        "Git pre-commit secret intercept and vault replacement helpers.",
    ),
    "live-smoke": (
        "keeper_manifest.cli.cmd_live_smoke",
        "live_smoke",
        "Run the live-tenant smoke loop and write a sanitized proof transcript.",
    ),
    "mcp": (
        "keeper_manifest.cli.cmd_mcp",
        "mcp_cli",
        "Run the Keeper Manifest MCP (Model Context Protocol) server.",
    ),
    "refusal": (
        "keeper_manifest.cli.cmd_refusal",
        "refusal_check",
        "Run refusal policy checks on a manifest.",
    ),
    "panic-revoke": (
        "keeper_manifest.cli.cmd_panic_revoke",
        "panic_revoke",
        "Refuse comment-only revocation annotations and direct operators to real rotation.",
    ),
    "ksm-ref": (
        "keeper_manifest.cli.cmd_ksm_ref",
        "ksm_ref_group",
        "Credential reference automation (Tier 2).",
    ),
    "staleness-report": (
        "keeper_manifest.cli.cmd_staleness",
        "staleness_report_cmd",
        "Report resources whose latest rotation is stale.",
    ),
    "orphan-detect": (
        "keeper_manifest.cli.cmd_orphan_detect",
        "orphan_detect_cmd",
        "Find live resources not referenced by local manifests.",
    ),
    "audit-refs": (
        "keeper_manifest.cli.cmd_audit_refs",
        "audit_refs_cmd",
        "Scan a codebase for KSM refs and validate them when using Commander.",
    ),
    "rotation-coverage": (
        "keeper_manifest.cli.cmd_rotation_coverage",
        "rotation_coverage_cmd",
        "Report PAM resources with and without rotation policies.",
    ),
    "env": (
        "keeper_manifest.cli.cmd_env",
        "env_cmd",
        "Print KSM-backed environment mappings for a manifest.",
    ),
    "migrate": (
        "keeper_manifest.cli.cmd_migrate",
        "migrate_group",
        "Migrate hardcoded secrets to KSM (zero manual work).",
    ),
    "report": (
        "keeper_manifest.cli.cmd_report",
        "report_cli",
        "Run read-only Commander reports; prints redacted JSON to stdout.",
    ),
    "rehearse-report": (
        "keeper_manifest.cli.cmd_rehearse_report",
        "rehearse_report_cmd",
        "Consume a legacy rehearsal run-dir and emit a Keeper Manifest drift report.",
    ),
    "validate": (
        "keeper_manifest.cli.cmd_validate",
        "validate",
        "Validate JSON Schema for any packaged family; typed graph / online checks where wired.",
    ),
    "doctor": (
        "keeper_manifest.cli.cmd_misc",
        "doctor",
        "Check Python, keepercommander, package versions, and common env vars.",
    ),
    "orient": (
        "keeper_manifest.cli.cmd_misc",
        "orient",
        "Print a short orientation for agents and new users.",
    ),
    "spiffe-verify": (
        "keeper_manifest.cli.cmd_misc",
        "spiffe_verify",
        "Verify a JWT-SVID against spiffe-binding.v1 manifest rules.",
    ),
    "export": (
        "keeper_manifest.cli.cmd_misc",
        "export_cmd",
        "Lift a Commander-shaped PAM project JSON document into a manifest.",
    ),
    "bootstrap-ksm": (
        "keeper_manifest.cli.cmd_misc",
        "bootstrap_ksm_cmd",
        "Provision a KSM application, admin-record share, client token, and config.",
    ),
    "keeper-run": (
        "keeper_manifest.cli.cmd_misc",
        "run_commander",
        "Run an arbitrary Commander command via the configured Commander session.",
    ),
    "plan": (
        "keeper_manifest.cli.cmd_plan",
        "plan",
        "Compute an execution plan against the configured provider.",
    ),
    "diff": (
        "keeper_manifest.cli.cmd_plan",
        "diff",
        "Show a full field-level diff (secrets redacted).",
    ),
    "import": (
        "keeper_manifest.cli.cmd_plan",
        "import_",
        "Adopt unmanaged live records matching the manifest (writes ownership markers).",
    ),
    "apply": (
        "keeper_manifest.cli.cmd_apply",
        "apply",
        "Apply a manifest through the shared CLI/library implementation.",
    ),
    "state": (
        "keeper_manifest.cli.cmd_state",
        "state_group",
        "Inspect and reconcile local apply-journal state files.",
    ),
}

# Legacy module-level symbols exposed on ``keeper_manifest.cli.main`` via PEP 562.
LAZY_SYMBOL_SPECS: dict[str, tuple[str, str]] = {
    "precommit_group": ("keeper_manifest.cli._precommit", "precommit_group"),
    "run_cmd": ("keeper_manifest.cli._run", "run_cmd"),
    "adopt_cmd": ("keeper_manifest.cli.cmd_adopt", "adopt_cmd"),
    "apply": ("keeper_manifest.cli.cmd_apply", "apply"),
    "audit_cmd": ("keeper_manifest.cli.cmd_audit", "audit_cmd"),
    "audit_refs_cmd": ("keeper_manifest.cli.cmd_audit_refs", "audit_refs_cmd"),
    "cmd_bundle": ("keeper_manifest.cli.cmd_bundle", "cmd_bundle"),
    "ci_check": ("keeper_manifest.cli.cmd_ci_check", "ci_check"),
    "drift_watch_cmd": ("keeper_manifest.cli.cmd_drift_watch", "drift_watch_cmd"),
    "env_cmd": ("keeper_manifest.cli.cmd_env", "env_cmd"),
    "generate_compose": ("keeper_manifest.cli.cmd_generate_compose", "generate_compose"),
    "generate_k8s_externalsecret": (
        "keeper_manifest.cli.cmd_generate_k8s",
        "generate_k8s_externalsecret",
    ),
    "generate_workflow": ("keeper_manifest.cli.cmd_generate_workflow", "generate_workflow"),
    "history_cmd": ("keeper_manifest.cli.cmd_history", "history_cmd"),
    "ksm_ref_group": ("keeper_manifest.cli.cmd_ksm_ref", "ksm_ref_group"),
    "live_smoke": ("keeper_manifest.cli.cmd_live_smoke", "live_smoke"),
    "mcp_cli": ("keeper_manifest.cli.cmd_mcp", "mcp_cli"),
    "mcp_serve": ("keeper_manifest.cli.cmd_mcp", "mcp_serve"),
    "migrate_group": ("keeper_manifest.cli.cmd_migrate", "migrate_group"),
    "_dispatch_run_commander": ("keeper_manifest.cli.cmd_misc", "_dispatch_run_commander"),
    "bootstrap_ksm_cmd": ("keeper_manifest.cli.cmd_misc", "bootstrap_ksm_cmd"),
    "doctor": ("keeper_manifest.cli.cmd_misc", "doctor"),
    "export_cmd": ("keeper_manifest.cli.cmd_misc", "export_cmd"),
    "orient": ("keeper_manifest.cli.cmd_misc", "orient"),
    "run_commander": ("keeper_manifest.cli.cmd_misc", "run_commander"),
    "spiffe_verify": ("keeper_manifest.cli.cmd_misc", "spiffe_verify"),
    "orphan_detect_cmd": ("keeper_manifest.cli.cmd_orphan_detect", "orphan_detect_cmd"),
    "panic_revoke": ("keeper_manifest.cli.cmd_panic_revoke", "panic_revoke"),
    "diff": ("keeper_manifest.cli.cmd_plan", "diff"),
    "import_": ("keeper_manifest.cli.cmd_plan", "import_"),
    "plan": ("keeper_manifest.cli.cmd_plan", "plan"),
    "pull_cmd": ("keeper_manifest.cli.cmd_pull", "pull_cmd"),
    "refusal_check": ("keeper_manifest.cli.cmd_refusal", "refusal_check"),
    "_make_provider_from_ctx": ("keeper_manifest.cli.cmd_report", "_make_provider_from_ctx"),
    "report_cli": ("keeper_manifest.cli.cmd_report", "report_cli"),
    "rehearse_report_cmd": ("keeper_manifest.cli.cmd_rehearse_report", "rehearse_report_cmd"),
    "rotation_coverage_cmd": ("keeper_manifest.cli.cmd_rotation_coverage", "rotation_coverage_cmd"),
    "scan_cmd": ("keeper_manifest.cli.cmd_scan", "scan_cmd"),
    "shim_info_cmd": ("keeper_manifest.cli.cmd_shim_info", "shim_info_cmd"),
    "snapshot_cmd": ("keeper_manifest.cli.cmd_snapshot", "snapshot_cmd"),
    "staleness_report_cmd": ("keeper_manifest.cli.cmd_staleness", "staleness_report_cmd"),
    "state_group": ("keeper_manifest.cli.cmd_state", "state_group"),
    "validate": ("keeper_manifest.cli.cmd_validate", "validate"),
    "verify_cmd": ("keeper_manifest.cli.cmd_verify", "verify_cmd"),
    "discover_cmd": ("keeper_manifest.cli.discover", "discover_cmd"),
}


def load_lazy_symbol(name: str) -> Any:
    """Import and return a legacy CLI command symbol by attribute name."""
    module_path, attr_name = LAZY_SYMBOL_SPECS[name]
    mod = importlib.import_module(module_path)
    return getattr(mod, attr_name)


class _LazyCommandMap(dict[str, click.Command]):
    """Dict-compatible Click command map that imports subcommands on lookup."""

    def __init__(self, specs: dict[str, tuple[str, str, str]]) -> None:
        super().__init__()
        self._specs: dict[str, tuple[str, str, str]] = dict(specs)

    def _all_keys(self) -> list[str]:
        seen: dict[str, None] = dict.fromkeys(self._specs)
        for key in super().__iter__():
            seen[key] = None
        return list(seen)

    def _load(self, key: str) -> click.Command:
        module_path, attr_name, _short_help = self._specs[key]
        mod = importlib.import_module(module_path)
        cmd: click.Command = getattr(mod, attr_name)
        super().__setitem__(key, cmd)
        return cmd

    def short_help(self, key: str) -> str | None:
        if super().__contains__(key):
            return super().__getitem__(key).get_short_help_str(limit=200)
        spec = self._specs.get(key)
        return spec[2] if spec is not None else None

    def __contains__(self, key: object) -> bool:
        return super().__contains__(key) or key in self._specs

    def __len__(self) -> int:
        return len(self._all_keys())

    def __iter__(self) -> Iterator[str]:
        return iter(self._all_keys())

    def keys(self) -> Any:
        return self._all_keys()

    def __getitem__(self, key: str) -> click.Command:
        if super().__contains__(key):
            return super().__getitem__(key)
        if key in self._specs:
            return self._load(key)
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        if super().__contains__(key):
            return super().__getitem__(key)
        if key in self._specs:
            return self._load(key)
        return default

    def pop(self, key: str, *args: Any) -> Any:
        had_spec = self._specs.pop(key, None)
        if super().__contains__(key):
            return super().pop(key)
        if had_spec is not None:
            module_path, attr_name, _ = had_spec
            return getattr(importlib.import_module(module_path), attr_name)
        if args:
            return args[0]
        raise KeyError(key)

    def values(self) -> Any:
        return [self[k] for k in self._all_keys()]

    def items(self) -> Any:
        return [(k, self[k]) for k in self._all_keys()]

    def __delitem__(self, key: str) -> None:
        removed = False
        if key in self._specs:
            del self._specs[key]
            removed = True
        if super().__contains__(key):
            super().__delitem__(key)
            removed = True
        if not removed:
            raise KeyError(key)

    def register_spec(self, name: str, module_path: str, attr_name: str, short_help: str) -> None:
        self._specs[name] = (module_path, attr_name, short_help)


class LazyCommandGroup(click.Group):
    """Click Group that renders ``--help`` and lists commands without eager imports."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.commands: _LazyCommandMap = _LazyCommandMap({})

    def list_commands(self, ctx: click.Context) -> list[str]:
        return sorted(self.commands)

    def get_command(self, ctx: click.Context, cmd_name: str) -> click.Command | None:
        return self.commands.get(cmd_name)

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        commands = self.list_commands(ctx)
        if not commands:
            return
        max_len = max(len(cmd) for cmd in commands)
        limit = formatter.width - 6 - max_len
        rows: list[tuple[str, str]] = []
        for subcommand in commands:
            raw_help = self.commands.short_help(subcommand) or ""
            help_text = click.utils.make_default_short_help(raw_help, max_length=limit)
            rows.append((subcommand, help_text))
        with formatter.section("Commands"):
            formatter.write_dl(rows)


def register_commands(main: click.Group) -> dict[str, tuple[str, str]]:
    """Register lazy command specs on *main* without importing subcommand modules.

    Returns the ``LAZY_SYMBOL_SPECS`` mapping so callers can resolve legacy
    command symbol attributes lazily via PEP 562 ``__getattr__``.
    """
    if isinstance(main, LazyCommandGroup):
        for cmd_name, (module_path, attr_name, short_help) in _COMMAND_SPECS.items():
            main.commands.register_spec(cmd_name, module_path, attr_name, short_help)
    else:
        for cmd_name, (module_path, attr_name, _short_help) in _COMMAND_SPECS.items():
            cmd = getattr(importlib.import_module(module_path), attr_name)
            main.add_command(cmd, name=cmd_name)
    return dict(LAZY_SYMBOL_SPECS)
