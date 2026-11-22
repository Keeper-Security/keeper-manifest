"""Mixin - transport resource family of _TransportMixin.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import contextlib
import io
import logging
import os
import subprocess
import time
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.redact import _redact_argv, redact_command_output
from keeper_manifest.providers._commander.transport_helpers import (
    _COMMAND_OUTPUT_MAX_BYTES,
    _COMMAND_RETRY_ATTEMPTS,
    _ENTERPRISE_INFO_TIMEOUT_SECONDS,
    _IN_PROCESS_SHARE_FAILURE_MARKERS,
    _IN_PROCESS_VAULT_COMMANDS,
    _KEEPER_UID_LEN,
    _MAX_SUBPROCESS_OUTPUT_BYTES,
    _SILENT_FAIL_COMMANDS,
    _SILENT_FAIL_MARKERS,
    _STDERR_TAIL_BYTES,
    _STDOUT_TAIL_BYTES,
    _build_batch_stdin_payload,
    _build_ls_in_process_argv,
    _build_record_get_in_process_argv,
    _format_batch_command_line,
    _in_process_share_command_failed,
    _is_silent_failure,
    _make_legacy_command_instance,
    _make_pam_gateway_command_instance,
    _make_vault_command_instance,
    _parse_secrets_manager_share_argv,
    _prepare_share_or_vault_argv,
    _share_command_action,
    _split_flags_and_positionals,
    _stderr_shows_rotation_set_record_rotation_http_500,
    _validate_and_escape_batch_arg,
    _write_command_result,
)
from keeper_manifest.providers._commander.transport_helpers import (
    _bounded_subprocess_run as _helper_bounded_subprocess_run,
)
from keeper_manifest.providers._commander_cli_helpers import _parse_pam_project_args
from keeper_manifest.providers._commander_mixins.transport_service_mode import (
    _ServiceModeTransportMixin,
)
from keeper_manifest.providers._commander_pace import (
    pace_before_commander_api,
    pace_scope_active,
    record_local_pace_skip,
    sharing_sync_coalesce_sec,
    sync_down_coalesced,
)
from keeper_manifest.providers.commander_cli import (
    _is_retryable_keeper_session_error,
    _is_retryable_keeper_session_text,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)
_ORIG_MAKE_VAULT_CMD = _make_vault_command_instance

_IN_PROCESS_READ_SYNC_TTL_SECONDS = 300.0
_READONLY_TOP_COMMANDS = frozenset(
    {
        "action-report",
        "aging-report",
        "audit-log",
        "audit-report",
        "breachwatch",
        "compliance-report",
        "enterprise-info",
        "external-shares-report",
        "get",
        "ls",
        "msp-info",
        "risk-report",
        "security-audit-report",
    }
)


def _is_readonly_commander_cmd(args: list[str]) -> bool:
    if not args:
        return True
    if args[0] in _READONLY_TOP_COMMANDS:
        return True
    if args[:2] == ["compliance", "report"]:
        return True
    return args[:3] in (
        ["pam", "gateway", "list"],
        ["pam", "config", "list"],
        ["pam", "rotation", "list"],
        ["pam", "project", "export"],
        ["secrets-manager", "app", "list"],
        ["secrets-manager", "app", "get"],
    )


@contextlib.contextmanager
def _defensive_phase_span(stage: str) -> Iterator[None]:
    span_cm: Any = None
    try:
        from keeper_manifest import _obs  # noqa: PLC0415

        span_fn = getattr(_obs, "phase_span", None)
        if callable(span_fn):
            span_cm = span_fn(stage)
    except Exception:  # noqa: BLE001
        span_cm = None
    if span_cm is None:
        yield
        return
    with span_cm:
        yield


def _bounded_subprocess_run(
    args: list[str],
    *,
    input_text: str | None = None,
    timeout: float | None = None,
    timeout_seconds: float = 30.0,
    env: dict[str, str] | None = None,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    run_callable: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run Commander with file-backed output, forwarding module-level subprocess.run."""
    return _helper_bounded_subprocess_run(
        args,
        input_text=input_text,
        timeout=timeout,
        timeout_seconds=timeout_seconds,
        env=env,
        run_fn=run_fn or run_callable or subprocess.run,
        max_output_bytes=_COMMAND_OUTPUT_MAX_BYTES,
    )


class _TransportMixin(_ServiceModeTransportMixin):
    """Method carrier - transport resource family."""

    def _transport_extra_secrets(self) -> tuple[str, ...]:
        extras: list[str] = []
        for attr in ("_password", "_service_api_key"):
            val = getattr(self, attr, None)
            if isinstance(val, str) and val:
                extras.append(val)
        return tuple(extras)

    def _scrub_cmd_text(self, args: list[str] | None, text: str) -> str:
        return redact_command_output(
            args,
            text or "",
            extra_secrets=self._transport_extra_secrets(),
        )

    def _subprocess_env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self._password:
            env["KEEPER_PASSWORD"] = self._password
        return env

    @contextlib.contextmanager
    def batch_commands_scope(self) -> Iterator[None]:
        """Context manager to queue compatible mutating commands and execute them in optimal batches."""
        outermost = getattr(self, "_batch_commands_depth", 0) == 0
        if outermost:
            self._queued_cmds: list[list[str]] | None = []
        self._batch_commands_depth = getattr(self, "_batch_commands_depth", 0) + 1
        try:
            yield
            if outermost and self._queued_cmds:
                # Flush the queue! Chunk into batches of up to 10 commands
                chunk_size = 10
                for i in range(0, len(self._queued_cmds), chunk_size):
                    chunk = self._queued_cmds[i : i + chunk_size]
                    if i > 0:
                        # Sleep 1.1s to avoid hitting the 10/10s rolling sub-bucket rate limit!
                        time.sleep(1.1)
                    self._run_batch_cmds(chunk)
        finally:
            self._batch_commands_depth -= 1
            if outermost:
                self._queued_cmds = None

    if TYPE_CHECKING:
        # Instance attrs from CommanderCliProvider.__init__
        _bin: str
        _bin_path: str | None
        _config: str | None
        _folder_uid: str | None
        _keeper_login_attempted: bool
        _keeper_params: Any | None
        _ksm_app_rows_cache: list[dict[str, str]] | None
        _manifest_name: str | None
        _manifest_source: dict[str, Any]
        _password: str | None
        _queued_cmds: list[list[str]] | None
        _service_api_key: str | None
        _service_autostart: bool
        _service_client: Any | None
        _service_mode: bool
        _service_ready: bool
        _service_start_timeout: float
        _service_timeout: int
        _service_url: str
        last_resolved_folder_uid: str | None
        last_resolved_users_folder_uid: str | None

    def _run_enterprise_info_cmd(
        self,
        args: list[str],
        *,
        command: str,
        mc_params: Any | None = None,
    ) -> str:
        # ``enterprise-info`` is invoked by ``discover_enterprise`` at plan
        # time. Subprocess execution against ``/usr/local/bin/keeper`` uses
        # ``~/.keeper/commander-config.json`` which may have ``user: None``
        # on MSP/admin workstations driven via KSM-injected helper creds -
        # the child then prompts ``User(Email):`` at stdin, hits EOF
        # (stdin=DEVNULL), and exits ``rc=1``. KSM creds reach only the
        # in-process ``KsmLoginHelper`` (see ``_get_keeper_params``), never
        # the subprocess child. Mirror the routing pattern used for
        # ``ls`` / ``get`` / ``pam {gateway,config} list`` (see
        # ``_run_cmd`` ~148-166): when in-process Commander login is
        # plausibly available we run ``EnterpriseInfoCommand`` inside the
        # parent process so plan-time discover shares the apply-time auth
        # context. Plain installs (no helper, no env creds) fall through
        # to the legacy subprocess so existing CI / local-dev flows keep
        # working unchanged.
        #
        # ``mc_params`` is the MC-scoped ``KeeperParams`` produced by
        # Commander's ``SwitchToMcCommand`` (see ``_with_mc_context``).
        # Discovery routed through the MC switch must never fall back to
        # subprocess (the subprocess child has no view of the MC session
        # globals), so when ``mc_params`` is provided we always go
        # in-process and pass the MC-scoped params to
        # ``EnterpriseInfoCommand.execute`` directly.
        if mc_params is not None or self._can_attempt_in_process_login():
            return self._run_enterprise_info_in_process(args, command=command, mc_params=mc_params)
        base = [self._bin]
        if self._config:
            base += ["--config", self._config]
        env = self._subprocess_env()
        try:
            result = _bounded_subprocess_run(
                base + args,
                timeout=_ENTERPRISE_INFO_TIMEOUT_SECONDS,
                env=env,
            )
        except subprocess.TimeoutExpired as exc:
            raise CapabilityError(
                reason=f"keeper {command} timed out",
                next_action="run `keeper enterprise-info` and confirm the Commander session is unlocked",
            ) from exc
        if result.returncode != 0:
            raise CapabilityError(
                reason=f"keeper {command} failed (rc={result.returncode})",
                context={
                    "stdout": self._scrub_cmd_text(args, result.stdout)[-_STDOUT_TAIL_BYTES:],
                    "stderr": self._scrub_cmd_text(args, result.stderr)[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            )
        return result.stdout

    def _run_enterprise_info_in_process(
        self,
        args: list[str],
        *,
        command: str,
        mc_params: Any | None = None,
    ) -> str:
        """Run ``enterprise-info <flags> --format json`` via the in-process Commander.

        Same shape as :meth:`_run_ls_in_process` / :meth:`_run_pam_list_in_process`:
        ensure ``params.enterprise`` is populated via ``api.query_enterprise``
        (``EnterpriseCommand.execute_args`` requires it; calling
        ``.execute`` directly bypasses that guard so we hydrate
        explicitly), then parse the original argv with the command's own
        parser and call ``.execute``. With ``--format json`` the command
        returns a JSON-encoded list of dict rows via
        ``dump_report_data(fmt='json')`` - identical to the subprocess
        stdout that ``discover_enterprise`` parses today, preserving the
        caller contract.

        ``mc_params`` is the MC-scoped ``KeeperParams`` produced by
        Commander's ``SwitchToMcCommand`` (see ``_with_mc_context``).
        When ``None`` the provider falls back to ``self._get_keeper_params()``
        (MSP-direct discover). When set, the in-process command runs
        against the managed-company tenant via switched session params,
        mirroring the apply-side ``_active_params`` plumbing in
        :meth:`_apply_enterprise_plan_inner`.
        """
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            params = mc_params if mc_params is not None else self._get_keeper_params()
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                from keepercommander import api
                from keepercommander.commands.enterprise import (
                    EnterpriseInfoCommand,
                )

                from keeper_manifest.providers._commander.provider_helpers import (
                    _KeeperSessionExpiredError,
                )

                cmd = EnterpriseInfoCommand()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    # Hydrate ``params.enterprise`` once per call so the
                    # in-process command sees the same state Commander's
                    # subprocess `enterprise-info` would after its own
                    # sync. ``EnterpriseCommand.execute_args`` enforces
                    # this; we skip it by calling `.execute` directly.
                    api.query_enterprise(params)
                    query_stdout = buf_out.getvalue()
                    query_stderr = buf_err.getvalue()
                    if _is_retryable_keeper_session_text(query_stdout, query_stderr):
                        raise _KeeperSessionExpiredError(
                            f"session_token_expired during api.query_enterprise({command})"
                        )
                    enterprise_data = getattr(params, "enterprise", None)
                    if isinstance(enterprise_data, dict) and not enterprise_data and query_stderr:
                        raise _KeeperSessionExpiredError(
                            f"session_token_expired: api.query_enterprise({command}) left params.enterprise empty"
                        )
                    # argv[0] is the command name (``enterprise-info``); the
                    # parser only consumes flags + the optional positional
                    # ``pattern``. ``discover_enterprise`` never sends a
                    # positional, so a flat slice is safe - no ``--``
                    # separator gymnastics like ls/get need.
                    parsed = vars(cmd.get_parser().parse_args(args[1:]))
                    buf_out.seek(0)
                    buf_out.truncate(0)
                    try:
                        result = cmd.execute(params, **parsed)
                    except KeyError as key_exc:
                        cur_stderr = buf_err.getvalue()
                        cur_ent = getattr(params, "enterprise", None)
                        if (
                            _is_retryable_keeper_session_text(buf_out.getvalue(), cur_stderr)
                            or not isinstance(cur_ent, dict)
                            or not cur_ent
                            or str(key_exc).strip("'\"") == "enterprise_name"
                        ):
                            raise _KeeperSessionExpiredError(
                                f"session_token_expired: enterprise-info missing {key_exc}"
                            ) from key_exc
                        raise
                    _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=(
                    f"in-process keeper {command} failed: {type(exc).__name__}: "
                    f"{self._scrub_cmd_text(args, str(exc))}"
                ),
                context={
                    "stdout": self._scrub_cmd_text(args, stdout)[-_STDOUT_TAIL_BYTES:],
                    "stderr": self._scrub_cmd_text(args, stderr)[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _enqueue_sharing_cmd_if_queued(self, args: list[str]) -> str | None:
        queued_cmds = getattr(self, "_queued_cmds", None)
        if (
            queued_cmds is not None
            and not self._service_mode
            and not self._can_attempt_in_process_login()
        ):
            # Only queue compatible mutating operations that do not return output
            if args and args[0] in {"share-folder", "share-record", "rm"}:
                queued_cmds.append(args)
                return ""
        return None

    def _record_in_process_call(self, runner: Callable[[], str]) -> str:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _record_obs_metric,
        )

        with _defensive_phase_span("transport"):
            _record_obs_metric("commander_in_process_calls", 1, stage="transport", outcome="ok")
            out = runner()
            _record_obs_metric(
                "stdout_bytes", len(out.encode("utf-8")), stage="transport", outcome="ok"
            )
            return out

    def _in_process_read_sync_ttl(self) -> float:
        if pace_scope_active():
            return sharing_sync_coalesce_sec()
        return _IN_PROCESS_READ_SYNC_TTL_SECONDS

    def _is_in_process_vault_read_cmd(self, args: list[str]) -> bool:
        return (
            not self._service_mode
            and len(args) >= 2
            and args[0] in {"ls", "get"}
            and "--format" in args
            and args[args.index("--format") + 1 : args.index("--format") + 2] == ["json"]
            and self._can_attempt_in_process_login()
        )

    def _has_fresh_in_process_vault_cache(self, params: Any, *, ttl_seconds: float) -> bool:
        if params is None or ttl_seconds <= 0:
            return False
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _get_session_tracking,
        )

        ctx = self._context_identity_for_params(params)
        state = _get_session_tracking(params)
        now = time.monotonic()
        if state is not None:
            if state.vault_invalidated or state.active_vault_owner != ctx.cache_key:
                return False
            entry = state.readiness_by_context.get(ctx.cache_key)
            return bool(
                entry is not None
                and entry.is_vault_fresh(ctx, now_monotonic=now, ttl_seconds=ttl_seconds)
            )
        stub_entry = getattr(self, "_stub_vault_sync_entry", None)
        return bool(
            stub_entry is not None
            and stub_entry[0] is params
            and stub_entry[1] == ctx.cache_key
            and 0.0 <= (now - stub_entry[2]) < ttl_seconds
        )

    @staticmethod
    def _extract_local_get_target_uid(args: list[str]) -> str | None:
        positionals: list[str] = []
        idx = 1
        while idx < len(args):
            item = args[idx]
            if item == "-" + "-":
                positionals.extend(args[idx + 1 :])
                break
            if item == "--format" and idx + 1 < len(args):
                idx += 2
                continue
            if item == "--legacy":
                idx += 1
                continue
            if item.startswith("--"):
                return None
            positionals.append(item)
            idx += 1
        if len(positionals) != 1 or not positionals[0]:
            return None
        return positionals[0]

    def _is_warm_local_vault_read(self, args: list[str]) -> bool:
        if not self._is_in_process_vault_read_cmd(args):
            return False
        active_params = getattr(self, "_keeper_params", None)
        if active_params is None:
            active_params = getattr(self, "_last_in_process_params", None)
        if active_params is None:
            return False
        if not self._has_fresh_in_process_vault_cache(
            active_params, ttl_seconds=self._in_process_read_sync_ttl()
        ):
            return False
        if args[0] == "ls":
            return True
        if args[0] != "get":
            return False

        target_uid = self._extract_local_get_target_uid(args)
        if not target_uid:
            return False

        for non_record_attr in ("shared_folder_cache", "folder_cache", "team_cache"):
            cache_map = getattr(active_params, non_record_attr, None)
            if isinstance(cache_map, dict) and target_uid in cache_map:
                return False
        nested_shares = getattr(active_params, "nested_share_records", None)
        if nested_shares and target_uid in nested_shares:
            return False

        rec_cache = getattr(active_params, "record_cache", None)
        if not isinstance(rec_cache, dict) or target_uid not in rec_cache:
            return False
        cached_rec = rec_cache.get(target_uid)
        if not isinstance(cached_rec, dict):
            return False

        prebatched_uids = getattr(self, "_active_prebatched_share_uids", None) or ()
        shares_ready = ("shares" in cached_rec) or (target_uid in prebatched_uids)
        if not shares_ready:
            return False
        if getattr(active_params, "enterprise_ec_key", None) and "share_admins" not in cached_rec:
            return False

        if hasattr(active_params, "available_team_cache"):
            return getattr(active_params, "available_team_cache", None) is not None
        try:
            from keepercommander.commands.record import RecordGetUidCommand  # noqa: PLC0415

            return RecordGetUidCommand.__module__ != "keepercommander.commands.record"
        except Exception:  # noqa: BLE001
            return False

    def _invalidate_local_vault_read_cache(self) -> None:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _invalidate_sync_down_cache,
        )

        seen_ids: set[int] = set()
        for candidate in (
            getattr(self, "_keeper_params", None),
            getattr(self, "_last_in_process_params", None),
        ):
            if candidate is not None and id(candidate) not in seen_ids:
                seen_ids.add(id(candidate))
                _invalidate_sync_down_cache(candidate)
                if getattr(candidate, "_km_empty_team_cache_fallback", False):
                    try:
                        candidate.available_team_cache = None
                        candidate._km_empty_team_cache_fallback = False
                    except (AttributeError, TypeError):
                        pass
        self._stub_vault_sync_entry: tuple[Any, Any, float] | None = None
        self._vault_synced = False

    def _run_cmd(self, args: list[str]) -> str:
        queued = self._enqueue_sharing_cmd_if_queued(args)
        if queued is not None:
            self._invalidate_local_vault_read_cache()
            return queued

        is_readonly = _is_readonly_commander_cmd(args)
        if is_readonly and self._is_warm_local_vault_read(args):
            record_local_pace_skip()
        else:
            pace_before_commander_api()

        try:
            if self._service_mode:
                return self._run_service_mode_cmd(args)
            if args[:3] == ["pam", "config", "new"]:
                return self._record_in_process_call(
                    lambda: self._run_pam_config_new_in_process(args)
                )
            # `pam project import` / `pam project extend` can't run reliably under
            # `keeper --batch-mode` in subprocess: persistent-login works for
            # sibling commands like `pam gateway list`, but for these two the
            # Commander binary drops back to an interactive `Email:` prompt even
            # with a warmed config + KEEPER_PASSWORD set. Root cause: the bundled
            # macOS binary at /usr/local/bin/keeper is 17.1.14 (doesn't know
            # `pam project extend`) and `python3 -m keepercommander` 18.0.0 in
            # subprocess can't resume the session for this specific subcommand.
            # In-process invocation via the Commander Python API works cleanly
            # once we've done one api.login() with full TOTP, so we delegate.
            if (
                len(args) >= 3
                and args[0] == "pam"
                and args[1] == "project"
                and args[2] in {"import", "extend", "kcm-import", "kcm-cleanup"}
            ):
                return self._record_in_process_call(lambda: self._run_pam_project_in_process(args))
            if (
                len(args) >= 3
                and args[0] == "pam"
                and args[1] == "gateway"
                and args[2] in {"new", "edit", "remove"}
            ):
                return self._record_in_process_call(lambda: self._run_pam_gateway_in_process(args))
            if args[:3] == ["pam", "rotation", "edit"]:
                return self._record_in_process_call(
                    lambda: self._run_pam_rotation_edit_in_process(args)
                )
            if args[:3] == ["pam", "rotation", "list"]:
                return self._record_in_process_call(lambda: self._run_pam_list_in_process(args))
            if args[:3] == ["pam", "connection", "edit"]:
                return self._record_in_process_call(
                    lambda: self._run_pam_connection_edit_in_process(args)
                )
            if args[:3] == ["pam", "rbi", "edit"]:
                return self._record_in_process_call(lambda: self._run_pam_rbi_edit_in_process(args))
            if args in (
                ["pam", "gateway", "list", "--format", "json"],
                ["pam", "config", "list", "--format", "json"],
            ):
                return self._record_in_process_call(lambda: self._run_pam_list_in_process(args))
            # ``secrets-manager app list --format json`` is the KSM equivalent of
            # the PAM list calls above. Subprocess execution against
            # ``/usr/local/bin/keeper`` requires a fully-warmed Commander config
            # - on KSM-helper-driven sessions (KEEPER_MANIFEST_LOGIN_HELPER=ksm)
            # the subprocess child has no email/password and hits the
            # ``User(Email):`` prompt then EOFs at rc=1. The empty-state
            # bootstrap fix in ``_ksm_app_rows`` only swallows rc=1 with empty
            # stdout (genuinely empty inventory) - the prompt-then-EOF case
            # leaves the prompt in stdout and isn't masked. Route the call
            # in-process so it shares the apply-time auth context, just like
            # ``ls`` / ``get`` / ``pam {gateway,config} list`` already do.
            if args == ["secrets-manager", "app", "list", "--format", "json"]:
                return self._record_in_process_call(
                    lambda: self._run_secrets_manager_app_list_in_process(args)
                )
            # ``secrets-manager share add/remove/update`` - subprocess invocation
            # hits the same ``User(Email):`` prompt as ``app list`` on KSM-helper
            # sessions.  Route in-process so folder → KSM app shares land during
            # PAM apply without requiring a fully-warmed subprocess config.
            if (
                len(args) >= 3
                and args[0] == "secrets-manager"
                and args[1] == "share"
                and args[2] in ("add", "remove", "update")
                and self._can_attempt_in_process_login()
            ):
                return self._record_in_process_call(
                    lambda: self._run_secrets_manager_share_in_process(args)
                )
            # ``ls <FOLDER_UID> --format json`` / ``get <UID> --format json`` are
            # the read-side of every discover() round-trip. Subprocess execution
            # against ``/usr/local/bin/keeper`` uses ``~/.keeper/commander-config.json``
            # which can hold a stale device_token (e.g. on dev workstations) and
            # then fails to resync just-applied records on a post-apply re-plan
            # - even though the in-process Commander 18.0.0 session that ran
            # the apply itself is fresh. Route through the same in-process
            # session when login config is detectable so discover() shares the
            # apply-time auth context. Falls through to subprocess when no
            # in-process login is configured (plain installs).
            if (
                len(args) >= 2
                and args[0] == "ls"
                and "--format" in args
                and args[args.index("--format") + 1 : args.index("--format") + 2] == ["json"]
                and self._can_attempt_in_process_login()
            ):
                return self._record_in_process_call(lambda: self._run_ls_in_process(args))
            if (
                len(args) >= 2
                and args[0] == "get"
                and "--format" in args
                and args[args.index("--format") + 1 : args.index("--format") + 2] == ["json"]
                and self._can_attempt_in_process_login()
            ):
                return self._record_in_process_call(lambda: self._run_record_get_in_process(args))
            if (
                args
                and args[0] in _IN_PROCESS_VAULT_COMMANDS
                and self._can_attempt_in_process_login()
            ):
                return self._record_in_process_call(
                    lambda: self._run_vault_command_in_process(args)
                )

            # --batch-mode suppresses interactive prompts (password, 2FA,
            # confirmations). stdin=DEVNULL is belt-and-braces - if Commander ever
            # tries to read stdin despite --batch-mode we want EOF, not a hang.
            base = [self._bin, "--batch-mode"]
            if self._config:
                base += ["--config", self._config]
            env = self._subprocess_env()
            result = None
            for attempt in range(_COMMAND_RETRY_ATTEMPTS):
                try:
                    result = _bounded_subprocess_run(
                        base + args,
                        timeout=self._service_timeout,
                        env=env,
                    )
                except subprocess.TimeoutExpired:
                    raise CapabilityError(
                        reason=f"keeper {' '.join(_redact_argv(args))} timed out after {self._service_timeout}s",
                        next_action="inspect Commander session health and retry",
                    ) from None
                if result.returncode == 0 or attempt == 1:
                    break
                if not _is_retryable_keeper_session_text(result.stdout, result.stderr):
                    break
                from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                    _record_obs_metric,
                )

                _record_obs_metric("commander_retries", 1, stage="transport", outcome="retried")
            assert result is not None
            if result.returncode != 0:
                raise CapabilityError(
                    reason=f"keeper {' '.join(_redact_argv(args))} failed (rc={result.returncode})",
                    context={
                        "stdout": self._scrub_cmd_text(args, result.stdout)[-_STDOUT_TAIL_BYTES:],
                        "stderr": self._scrub_cmd_text(args, result.stderr)[-_STDERR_TAIL_BYTES:],
                    },
                    next_action="inspect the Commander output above and retry",
                )
            stderr = (result.stderr or "").strip()
            if self._is_silent_failure(args, stdout=result.stdout, stderr=stderr):
                raise CapabilityError(
                    reason=(
                        f"keeper {' '.join(_redact_argv(args))} silent-fail: "
                        f"{self._scrub_cmd_text(args, stderr)[:200]}"
                    ),
                    context={
                        "stdout": self._scrub_cmd_text(args, result.stdout)[-400:],
                        "stderr": self._scrub_cmd_text(args, result.stderr)[-400:],
                    },
                    next_action="inspect the Commander output above and retry",
                )
            return result.stdout
        finally:
            if not is_readonly:
                self._invalidate_local_vault_read_cache()

    def _run_batch_cmds(self, command_lines: list[list[str]]) -> str:
        """Execute multiple Keeper Commander commands inside a single subprocess.

        Saves process startup, authentication handshakes, and reduces rate limiting.
        """
        if not command_lines:
            return ""

        stdin_payload = _build_batch_stdin_payload(command_lines)
        flat_batch_args = [token for line in command_lines for token in line]

        base = [self._bin, "--batch-mode"]
        if self._config:
            base += ["--config", self._config]

        env = self._subprocess_env()

        result = None
        for attempt in range(_COMMAND_RETRY_ATTEMPTS):
            try:
                result = _bounded_subprocess_run(
                    base,
                    input_text=stdin_payload,
                    timeout=self._service_timeout * len(command_lines),
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                raise CapabilityError(
                    reason="keeper batch execution timed out",
                    next_action="inspect Commander session health and retry",
                ) from exc

            if result.returncode == 0 or attempt == 1:
                break
            if not _is_retryable_keeper_session_text(result.stdout, result.stderr):
                break

        assert result is not None
        if result.returncode != 0:
            raise CapabilityError(
                reason=f"keeper batch execution failed (rc={result.returncode})",
                context={
                    "stdout": self._scrub_cmd_text(flat_batch_args, result.stdout)[
                        -_STDOUT_TAIL_BYTES:
                    ],
                    "stderr": self._scrub_cmd_text(flat_batch_args, result.stderr)[
                        -_STDERR_TAIL_BYTES:
                    ],
                },
                next_action="inspect the Commander output above and retry",
            )
        if any(
            self._is_silent_failure(args, stdout="", stderr=result.stderr)
            or _in_process_share_command_failed(args, stderr=result.stderr)
            for args in command_lines
        ):
            raise CapabilityError(
                reason="keeper batch execution silent-fail",
                context={
                    "stdout": self._scrub_cmd_text(flat_batch_args, result.stdout)[-400:],
                    "stderr": self._scrub_cmd_text(flat_batch_args, result.stderr)[-400:],
                },
                next_action="inspect Commander output and re-plan before retrying",
            )
        return result.stdout

    @staticmethod
    def _is_silent_failure(args: list[str], *, stdout: str, stderr: str) -> bool:
        return _is_silent_failure(args, stdout=stdout, stderr=stderr)

    def _run_pam_config_new_in_process(self, args: list[str]) -> str:
        """Keep credential values and diagnostic echoes inside this process."""
        output = io.StringIO()
        errors = io.StringIO()
        # Commander uses root logging as well as print(). Capture both before
        # they reach application handlers (which may forward logs elsewhere).
        root_logger = logging.getLogger()
        previous_handlers = root_logger.handlers[:]
        log_output = io.StringIO()
        handler = logging.StreamHandler(log_output)
        error_records: list[logging.LogRecord] = []

        def capture_error(record: logging.LogRecord) -> bool:
            if record.levelno >= logging.ERROR:
                error_records.append(record)
            return True

        handler.addFilter(capture_error)
        root_logger.handlers = [handler]
        try:
            from keepercommander.commands.discoveryrotation import PAMConfigurationNewCommand

            def run_once() -> str:
                command = PAMConfigurationNewCommand()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    kwargs = vars(command.get_parser().parse_args(args[3:]))
                    result = command.execute(self._get_keeper_params(), **kwargs)
                _write_command_result(output, result)
                if errors.getvalue().strip() or error_records:
                    raise CapabilityError(
                        reason="pam config new reported a diagnostic; verify configuration before retrying",
                        context={
                            "stderr": redact_command_output(
                                args, errors.getvalue() + log_output.getvalue()
                            )[-400:]
                        },
                    )
                return redact_command_output(args, output.getvalue())

            return self._with_keeper_session_refresh(run_once)
        except (Exception, SystemExit) as exc:
            raise CapabilityError(
                reason=f"in-process pam config new failed: {redact_command_output(args, str(exc))}",
                context={
                    "stdout": redact_command_output(args, output.getvalue())[-400:],
                    "stderr": redact_command_output(
                        args, errors.getvalue() + log_output.getvalue()
                    )[-400:],
                },
                next_action="verify the cloud configuration and Commander permissions",
            ) from None
        finally:
            root_logger.handlers = previous_handlers

    def _run_vault_command_in_process(self, args: list[str]) -> str:
        """Run vault/folder/share commands through the authenticated Commander API."""
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            from keeper_manifest.providers._commander import (  # noqa: PLC0415
                transport_helpers as _th_mod,
            )

            params = self._get_keeper_params()
            factory = (
                _make_vault_command_instance
                if _make_vault_command_instance is not _ORIG_MAKE_VAULT_CMD
                else _th_mod._make_vault_command_instance
            )
            command = factory(args[0])
            parser = command.get_parser()
            _share_argv = _prepare_share_or_vault_argv(args)
            parsed = vars(parser.parse_args(_share_argv))
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                sync_down_coalesced(params, context=self._context_identity_for_params(params))
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    result = command.execute(params, **parsed)
                    _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            if self._in_process_share_command_failed(args, stderr=stderr):
                raise CapabilityError(
                    reason=(
                        f"in-process keeper {' '.join(_redact_argv(args))} "
                        "reported unresolved share target"
                    ),
                    context={
                        "stdout": self._scrub_cmd_text(args, stdout)[-_STDOUT_TAIL_BYTES:],
                        "stderr": self._scrub_cmd_text(args, stderr)[-_STDERR_TAIL_BYTES:],
                    },
                    next_action=(
                        "verify the grantee is an active Keeper user/contact and has accepted "
                        "any pending invitation, then re-run plan/apply"
                    ),
                )
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=(
                    f"in-process keeper {' '.join(_redact_argv(args))} failed: "
                    f"{type(exc).__name__}: {self._scrub_cmd_text(args, str(exc))}"
                ),
                context={
                    "stdout": self._scrub_cmd_text(args, stdout)[-_STDOUT_TAIL_BYTES:],
                    "stderr": self._scrub_cmd_text(args, stderr)[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect Commander output above and retry",
            ) from exc

    @staticmethod
    def _in_process_share_command_failed(args: list[str], *, stderr: str) -> bool:
        return _in_process_share_command_failed(args, stderr=stderr)

    @staticmethod
    def _share_command_action(args: list[str]) -> str | None:
        return _share_command_action(args)

    def _run_secrets_manager_share_in_process(self, args: list[str]) -> str:
        """Run ``secrets-manager share add/remove/update`` in-process.

        Subprocess invocation hits ``User(Email):`` prompt + EOF at rc=1 on
        KSM-helper-driven sessions where the subprocess child has no
        credentials.  Run via the cached ``KeeperParams`` so the call shares
        the apply-time auth context - exactly the same approach as
        ``_run_secrets_manager_app_list_in_process``.

        Supports:
          secrets-manager share add    --app <APP> --secret <UID> [--editable]
          secrets-manager share remove --app <APP> --secret <UID>
          secrets-manager share update --app <APP> --secret <UID> [--editable]
        """
        argv_str = " ".join(args)
        action, app_uid, secret_uid, is_editable = _parse_secrets_manager_share_argv(args)

        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            import logging

            from keepercommander import api
            from keepercommander.commands.ksm import KSMCommand

            params = self._get_keeper_params()
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            api.sync_down(params)
            try:
                # Suppress "already shared" ERROR logs from Commander internals.
                # logging.StreamHandler stores the original sys.stderr reference so
                # redirect_stderr alone won't capture them; disable at WARNING level
                # while the share call runs.
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    logging.disable(logging.ERROR)
                    try:
                        if action in ("add", "create"):
                            KSMCommand.add_app_share(params, [secret_uid], app_uid, is_editable)
                        elif action in ("update", "edit"):
                            KSMCommand.update_app_share(params, [secret_uid], app_uid, is_editable)
                        elif action in ("remove", "rem", "rm"):
                            KSMCommand.remove_share(params, app_uid, [secret_uid])
                    finally:
                        logging.disable(logging.NOTSET)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper {argv_str} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_secrets_manager_app_list_in_process(self, args: list[str]) -> str:
        """Run ``secrets-manager app list --format json`` in-process.

        Mirrors :meth:`_run_pam_list_in_process`: KSMCommand is invoked
        directly against the cached ``KeeperParams`` so the call shares the
        apply-time / KSM-helper auth context. Subprocess invocation
        otherwise hits ``User(Email):`` prompt + EOF at rc=1 when the
        operator is using the KSM login helper (no env email/password).
        """
        stdout = ""
        stderr = ""
        argv_str = " ".join(args)

        def run_once() -> str:
            nonlocal stdout, stderr
            from keepercommander import api
            from keepercommander.commands.ksm import KSMCommand

            params = self._get_keeper_params()
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            api.sync_down(params)
            result: Any = None
            try:
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    result = KSMCommand.print_all_apps_records(params, "json")
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
            # Empty-state bootstrap: when the MC has zero KSM apps, Commander
            # prints "No apps to list" via the table renderer and returns
            # ``None`` from print_all_apps_records. Mirror the
            # _load_json("") → [] convention so _ksm_app_rows() sees an empty
            # inventory rather than malformed JSON.
            if isinstance(result, str) and result.strip():
                return result
            return "[]"

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper {argv_str} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_list_in_process(self, args: list[str]) -> str:
        """Run PAM list commands in-process so they share refreshable auth."""
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            params = self._get_keeper_params()
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            result: Any = None
            try:
                from keepercommander import api

                api.sync_down(params)
                # PAMGatewayListCommand reads enterprise-managed gateway
                # records which are populated by query_enterprise, not just
                # sync_down. Without this call the gateway list returns empty
                # JSON even when gateways are present, causing reference-
                # existing lookups to fail with "gateway not found".
                try:
                    api.query_enterprise(params)
                except Exception:  # noqa: BLE001 - intentional broad catch: best-effort enterprise warmup
                    pass
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    if args[:3] == ["pam", "gateway", "list"]:
                        from keepercommander.commands.discoveryrotation import (
                            PAMGatewayListCommand,
                        )

                        result = PAMGatewayListCommand().execute(params, format="json")
                    elif args[:3] == ["pam", "config", "list"]:
                        from keepercommander.commands.discoveryrotation import (
                            PAMConfigurationListCommand,
                        )

                        result = PAMConfigurationListCommand().execute(params, format="json")
                    else:
                        from keepercommander.commands.discoveryrotation import (
                            PAMListRecordRotationCommand,
                        )

                        cmd = PAMListRecordRotationCommand()
                        parsed = vars(cmd.get_parser().parse_args(args[3:]))
                        result = cmd.execute(params, **parsed)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return result if isinstance(result, str) and result else stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper {' '.join(args)} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_gateway_in_process(self, args: list[str]) -> str:
        """Run ``pam gateway new/edit/remove`` via Commander's command classes."""
        subcmd = args[2]
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            from keepercommander import api

            params = self._get_keeper_params()
            command = _make_pam_gateway_command_instance(subcmd)
            parsed = vars(command.get_parser().parse_args(args[3:]))
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                api.sync_down(params)
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    result = command.execute(params, **parsed)
                    _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper pam gateway {subcmd} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_connection_edit_in_process(self, args: list[str]) -> str:
        """Run ``pam connection edit <FLAGS> <RESOURCE_UID>`` via Commander's
        PAMConnectionEditCommand in-process.

        ``pam connection edit`` is the counterpart to ``pam project extend``
        for post-extend connection-settings tweaks (protocol, port, recording,
        tunneling, …).  Like all other PAM write commands it cannot run as a
        subprocess because the macOS bundle is 17.x and the in-process session
        is not available to the subprocess child.
        """
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            from keepercommander import api
            from keepercommander.commands.tunnel_and_connections import PAMConnectionEditCommand

            params = self._get_keeper_params()
            cmd = PAMConnectionEditCommand()
            parsed = vars(cmd.get_parser().parse_args(args[3:]))
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                api.sync_down(params)
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    result = cmd.execute(params, **parsed)
                    _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper pam connection edit failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_rbi_edit_in_process(self, args: list[str]) -> str:
        """Run ``pam rbi edit <FLAGS> <RECORD_UID>`` in-process.

        Mirrors ``_run_pam_connection_edit_in_process``: subprocess invocation
        hits ``User(Email):`` because the macOS Commander bundle is 17.x.
        PAMRbiEditCommand lives in ``tunnel_and_connections``.
        """
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            from keepercommander import api
            from keepercommander.commands.tunnel_and_connections import PAMRbiEditCommand

            params = self._get_keeper_params()
            cmd = PAMRbiEditCommand()
            parsed = vars(cmd.get_parser().parse_args(args[3:]))
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                api.sync_down(params)
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    result = cmd.execute(params, **parsed)
                    _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper pam rbi edit failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_project_in_process(self, args: list[str]) -> str:
        """Run ``pam project`` apply and KCM helper verbs in-process."""
        subcmd = args[2]
        parsed = _parse_pam_project_args(args[3:]) if subcmd in {"import", "extend"} else None

        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            params = self._get_keeper_params()
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    if subcmd == "import":
                        from keepercommander.commands.pam_import.edit import (
                            PAMProjectImportCommand,
                        )

                        assert parsed is not None
                        cmd = PAMProjectImportCommand()
                        cmd.execute(
                            params,
                            project_name=parsed.get("name"),
                            file_name=parsed.get("file"),
                            dry_run=parsed.get("dry_run", False),
                        )
                    elif subcmd == "extend":
                        from keepercommander.commands.pam_import.extend import (
                            PAMProjectExtendCommand,
                        )

                        assert parsed is not None
                        cmd = PAMProjectExtendCommand()
                        extend_kwargs: dict[str, Any] = {
                            "config": parsed.get("config"),
                            "file_name": parsed.get("file"),
                            "dry_run": parsed.get("dry_run", False),
                        }
                        if parsed.get("resources_folder"):
                            extend_kwargs["resources_folder"] = parsed["resources_folder"]
                        if parsed.get("users_folder"):
                            extend_kwargs["users_folder"] = parsed["users_folder"]
                        cmd.execute(params, **extend_kwargs)
                    else:
                        from keeper_manifest.providers.commander_version import (
                            supports_pam_project_kcm_commands,
                        )

                        if not supports_pam_project_kcm_commands():
                            raise CapabilityError(
                                reason=(
                                    "PAM project KCM helpers are unavailable: keepercommander "
                                    "is missing kcm-import/kcm-cleanup support (requires 18.0.9+)"
                                ),
                                next_action="upgrade with pip install -U 'keepercommander>=18.0.9,<19'",
                            )
                        if subcmd == "kcm-import":
                            from keepercommander.commands.pam_import.kcm_import import (
                                PAMProjectKCMImportCommand,
                            )

                            cmd = PAMProjectKCMImportCommand()
                        else:
                            from keepercommander.commands.pam_import.kcm_import import (
                                PAMProjectKCMCleanupCommand,
                            )

                            cmd = PAMProjectKCMCleanupCommand()
                        parsed_kcm = vars(cmd.get_parser().parse_args(args[3:]))
                        cmd.execute(params, **parsed_kcm)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper pam project {subcmd} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_rotation_edit_in_process(self, args: list[str]) -> str:
        """Run ``pam rotation edit`` against the cached Commander session."""

        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            params = self._get_keeper_params()
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                from keepercommander import api
                from keepercommander.commands.discoveryrotation import (
                    PAMCreateRecordRotationCommand,
                )

                cmd = PAMCreateRecordRotationCommand()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    parsed = vars(cmd.get_parser().parse_args(args[3:]))
                    api.sync_down(params)
                    cmd.execute(params, **parsed)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        backoff_sec = 5
        max_attempts = 3

        try:
            attempt = 0
            last_out = ""
            while attempt < max_attempts:
                attempt += 1
                last_out = self._with_keeper_session_refresh(run_once)
                if not self._stderr_shows_rotation_set_record_rotation_http_500(stderr):
                    return last_out
                if attempt < max_attempts:
                    time.sleep(backoff_sec)
            raise CapabilityError(
                reason=(
                    "keeper pam rotation edit surfaced repeated Commander warnings "
                    '`Set rotation error "500"` from Keeper router `/api/user/set_record_rotation` '
                    f"after {max_attempts} attempts - upstream regression likely (client protobuf unchanged vs v17)."
                ),
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                    "attempts": max_attempts,
                },
                next_action=(
                    "escalate to Keeper router/backend with persisted protobuf from "
                    "`$KEEPER_ROTATION_DEBUG_PATH` (default `/tmp/g8-rotation-last.pb`)"
                ),
            )
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper pam rotation edit failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    @staticmethod
    def _stderr_shows_rotation_set_record_rotation_http_500(stderr: str) -> bool:
        """Match Commander`s `pam rotation edit` KeeperApiError surfacing used as WARNING text."""
        return _stderr_shows_rotation_set_record_rotation_http_500(stderr)

    def _ensure_in_process_vault_read_synced(self, params: Any) -> bool:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _coalesced_sync_down,
            _get_session_tracking,
            _is_live_commander_params,
            _record_obs_metric,
        )

        ttl = self._in_process_read_sync_ttl()
        if _is_live_commander_params(params):
            if ttl <= 0:
                return self._ensure_vault_synced(params, force=True)
            return self._ensure_vault_synced(params, ttl_seconds=ttl)

        ctx = self._context_identity_for_params(params)
        state = _get_session_tracking(params)
        if state is not None:
            synced = _coalesced_sync_down(
                params,
                force=(ttl <= 0),
                ttl_seconds=max(0.0, ttl),
                context=ctx,
            )
            if synced:
                self._vault_synced = True
            return synced

        if ttl > 0 and self._has_fresh_in_process_vault_cache(params, ttl_seconds=ttl):
            _record_obs_metric("sync_down_coalesced", 1, stage="sync_down", outcome="coalesced")
            _record_obs_metric("cache_hits", 1, stage="sync_down", outcome="cache_hit")
            return False

        self._stub_vault_sync_entry = None
        from keepercommander import api  # noqa: PLC0415

        if hasattr(api, "sync_down"):
            api.sync_down(params)
        self._stub_vault_sync_entry = (params, ctx.cache_key, time.monotonic())
        self._vault_synced = True
        _record_obs_metric("sync_down_executed", 1, stage="sync_down", outcome="ok")
        _record_obs_metric("cache_misses", 1, stage="sync_down", outcome="cache_miss")
        return True

    def _run_ls_in_process(self, args: list[str]) -> str:
        """Run ``ls <pattern> --format json`` in-process so discover() shares apply auth.

        Mirrors :meth:`_run_pam_rotation_edit_in_process`: parse argv via the
        Commander command's own argparse, sync_down once, capture stdout.
        Output shape is identical to subprocess ``keeper ls --format json``
        because the same command class produces it.
        """
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            params = self._get_keeper_params()
            self._last_in_process_params = params
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                from keepercommander.commands.folder import (
                    FolderListCommand,
                )

                cmd = FolderListCommand()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    _ls_argv = _build_ls_in_process_argv(args)
                    parsed = vars(cmd.get_parser().parse_args(_ls_argv))
                    self._ensure_in_process_vault_read_synced(params)
                    buf_out.seek(0)
                    buf_out.truncate(0)
                    result = cmd.execute(params, **parsed)
                    _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper ls failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_record_get_in_process(self, args: list[str]) -> str:
        """Run ``get <uid> --format json`` in-process; same auth context as apply."""
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            params = self._get_keeper_params()
            self._last_in_process_params = params
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                from keepercommander import api
                from keepercommander.commands.record import (
                    RecordGetUidCommand,
                )

                cmd = RecordGetUidCommand()
                _get_argv = _build_record_get_in_process_argv(args)
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    parsed = vars(cmd.get_parser().parse_args(_get_argv))
                    self._ensure_in_process_vault_read_synced(params)
                    buf_out.seek(0)
                    buf_out.truncate(0)
                    target_uid = str(parsed.get("uid") or "")
                    rec_cache = getattr(params, "record_cache", None)
                    cached_rec = rec_cache.get(target_uid) if isinstance(rec_cache, dict) else None
                    prebatched_uids = getattr(self, "_active_prebatched_share_uids", ())
                    shares_ready = (isinstance(cached_rec, dict) and "shares" in cached_rec) or (
                        bool(target_uid) and target_uid in prebatched_uids
                    )
                    orig_get_shares = getattr(api, "get_record_shares", None)
                    teams_unhydrated = (
                        hasattr(params, "available_team_cache")
                        and getattr(params, "available_team_cache", None) is None
                    )
                    if shares_ready and callable(orig_get_shares):

                        def _skip_hydrated_single_share(
                            call_params: Any,
                            record_uids: Any,
                            *s_args: Any,
                            **s_kwargs: Any,
                        ) -> Any:
                            uid_items = list(record_uids)
                            if call_params is params and uid_items == [target_uid]:
                                return None
                            return orig_get_shares(call_params, uid_items, *s_args, **s_kwargs)

                        api.get_record_shares = _skip_hydrated_single_share
                        try:
                            result = cmd.execute(params, **parsed)
                        finally:
                            api.get_record_shares = orig_get_shares
                    elif teams_unhydrated and callable(orig_get_shares):

                        def _paced_single_share(
                            call_params: Any,
                            record_uids: Any,
                            *s_args: Any,
                            **s_kwargs: Any,
                        ) -> Any:
                            pace_before_commander_api()
                            return orig_get_shares(
                                call_params, list(record_uids), *s_args, **s_kwargs
                            )

                        api.get_record_shares = _paced_single_share
                        try:
                            result = cmd.execute(params, **parsed)
                        finally:
                            api.get_record_shares = orig_get_shares
                    else:
                        result = cmd.execute(params, **parsed)
                    if teams_unhydrated and getattr(params, "available_team_cache", None) is None:
                        try:
                            params.available_team_cache = []
                            params._km_empty_team_cache_fallback = True
                        except (AttributeError, TypeError):
                            pass
                    _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        try:
            return self._with_keeper_session_refresh(run_once)
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper get failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _can_attempt_in_process_login(self) -> bool:
        """True when in-process Commander login is plausibly available.

        Checked before routing read-side commands (``ls``/``get``) through
        the in-process path. When False the dispatcher falls through to
        subprocess so plain installs (no helper, no env creds) keep working.
        """
        if getattr(self, "_keeper_params", None) is not None:
            return True
        if getattr(self, "_keeper_login_attempted", False):
            return False
        if os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER"):
            return True
        env_creds = ("KEEPER_EMAIL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET")
        if all(os.environ.get(v) for v in env_creds):
            return True

        # Check if we have a valid pre-authorized config json available
        from keeper_manifest.auth._config_probe import discover_commander_config

        _config_path, config_dict = discover_commander_config(
            self._config or os.environ.get("KEEPER_CONFIG")
        )

        if (
            isinstance(config_dict, dict)
            and config_dict.get("user")
            and (
                config_dict.get("session_token")
                or (config_dict.get("device_token") and config_dict.get("private_key"))
            )
        ):
            return True
        return False

    def _with_keeper_session_refresh(self, operation: Callable[[], Any]) -> Any:
        """Run an in-process Commander operation, re-login once on session expiry."""
        try:
            return operation()
        except Exception as exc:
            if not _is_retryable_keeper_session_error(exc):
                raise
            from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
                _record_obs_metric,
            )

            _record_obs_metric("commander_retries", 1, stage="transport", outcome="retried")
            self._invalidate_keeper_params()
        return operation()

    def _context_identity_for_params(
        self,
        params: Any = None,
        *,
        target_mc: str | None = None,
    ) -> Any:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _build_context_identity_for_params,
            _get_session_tracking,
        )

        active = (
            (
                getattr(self, "_keeper_params", None)
                or getattr(self, "_last_in_process_params", None)
            )
            if params is None
            else params
        )
        folder_uid = str(
            getattr(self, "_folder_uid", None)
            or getattr(self, "last_resolved_folder_uid", None)
            or ""
        )
        provider_id = f"commander:{id(self)}"
        gen = int(getattr(self, "_session_generation", 0))
        state = _get_session_tracking(active)
        return _build_context_identity_for_params(
            active,
            provider_id=provider_id,
            folder_uid=folder_uid,
            target_mc=target_mc,
            provider_generation=gen,
            state=state,
        )

    def _invalidate_keeper_params(self) -> None:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _invalidate_enterprise_session_cache,
            _invalidate_sync_down_cache,
        )

        seen_ids: set[int] = set()
        for candidate in (
            getattr(self, "_keeper_params", None),
            getattr(self, "_last_in_process_params", None),
        ):
            if candidate is not None and id(candidate) not in seen_ids:
                seen_ids.add(id(candidate))
                _invalidate_sync_down_cache(candidate)
                if getattr(candidate, "_km_empty_team_cache_fallback", False):
                    try:
                        candidate.available_team_cache = None
                        candidate._km_empty_team_cache_fallback = False
                    except (AttributeError, TypeError):
                        pass
                _invalidate_enterprise_session_cache(candidate)
        self._session_generation = int(getattr(self, "_session_generation", 0)) + 1
        self._keeper_params = None
        self._last_in_process_params = None
        self._stub_vault_sync_entry = None
        self._keeper_login_attempted = False
        self._vault_synced = False
        self._enterprise_queried = False

    def _ensure_vault_synced(
        self,
        params: Any = None,
        *,
        force: bool = False,
        ttl_seconds: float | None = None,
    ) -> bool:
        """Idempotently hydrate Vault caches on a live Commander session."""
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_vault_session_synced,
        )

        target = self._get_keeper_params() if params is None else params
        ctx = self._context_identity_for_params(target)
        synced = _ensure_vault_session_synced(
            target, force=force, ttl_seconds=ttl_seconds, context=ctx
        )
        if synced:
            self._vault_synced = True
        return synced

    def _ensure_enterprise_queried(
        self,
        params: Any = None,
        *,
        force: bool = False,
        ttl_seconds: float | None = None,
    ) -> bool:
        """Idempotently hydrate enterprise state on a live Commander session."""
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _ensure_enterprise_session_queried,
        )

        target = self._get_keeper_params() if params is None else params
        ctx = self._context_identity_for_params(target)
        queried = _ensure_enterprise_session_queried(
            target, force=force, ttl_seconds=ttl_seconds, context=ctx
        )
        if queried:
            self._enterprise_queried = True
        return queried

    def _get_keeper_params(self) -> Any:
        if self._keeper_params is not None:
            return self._keeper_params
        if self._keeper_login_attempted:
            raise CapabilityError(
                reason="in-process Commander login previously failed; cannot retry without a new provider",
                next_action="re-run with a valid admin config + KSM credentials available",
            )
        self._keeper_login_attempted = True

        # Resolution order:
        # 1. Setting KEEPER_MANIFEST_LOGIN_HELPER=ksm triggers the in-tree KSM
        #    helper, which reads KEEPER_MANIFEST_KSM_CREDS_RECORD_UID and pulls
        #    login/password/oneTimeCode from that KSM record.
        # 2. If KEEPER_MANIFEST_LOGIN_HELPER points at a Python file, use it
        #    (custom flows - HSM-backed TOTP, device-approval queue).
        # 3. Otherwise fall back to the in-tree EnvLoginHelper reading
        #    KEEPER_EMAIL / KEEPER_PASSWORD / KEEPER_TOTP_SECRET.
        # The KEEPER_MANIFEST_LOGIN_HELPER path is validated but the env-var
        # fallback kicks in only when the var is unset - an operator
        # pointing at a missing file gets a loud error (the point of
        # setting the var is to say "do not use the default").
        from keeper_manifest.auth import (
            EnvLoginHelper,
            KsmLoginHelper,
            LoginHelper,
            load_helper_from_path,
        )

        helper_path = os.environ.get("KEEPER_MANIFEST_LOGIN_HELPER")
        helper: LoginHelper

        # Temporarily override KEEPER_CONFIG if the provider is initialized with self._config
        old_keeper_config = os.environ.get("KEEPER_CONFIG")
        if self._config:
            os.environ["KEEPER_CONFIG"] = self._config

        try:
            if helper_path == "ksm":
                helper = KsmLoginHelper()
            elif helper_path:
                helper = load_helper_from_path(helper_path)
            else:
                helper = EnvLoginHelper()
            creds = helper.load_keeper_creds()
            email = creds["email"] if isinstance(creds, dict) else creds[0]
            password = creds["password"] if isinstance(creds, dict) else creds[1]
            totp_secret = creds["totp_secret"] if isinstance(creds, dict) else creds[2]
            extra = {
                k: v
                for k, v in (creds.items() if isinstance(creds, dict) else [])
                if k not in {"email", "password", "totp_secret"}
            }
            params = helper.keeper_login(email, password, totp_secret, **extra)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process Commander login failed: {type(exc).__name__}: {exc}",
                next_action=(
                    "verify credentials are reachable; see docs/LOGIN.md for the "
                    "helper contract + a 30-line skeleton"
                ),
            ) from exc
        finally:
            if self._config:
                if old_keeper_config is None:
                    os.environ.pop("KEEPER_CONFIG", None)
                else:
                    os.environ["KEEPER_CONFIG"] = old_keeper_config

        # BUG-37 guard: verify the authenticated identity matches the requested
        # credentials.  Commander device tokens are bound to a specific user; if
        # the token in the config belongs to a *different* account the login
        # succeeds but silently operates under the wrong identity - a hard-to-
        # diagnose privilege mismatch.  Raise early rather than letting silent
        # permission errors propagate.
        actual_user: str | None = getattr(params, "user", None)
        if actual_user and actual_user.lower() != email.lower():
            raise CapabilityError(
                reason=(
                    f"Commander authenticated as {actual_user!r} but credentials "
                    f"specified {email!r} - the device token in the Commander config "
                    "may be bound to a different account."
                ),
                next_action=(
                    "remove the stale device token: delete the Commander config file "
                    f"(or just the 'device_token'/'clone_code' keys) for {email!r} "
                    "and re-run so Commander performs a fresh device registration"
                ),
            )

        self._keeper_params = params
        return params


__all__ = [
    "_COMMAND_OUTPUT_MAX_BYTES",
    "_COMMAND_RETRY_ATTEMPTS",
    "_ENTERPRISE_INFO_TIMEOUT_SECONDS",
    "_IN_PROCESS_SHARE_FAILURE_MARKERS",
    "_IN_PROCESS_VAULT_COMMANDS",
    "_KEEPER_UID_LEN",
    "_MAX_SUBPROCESS_OUTPUT_BYTES",
    "_SILENT_FAIL_COMMANDS",
    "_SILENT_FAIL_MARKERS",
    "_STDERR_TAIL_BYTES",
    "_STDOUT_TAIL_BYTES",
    "_TransportMixin",
    "_bounded_subprocess_run",
    "_build_batch_stdin_payload",
    "_build_ls_in_process_argv",
    "_build_record_get_in_process_argv",
    "_format_batch_command_line",
    "_in_process_share_command_failed",
    "_is_silent_failure",
    "_make_legacy_command_instance",
    "_make_pam_gateway_command_instance",
    "_make_vault_command_instance",
    "_parse_secrets_manager_share_argv",
    "_prepare_share_or_vault_argv",
    "_share_command_action",
    "_split_flags_and_positionals",
    "_stderr_shows_rotation_set_record_rotation_http_500",
    "_validate_and_escape_batch_arg",
    "_write_command_result",
]
