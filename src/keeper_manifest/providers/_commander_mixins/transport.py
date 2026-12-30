"""Mixin - transport resource family of _TransportMixin.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import logging
import os
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from keeper_manifest.core.boundaries import exec as km_exec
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
from keeper_manifest.providers._commander_mixins._transport_exec import (
    _TransportExecMixin,
)
from keeper_manifest.providers._commander_pace import (
    pace_before_commander_api,
    pace_scope_active,
    record_local_pace_skip,
    sharing_sync_coalesce_sec,
)
from keeper_manifest.providers._gateway.read_cache import ReadSnapshotCache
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
    """Run Commander with file-backed output through core.boundaries.exec."""
    return _helper_bounded_subprocess_run(
        args,
        input_text=input_text,
        timeout=timeout,
        timeout_seconds=timeout_seconds,
        env=env,
        run_fn=run_fn,
        run_callable=run_callable,
        max_output_bytes=_COMMAND_OUTPUT_MAX_BYTES,
    )


class _TransportMixin(_TransportExecMixin):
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
        _tokenless_refresh_attempted: bool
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
        try:
            km_exec.validate_commander_subcommand_argv(args)
        except ValueError as exc:
            raise CapabilityError(
                reason=f"refused unsafe Commander enterprise-info argv: {exc}",
                next_action="pass a valid enterprise-info subcommand without top-level flag overrides",
            ) from exc
        if mc_params is not None or self._can_attempt_in_process_login():
            return self._run_enterprise_info_in_process(args, command=command, mc_params=mc_params)
        if not self._bin_path:
            raise CapabilityError(
                reason=f"keeper CLI not found or refused on PATH (looked up '{self._bin}')",
                next_action="install Keeper Commander in a trusted directory or set KEEPER_BIN",
            )
        base = [self._bin_path]
        if self._config:
            base += ["--config", self._config]
        cmd = km_exec.build_safe_commander_argv(base, args)
        env = self._subprocess_env()
        try:
            result = _bounded_subprocess_run(
                cmd,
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
                from keeper_manifest.providers._commander_facade import (
                    commander_attr,
                    keeper_api_module,
                )

                api = keeper_api_module()
                EnterpriseInfoCommand = commander_attr(
                    "keepercommander.commands.enterprise", "EnterpriseInfoCommand"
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
            from keeper_manifest.providers._commander_facade import commander_attr  # noqa: PLC0415

            RecordGetUidCommand = commander_attr(
                "keepercommander.commands.record", "RecordGetUidCommand"
            )

            return RecordGetUidCommand.__module__ != "keepercommander.commands.record"
        except (CapabilityError, ImportError, AttributeError):
            return False

    def _get_read_cache(self) -> ReadSnapshotCache:
        cache = getattr(self, "_read_cache", None)
        if not isinstance(cache, ReadSnapshotCache):
            cache = ReadSnapshotCache()
            self._read_cache = cache
        return cache

    def _read_cache_scope(self) -> str:
        params = getattr(self, "_keeper_params", None)
        if params is None:
            params = getattr(self, "_last_in_process_params", None)
        tenant_id = str(
            getattr(params, "enterprise_id", None) or getattr(params, "user", None) or ""
        ).strip()
        mc_id = str(getattr(params, "mc_enterprise_id", None) or "").strip()
        if not mc_id and params is not None:
            msp_mod = sys.modules.get("keepercommander.commands.msp")
            cur_mc = getattr(msp_mod, "current_mc_id", None) if msp_mod is not None else None
            mc_dict = getattr(msp_mod, "mc_params_dict", None) if msp_mod is not None else None
            if cur_mc is not None and isinstance(mc_dict, dict) and mc_dict.get(cur_mc) is params:
                mc_id = str(cur_mc).strip()
        token_raw = getattr(params, "session_token", None)
        token_digest = ""  # nosec B105 -- empty default before optional SHA-256 digest
        if isinstance(token_raw, str) and token_raw.strip():
            token_digest = hashlib.sha256(token_raw.strip().encode("utf-8")).hexdigest()[:16]
        elif isinstance(token_raw, (bytes, bytearray, memoryview)) and bytes(token_raw).strip():
            token_digest = hashlib.sha256(bytes(token_raw).strip()).hexdigest()[:16]
        config = str(getattr(self, "_config", None) or "").strip()
        folder = str(getattr(self, "_folder_uid", None) or "").strip()
        gen = int(getattr(self, "_session_generation", 0))
        return f"cfg={config}|f={folder}|t={tenant_id}|mc={mc_id}|tok={token_digest}|g={gen}"

    def _run_cached_readonly_cmd(
        self,
        args: list[str],
        *,
        namespace: str = "cli",
        bypass_cache: bool = False,
    ) -> str:
        """Run a read-only Commander command via the per-run ``ReadSnapshotCache``."""
        if not _is_readonly_commander_cmd(args):
            return self._run_cmd(args)
        cache = self._get_read_cache()
        scope = self._read_cache_scope()
        key = "\x1f".join(args)
        return cache.get_or_load(
            scope,
            key,
            lambda: self._run_cmd(args),
            namespace=namespace,
            bypass_cache=bypass_cache,
        )

    def _invalidate_local_vault_read_cache(self) -> None:
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _invalidate_sync_down_cache,
        )

        self._get_read_cache().invalidate_all()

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
        try:
            km_exec.validate_commander_subcommand_argv(args)
        except ValueError as exc:
            raise CapabilityError(
                reason=f"refused unsafe Commander subprocess argv: {exc}",
                next_action="pass a valid Commander subcommand without top-level flag overrides",
            ) from exc
        queued = self._enqueue_sharing_cmd_if_queued(args)
        if queued is not None:
            self._invalidate_local_vault_read_cache()
            return queued

        is_readonly = _is_readonly_commander_cmd(args)
        is_snapshot_info = bool(args) and args[0] in ("enterprise-info", "msp-info")
        if is_readonly and self._is_warm_local_vault_read(args):
            record_local_pace_skip()
        elif not is_snapshot_info:
            pace_before_commander_api()

        def _execute_uncached() -> str:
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
                and args[2] in {"import", "extend", "update", "kcm-import", "kcm-cleanup"}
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
            # A child process logs in again for every application. That trips the login
            # rate limit on tenants with more than a few of them.
            if (
                args[:3]
                in (["secrets-manager", "app", "get"], ["secrets-manager", "client", "list"])
                and args[-2:] == ["--format", "json"]
                and self._can_attempt_in_process_login()
            ):
                return self._record_in_process_call(
                    lambda: self._with_keeper_session_refresh(
                        lambda: cast(Any, self)._run_ksm_mc_command(args, self._get_keeper_params())
                    )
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
            if not self._bin_path:
                raise CapabilityError(
                    reason=f"keeper CLI not found or refused on PATH (looked up '{self._bin}')",
                    next_action="install Keeper Commander in a trusted directory or set KEEPER_BIN",
                )
            base = [self._bin_path, "--batch-mode"]
            if self._config:
                base += ["--config", self._config]
            try:
                cmd = km_exec.build_safe_commander_argv(base, args)
            except ValueError as exc:
                raise CapabilityError(
                    reason=f"refused unsafe Commander subprocess argv: {exc}",
                    next_action="pass a valid Commander subcommand without top-level flag overrides",
                ) from exc
            env = self._subprocess_env()
            result = None
            for attempt in range(_COMMAND_RETRY_ATTEMPTS):
                try:
                    result = _bounded_subprocess_run(
                        cmd,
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

        if is_snapshot_info:

            def _load_snapshot() -> str:
                pace_before_commander_api()
                return _execute_uncached()

            return self._get_read_cache().get_or_load(
                self._read_cache_scope(),
                "\x1f".join(args),
                _load_snapshot,
                namespace="tenant_snapshot",
            )
        try:
            return _execute_uncached()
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

        if not self._bin_path:
            raise CapabilityError(
                reason=f"keeper CLI not found or refused on PATH (looked up '{self._bin}')",
                next_action="install Keeper Commander in a trusted directory or set KEEPER_BIN",
            )
        base = [self._bin_path, "--batch-mode"]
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
        from keeper_manifest.auth._config_probe import (  # noqa: PLC0415
            discover_commander_config,
            has_saved_login,
            resolve_commander_config_env,
        )

        _config_path, config_dict = discover_commander_config(
            resolve_commander_config_env(self._config)
        )

        return has_saved_login(config_dict)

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
            session = getattr(self, "_apply_run_session", None)
            if (
                session is not None
                and callable(getattr(session, "_runtime_resolver", None))
                and session.runtime_context is not None
            ):
                old_runtime = session.runtime_context
                self._get_keeper_params()
                session._assert_identity()
                new_runtime = session._runtime_resolver()
                session.runtime_context = new_runtime
                journal_ctxs = getattr(getattr(session, "journal", None), "_runtime_contexts", None)
                if isinstance(journal_ctxs, dict):
                    for op_id, recorded in list(journal_ctxs.items()):
                        if recorded == old_runtime:
                            journal_ctxs[op_id] = new_runtime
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
        try:
            from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
                import_commander_module,
            )

            _msp_mod = import_commander_module("keepercommander.commands.msp")

            mc_params_dict = getattr(_msp_mod, "mc_params_dict", None)
            if isinstance(mc_params_dict, dict):
                mc_params_dict.clear()
            setattr(_msp_mod, "current_mc_id", None)
        except ImportError:
            pass
        pam_config_cache = getattr(self, "_pam_config_rows_cache", None)
        if isinstance(pam_config_cache, dict):
            pam_config_cache.clear()
        self._pam_config_rows_cache: dict[str, list[dict[str, str]]] = {}
        self._get_read_cache().invalidate_all()
        self._keeper_params = None
        self._last_in_process_params = None
        self._stub_vault_sync_entry = None
        self._keeper_login_attempted = False
        self._tokenless_refresh_attempted = False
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

    def _refresh_tokenless_keeper_params(self) -> Any:
        """Re-authenticate once when cached ``_keeper_params`` lacks a session token."""
        from keeper_manifest.providers._commander_mixins._shared import (  # noqa: PLC0415
            _resolve_active_target_mc,
        )

        cached = self._keeper_params
        session_token = getattr(cached, "session_token", None) if cached is not None else None
        if isinstance(session_token, str) and session_token.strip():
            return cached
        if cached is None:
            return self._get_keeper_params()
        if getattr(self, "_tokenless_refresh_attempted", False):
            raise CapabilityError(
                reason=(
                    "remote browser DAG enrichment requires a non-empty Keeper session token "
                    "(re-authentication was already attempted)"
                ),
                next_action=("re-run with valid Commander credentials and login helper configured"),
            )
        previous_user = getattr(cached, "user", None)
        previous_tenant_id = getattr(cached, "enterprise_id", None)
        if previous_tenant_id is None:
            previous_tenant_id = getattr(cached, "tenant_id", None)
        previous_target_mc = _resolve_active_target_mc(cached)
        msp_mod = sys.modules.get("keepercommander.commands.msp")
        previous_global_mc_id = (
            getattr(msp_mod, "current_mc_id", None) if msp_mod is not None else None
        )
        self._invalidate_keeper_params()
        self._tokenless_refresh_attempted = True
        refreshed = self._get_keeper_params()

        def _reject_mismatched_refresh(reason: str, next_action: str) -> None:
            self._invalidate_keeper_params()
            self._keeper_login_attempted = True
            self._tokenless_refresh_attempted = True
            raise CapabilityError(reason=reason, next_action=next_action)

        post_msp_mod = sys.modules.get("keepercommander.commands.msp")
        actual_global_mc_id = (
            getattr(post_msp_mod, "current_mc_id", None) if post_msp_mod is not None else None
        )
        actual_target_mc = _resolve_active_target_mc(refreshed)
        if actual_target_mc != previous_target_mc or actual_global_mc_id != previous_global_mc_id:
            _reject_mismatched_refresh(
                (
                    "Commander re-authentication could not preserve active managed-company "
                    "context while refreshing a tokenless session"
                ),
                (
                    "authenticate inside the target managed-company context before "
                    "discovering pamRemoteBrowser records"
                ),
            )
        actual_tenant_id = getattr(refreshed, "enterprise_id", None)
        if actual_tenant_id is None:
            actual_tenant_id = getattr(refreshed, "tenant_id", None)
        if previous_tenant_id is not None and actual_tenant_id != previous_tenant_id:
            _reject_mismatched_refresh(
                (
                    f"Commander re-authentication switched tenant from "
                    f"{previous_tenant_id!r} to {actual_tenant_id!r} while refreshing "
                    "a tokenless session"
                ),
                "align login helper credentials and target tenant with the active Commander session",
            )
        actual_user = getattr(refreshed, "user", None)
        if isinstance(previous_user, str) and previous_user.strip():
            if (
                not isinstance(actual_user, str)
                or not actual_user.strip()
                or actual_user.strip().lower() != previous_user.strip().lower()
            ):
                _reject_mismatched_refresh(
                    (
                        f"Commander re-authentication switched identity from {previous_user!r} "
                        f"to {actual_user!r} while refreshing a tokenless session"
                    ),
                    "align login helper credentials with the active Commander identity",
                )
        refreshed_token = getattr(refreshed, "session_token", None)
        if not isinstance(refreshed_token, str) or not refreshed_token.strip():
            _reject_mismatched_refresh(
                (
                    "remote browser DAG enrichment requires a non-empty Keeper session token "
                    "after re-authentication"
                ),
                "authenticate the Commander session before discovering pamRemoteBrowser records",
            )
        return refreshed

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

        # Reject conflicting explicit env credentials when a login helper is selected
        # so an ambient helper or env var cannot silently switch execution identity.
        if helper_path:
            conflicting_env_creds = [
                var
                for var in ("KEEPER_EMAIL", "KEEPER_PASSWORD", "KEEPER_TOTP_SECRET")
                if os.environ.get(var, "").strip()
            ]
            if conflicting_env_creds:
                raise CapabilityError(
                    reason=(
                        f"KEEPER_MANIFEST_LOGIN_HELPER={helper_path!r} conflicts with explicit "
                        f"environment credential(s): {', '.join(conflicting_env_creds)}"
                    ),
                    next_action=(
                        "unset KEEPER_MANIFEST_LOGIN_HELPER to use KEEPER_EMAIL/KEEPER_PASSWORD/"
                        "KEEPER_TOTP_SECRET, or unset those env vars when using the login helper"
                    ),
                )

        # Temporarily override KEEPER_CONFIG if the provider is initialized with self._config,
        # and fail closed if ambient KEEPER_COMMANDER_CONFIG points at a different file.
        old_keeper_config = os.environ.get("KEEPER_CONFIG")
        old_commander_config = os.environ.get("KEEPER_COMMANDER_CONFIG")
        if self._config:
            if old_commander_config and (
                Path(old_commander_config).expanduser().resolve()
                != Path(self._config).expanduser().resolve()
            ):
                raise CapabilityError(
                    reason="explicit provider config conflicts with ambient KEEPER_COMMANDER_CONFIG",
                    next_action="unset KEEPER_COMMANDER_CONFIG or align it with the provider config",
                )
            os.environ["KEEPER_CONFIG"] = self._config
            os.environ.pop("KEEPER_COMMANDER_CONFIG", None)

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
                    "verify credentials are reachable; see docs/start/LOGIN.md for the "
                    "helper contract + a 30-line skeleton"
                ),
            ) from exc
        finally:
            if self._config:
                if old_keeper_config is None:
                    os.environ.pop("KEEPER_CONFIG", None)
                else:
                    os.environ["KEEPER_CONFIG"] = old_keeper_config
                if old_commander_config is None:
                    os.environ.pop("KEEPER_COMMANDER_CONFIG", None)
                else:
                    os.environ["KEEPER_COMMANDER_CONFIG"] = old_commander_config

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
