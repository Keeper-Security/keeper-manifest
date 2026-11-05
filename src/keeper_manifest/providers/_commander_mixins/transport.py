"""Mixin - transport resource family of _TransportMixin.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import contextlib
import io
import json
import logging
import os
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_cli_helpers import _parse_pam_project_args
from keeper_manifest.providers._commander_mixins.transport_service_mode import (
    _ServiceModeTransportMixin,
)
from keeper_manifest.providers._commander_pace import (
    pace_before_commander_api,
    sync_down_coalesced,
)
from keeper_manifest.providers.commander_cli import (
    _IN_PROCESS_SHARE_FAILURE_MARKERS,
    _IN_PROCESS_VAULT_COMMANDS,
    _SILENT_FAIL_COMMANDS,
    _SILENT_FAIL_MARKERS,
    _is_retryable_keeper_session_error,
    _is_retryable_keeper_session_text,
)

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

# Named operational constants - avoid magic numbers scattered through the module.
_ENTERPRISE_INFO_TIMEOUT_SECONDS = 60
_COMMAND_RETRY_ATTEMPTS = 2
_STDOUT_TAIL_BYTES = 6000
_STDERR_TAIL_BYTES = 4000
_COMMAND_OUTPUT_MAX_BYTES = 8 * 1024 * 1024


def _bounded_subprocess_run(
    args: list[str],
    *,
    input_text: str | None = None,
    timeout: float,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    """Run Commander with file-backed output and an explicit output ceiling."""
    with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
        result = subprocess.run(
            args,
            input=None if input_text is None else input_text.encode("utf-8"),
            check=False,
            stdout=stdout_file,
            stderr=stderr_file,
            stdin=subprocess.DEVNULL if input_text is None else None,
            env=env,
            timeout=timeout,
        )

        def read_output(handle: Any, label: str) -> str:
            handle.flush()
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            if size > _COMMAND_OUTPUT_MAX_BYTES:
                raise CapabilityError(
                    reason=f"keeper {label} output exceeded {_COMMAND_OUTPUT_MAX_BYTES} bytes",
                    next_action="reduce Commander output or configure a narrower command",
                )
            handle.seek(0)
            return handle.read(_COMMAND_OUTPUT_MAX_BYTES + 1).decode("utf-8", errors="replace")

        stdout = (
            result.stdout if isinstance(result.stdout, str) else read_output(stdout_file, "stdout")
        )
        stderr = (
            result.stderr if isinstance(result.stderr, str) else read_output(stderr_file, "stderr")
        )
        return subprocess.CompletedProcess(
            args,
            result.returncode,
            stdout,
            stderr,
        )


def _write_command_result(buffer: io.StringIO, result: Any) -> None:
    """Write Commander return values into the capture buffer without process stdout."""

    if isinstance(result, bytes):
        buffer.write(result.decode("utf-8", errors="replace"))
    elif isinstance(result, str):
        buffer.write(result)
    elif isinstance(result, (dict, list)):
        buffer.write(json.dumps(result))


class _TransportMixin(_ServiceModeTransportMixin):
    """Method carrier - transport resource family."""

    def _subprocess_env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self._password:
            env["KEEPER_PASSWORD"] = self._password
        return env

    @contextlib.contextmanager
    def batch_commands_scope(self) -> Iterator[None]:
        """Context manager to queue compatible mutating commands and execute them in optimal batches."""
        self._queued_cmds: list[list[str]] | None = []
        try:
            yield
            if self._queued_cmds:
                # Flush the queue! Chunk into batches of up to 10 commands
                chunk_size = 10
                for i in range(0, len(self._queued_cmds), chunk_size):
                    chunk = self._queued_cmds[i : i + chunk_size]
                    if i > 0:
                        # Sleep 1.1s to avoid hitting the 10/10s rolling sub-bucket rate limit!
                        time.sleep(1.1)
                    self._run_batch_cmds(chunk)
        finally:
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
                    "stdout": result.stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": result.stderr[-_STDERR_TAIL_BYTES:],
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

                cmd = EnterpriseInfoCommand()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    # Hydrate ``params.enterprise`` once per call so the
                    # in-process command sees the same state Commander's
                    # subprocess `enterprise-info` would after its own
                    # sync. ``EnterpriseCommand.execute_args`` enforces
                    # this; we skip it by calling `.execute` directly.
                    api.query_enterprise(params)
                    # argv[0] is the command name (``enterprise-info``); the
                    # parser only consumes flags + the optional positional
                    # ``pattern``. ``discover_enterprise`` never sends a
                    # positional, so a flat slice is safe - no ``--``
                    # separator gymnastics like ls/get need.
                    parsed = vars(cmd.get_parser().parse_args(args[1:]))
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
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper {command} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _enqueue_sharing_cmd_if_queued(self, args: list[str]) -> str | None:
        queued_cmds = getattr(self, "_queued_cmds", None)
        if queued_cmds is not None:
            # Only queue compatible mutating operations that do not return output
            if args and args[0] in {"share-folder", "share-record", "rm"}:
                queued_cmds.append(args)
                return ""
        return None

    def _run_cmd(self, args: list[str]) -> str:
        queued = self._enqueue_sharing_cmd_if_queued(args)
        if queued is not None:
            return queued

        pace_before_commander_api()
        if self._service_mode:
            return self._run_service_mode_cmd(args)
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
            return self._run_pam_project_in_process(args)
        if (
            len(args) >= 3
            and args[0] == "pam"
            and args[1] == "gateway"
            and args[2] in {"new", "edit", "remove"}
        ):
            return self._run_pam_gateway_in_process(args)
        if args[:3] == ["pam", "rotation", "edit"]:
            return self._run_pam_rotation_edit_in_process(args)
        if args[:3] == ["pam", "rotation", "list"]:
            return self._run_pam_list_in_process(args)
        if args[:3] == ["pam", "connection", "edit"]:
            return self._run_pam_connection_edit_in_process(args)
        if args[:3] == ["pam", "rbi", "edit"]:
            return self._run_pam_rbi_edit_in_process(args)
        if args in (
            ["pam", "gateway", "list", "--format", "json"],
            ["pam", "config", "list", "--format", "json"],
        ):
            return self._run_pam_list_in_process(args)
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
            return self._run_secrets_manager_app_list_in_process(args)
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
            return self._run_secrets_manager_share_in_process(args)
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
            return self._run_ls_in_process(args)
        if (
            len(args) >= 2
            and args[0] == "get"
            and "--format" in args
            and args[args.index("--format") + 1 : args.index("--format") + 2] == ["json"]
            and self._can_attempt_in_process_login()
        ):
            return self._run_record_get_in_process(args)
        if args and args[0] in _IN_PROCESS_VAULT_COMMANDS and self._can_attempt_in_process_login():
            return self._run_vault_command_in_process(args)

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
            except subprocess.TimeoutExpired as exc:
                raise CapabilityError(
                    reason=f"keeper {' '.join(args)} timed out after {self._service_timeout}s",
                    next_action="inspect Commander session health and retry",
                ) from exc
            if result.returncode == 0 or attempt == 1:
                break
            if not _is_retryable_keeper_session_text(result.stdout, result.stderr):
                break
        assert result is not None
        if result.returncode != 0:
            raise CapabilityError(
                reason=f"keeper {' '.join(args)} failed (rc={result.returncode})",
                context={
                    "stdout": result.stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": result.stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            )
        stderr = (result.stderr or "").strip()
        if self._is_silent_failure(args, stdout=result.stdout, stderr=stderr):
            stderr_head = stderr[:200]
            raise CapabilityError(
                reason=f"keeper {' '.join(args)} silent-fail: {stderr_head}",
                context={"stdout": result.stdout[-400:], "stderr": result.stderr[-400:]},
                next_action="inspect the Commander output above and retry",
            )
        return result.stdout

    def _run_batch_cmds(self, command_lines: list[list[str]]) -> str:
        """Execute multiple Keeper Commander commands inside a single subprocess.

        Saves process startup, authentication handshakes, and reduces rate limiting.
        """
        if not command_lines:
            return ""

        # Reconstruct standard input stream from commands
        lines_to_feed = []
        for cmd in command_lines:
            # Secure escape: wrap each argument using escaping, and prevent command injection.
            # We must ensure we don't allow embedded newlines or carriage returns in any argument to prevent command splitting/injection in --batch-mode.
            escaped_args = []
            for arg in cmd:
                # Commander normalizes the line with `re.sub(r'\s+', ' ', ...)` before
                # `shlex.split` (keepercommander/cli.py). Python's `\s` covers Unicode
                # separators (U+00A0, U+2028, U+2003, ...), all of which have codepoints
                # >= 32 -- so an `ord(c) < 32` check alone let an invisible NBSP inside a
                # manifest value become an argv boundary and inject extra Commander flags
                # (e.g. `-s`/`-w` on share-record, silently widening granted rights).
                # Reject every whitespace character other than a plain space.
                if any(ord(c) < 32 or (c.isspace() and c != " ") for c in arg):
                    raise CapabilityError(
                        reason=(
                            "Command injection vulnerability detected: control characters and "
                            "non-space whitespace are not allowed in batch command arguments"
                        ),
                        next_action="Clean input parameters and retry",
                    )
                # Quote unconditionally. Conditional quoting cannot be correct against a
                # whitespace-normalizing consumer, and it also made the empty string emit
                # a zero-length bare token that vanished and shifted the remaining argv.
                escaped_arg = arg.replace("\\", "\\\\").replace('"', '\\"')
                escaped_args.append(f'"{escaped_arg}"')
            lines_to_feed.append(" ".join(escaped_args))

        stdin_payload = "\n".join(lines_to_feed) + "\n"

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
                    "stdout": result.stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": result.stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            )
        return result.stdout

    @staticmethod
    def _is_silent_failure(args: list[str], *, stdout: str, stderr: str) -> bool:
        if stdout.strip() or not stderr:
            return False
        if not any(args[: len(prefix)] == list(prefix) for prefix in _SILENT_FAIL_COMMANDS):
            return False
        return any(marker in stderr for marker in _SILENT_FAIL_MARKERS)

    def _run_vault_command_in_process(self, args: list[str]) -> str:
        """Run vault/folder/share commands through the authenticated Commander API."""
        stdout = ""
        stderr = ""

        def command_for_name(command_name: str) -> Any:
            if command_name == "mkdir":
                from keepercommander.commands.folder import FolderMakeCommand

                return FolderMakeCommand()
            if command_name == "mv":
                from keepercommander.commands.folder import FolderMoveCommand

                return FolderMoveCommand()
            if command_name == "rmdir":
                from keepercommander.commands.folder import FolderRemoveCommand

                return FolderRemoveCommand()
            if command_name == "rm":
                from keepercommander.commands.record import RecordRemoveCommand

                return RecordRemoveCommand()
            if command_name == "share-folder":
                from keepercommander.commands.register import ShareFolderCommand

                return ShareFolderCommand()
            if command_name == "share-record":
                from keepercommander.commands.register import ShareRecordCommand

                return ShareRecordCommand()
            raise CapabilityError(
                reason=f"unsupported in-process Commander command {command_name!r}",
                next_action="fall back to a supported Commander CLI command",
            )

        def run_once() -> str:
            nonlocal stdout, stderr

            params = self._get_keeper_params()
            command = command_for_name(args[0])
            parser = command.get_parser()
            # Keeper UIDs are 22-char base64url strings and may start with '-'.
            # Argparse would treat any dash-prefixed token as an option flag,
            # causing "required: uid" errors. Detect 22-char dash-prefixed tokens
            # (UID pattern) and insert '--' end-of-options marker before them.
            _KEEPER_UID_LEN = 22
            _share_argv: list[str] = []
            for _vi, _tok in enumerate(args[1:]):
                if _tok == "--":
                    _share_argv.extend(args[1 + _vi :])
                    break
                if _tok.startswith("-") and len(_tok) == _KEEPER_UID_LEN:
                    _share_argv.append("--")
                    _share_argv.extend(args[1 + _vi :])
                    break
                _share_argv.append(_tok)
            else:
                _share_argv = list(args[1:])
            parsed = vars(parser.parse_args(_share_argv))
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                sync_down_coalesced(params)
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    result = command.execute(params, **parsed)
                    _write_command_result(buf_out, result)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            if self._in_process_share_command_failed(args, stderr=stderr):
                raise CapabilityError(
                    reason=f"in-process keeper {' '.join(args)} reported unresolved share target",
                    context={
                        "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                        "stderr": stderr[-_STDERR_TAIL_BYTES:],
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
                reason=f"in-process keeper {' '.join(args)} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect Commander output above and retry",
            ) from exc

    @staticmethod
    def _in_process_share_command_failed(args: list[str], *, stderr: str) -> bool:
        if not stderr.strip() or not args or args[0] not in {"share-folder", "share-record"}:
            return False
        if _TransportMixin._share_command_action(args) != "grant":
            return False
        return any(marker in stderr for marker in _IN_PROCESS_SHARE_FAILURE_MARKERS)

    @staticmethod
    def _share_command_action(args: list[str]) -> str | None:
        for index, token in enumerate(args):
            if token in {"-a", "--action"} and index + 1 < len(args):
                return args[index + 1]
            if token.startswith("--action="):
                return token.split("=", 1)[1]
        return None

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
        action = args[2]  # "add" | "remove" | "update"
        argv_str = " ".join(args)
        app_uid: str | None = None
        secret_uid: str | None = None
        is_editable = False
        i = 0
        while i < len(args):
            if args[i] == "--app" and i + 1 < len(args):
                app_uid = args[i + 1]
                i += 2
            elif args[i].startswith("--app="):
                app_uid = args[i][6:]
                i += 1
            elif args[i] == "--secret" and i + 1 < len(args):
                secret_uid = args[i + 1]
                i += 2
            elif args[i].startswith("--secret="):
                secret_uid = args[i][9:]
                i += 1
            elif args[i] == "--editable":
                is_editable = True
                i += 1
            else:
                i += 1

        if not app_uid or not secret_uid:
            raise CapabilityError(
                reason=f"in-process {argv_str}: --app and --secret are required",
                next_action="pass both --app <UID> and --secret <UID>",
            )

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

        def command_for_subcmd() -> Any:
            if subcmd == "new":
                from keepercommander.commands.discoveryrotation import (
                    PAMCreateGatewayCommand,
                )

                return PAMCreateGatewayCommand()
            if subcmd == "edit":
                from keepercommander.commands.discoveryrotation import (
                    PAMEditGatewayCommand,
                )

                return PAMEditGatewayCommand()
            if subcmd == "remove":
                from keepercommander.commands.discoveryrotation import (
                    PAMGatewayRemoveCommand,
                )

                return PAMGatewayRemoveCommand()
            raise CapabilityError(
                reason=f"unsupported PAM gateway subcommand {subcmd!r}",
                next_action="use pam gateway new, edit, or remove",
            )

        def run_once() -> str:
            nonlocal stdout, stderr
            from keepercommander import api

            params = self._get_keeper_params()
            command = command_for_subcmd()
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
        return bool(stderr) and "Set rotation error" in stderr and '"500"' in stderr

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
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                from keepercommander import api
                from keepercommander.commands.folder import (
                    FolderListCommand,
                )

                cmd = FolderListCommand()
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    # UIDs passed to ls may start with '-' (e.g. -ZHjqRH…).
                    # argparse would misread them as flags unless we insert '--'
                    # before positionals. Separate recognised flags (--format etc.)
                    # from everything else and reconstruct with '--' separator.
                    _known_val_flags = {"--format"}
                    _raw = list(args[1:])
                    _flags: list[str] = []
                    _pos: list[str] = []
                    _i = 0
                    while _i < len(_raw):
                        _tok = _raw[_i]
                        if _tok == "--":
                            _pos.extend(_raw[_i + 1 :])
                            break
                        if _tok in _known_val_flags and _i + 1 < len(_raw):
                            _flags += [_tok, _raw[_i + 1]]
                            _i += 2
                        elif _tok.startswith("--"):
                            _flags.append(_tok)
                            _i += 1
                        else:
                            _pos.append(_tok)
                            _i += 1
                    _ls_argv = _flags + (["--"] + _pos if _pos else [])
                    parsed = vars(cmd.get_parser().parse_args(_ls_argv))
                    api.sync_down(params)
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
                # Separate flags from positionals so dash-prefixed Keeper UIDs
                # (e.g. ``-abc123...``, 22 chars) are not misread as argparse
                # options; same technique as ``_run_ls_in_process``.
                _known_get_val_flags = {"--format", "--output"}
                _raw_get = list(args[1:])
                _get_flags: list[str] = []
                _get_pos: list[str] = []
                _gi = 0
                while _gi < len(_raw_get):
                    _gt = _raw_get[_gi]
                    if _gt == "--":
                        _get_pos.extend(_raw_get[_gi + 1 :])
                        break
                    if _gt in _known_get_val_flags and _gi + 1 < len(_raw_get):
                        _get_flags += [_gt, _raw_get[_gi + 1]]
                        _gi += 2
                    elif _gt.startswith("--"):
                        _get_flags.append(_gt)
                        _gi += 1
                    else:
                        _get_pos.append(_gt)
                        _gi += 1
                _get_argv = _get_flags + (["--"] + _get_pos if _get_pos else [])
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    parsed = vars(cmd.get_parser().parse_args(_get_argv))
                    api.sync_down(params)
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
        if self._keeper_params is not None:
            return True
        if self._keeper_login_attempted:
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
            self._invalidate_keeper_params()
        return operation()

    def _invalidate_keeper_params(self) -> None:
        self._keeper_params = None
        self._keeper_login_attempted = False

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
