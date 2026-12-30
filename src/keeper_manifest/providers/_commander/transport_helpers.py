"""Stateless transport helpers for CommanderCliProvider.

Extracted from :mod:`keeper_manifest.providers._commander_mixins.transport` to
keep the stateful transport mixin focused on session/subprocess orchestration
while making pure argv, output-capture, batch-escaping, and command-factory
helpers independently testable.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import unicodedata
from collections.abc import Callable
from typing import Any

import keeper_manifest._obs as _obs
from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.errors import CapabilityError

_BATCH_CONTROL_CHAR_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]"
)

# Named operational constants - avoid magic numbers scattered through transport.
_ENTERPRISE_INFO_TIMEOUT_SECONDS = 60
_COMMAND_RETRY_ATTEMPTS = 2
_STDOUT_TAIL_BYTES = 6000
_STDERR_TAIL_BYTES = 4000
_MAX_SUBPROCESS_OUTPUT_BYTES = 8 * 1024 * 1024
_COMMAND_OUTPUT_MAX_BYTES = _MAX_SUBPROCESS_OUTPUT_BYTES
_KEEPER_UID_LEN = 22

_SILENT_FAIL_COMMANDS = {
    ("pam", "project", "import"),
    ("pam", "project", "extend"),
    ("pam", "project", "export"),
    ("pam", "connection", "edit"),
    ("pam", "rbi", "edit"),
    ("compliance", "report"),
    ("ls",),
    ("get",),
    ("record-update",),
    ("rm",),
}

_COMPLIANCE_EMPTY_CACHE_MARKERS = (
    "Cache last update: NONE",
    "compliance-report --rebuild",
    "to build the cache",
)

_SILENT_FAIL_MARKERS = (
    "Project name is required",
    "No such folder or record",
    "cannot be resolved",
    *_COMPLIANCE_EMPTY_CACHE_MARKERS,
)

_IN_PROCESS_VAULT_COMMANDS = {
    "mkdir",
    "mv",
    "record-update",
    "rmdir",
    "rm",
    "share-folder",
    "share-record",
}

_IN_PROCESS_SHARE_FAILURE_MARKERS = (
    "Please repeat this command when invitation is accepted",
    "not found",
)


def _bounded_subprocess_run(
    args: list[str],
    *,
    input_text: str | None = None,
    timeout: float | None = None,
    timeout_seconds: float = 30.0,
    env: dict[str, str] | None = None,
    run_fn: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    run_callable: Callable[..., subprocess.CompletedProcess[Any]] | None = None,
    max_output_bytes: int = _MAX_SUBPROCESS_OUTPUT_BYTES,
) -> subprocess.CompletedProcess[str]:
    """Run Commander with file-backed output and an explicit output ceiling."""
    effective_timeout = timeout if timeout is not None else timeout_seconds
    effective_env = child_env_for_private_cwd(env)
    explicit_runner = run_fn or run_callable
    seen_labels: set[str] = set()

    def _decode_stream(handle: Any, *, max_bytes: int, label: str) -> str:
        seen_labels.add(label)
        handle.flush()
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        metric_name = "stdout_bytes" if label == "stdout" else "stderr_bytes"
        _obs.record_metric(metric_name, size, stage="transport", outcome="ok")
        if size > max_bytes:
            _obs.record_metric("output_truncated_count", 1, stage="transport", outcome="truncated")
            _obs.record_metric("errors_count", 1, stage="transport", outcome="truncated")
            raise CapabilityError(
                reason=f"keeper {label} output exceeded {max_bytes} bytes",
                next_action="reduce Commander output or configure a narrower command",
            )
        handle.seek(0)
        return handle.read(max_bytes + 1).decode("utf-8", errors="replace")

    class _OutputLimitError(Exception):
        pass

    with _obs.phase_span("transport"), private_child_cwd() as cwd:
        _obs.record_metric("commander_subprocess_calls", 1, stage="transport", outcome="ok")
        try:
            proc = km_exec.run_bounded_subprocess(
                args,
                cwd=cwd,
                env=effective_env,
                timeout=effective_timeout,
                max_output_bytes=max_output_bytes,
                decode_fn=_decode_stream,
                limit_error_cls=_OutputLimitError,
                input_bytes=input_text.encode("utf-8") if input_text is not None else None,
                run_override=explicit_runner,
            )
        except _OutputLimitError as exc:
            _obs.record_metric("output_truncated_count", 1, stage="transport", outcome="truncated")
            _obs.record_metric("errors_count", 1, stage="transport", outcome="truncated")
            reason = str(exc).replace("MCP CLI ", "keeper ", 1)
            raise CapabilityError(
                reason=reason,
                next_action="reduce Commander output or configure a narrower command",
            ) from exc

    if "stdout" not in seen_labels:
        _obs.record_metric(
            "stdout_bytes",
            len((proc.stdout or "").encode("utf-8")),
            stage="transport",
            outcome="ok",
        )
    if "stderr" not in seen_labels:
        _obs.record_metric(
            "stderr_bytes",
            len((proc.stderr or "").encode("utf-8")),
            stage="transport",
            outcome="ok",
        )
    return proc


def _write_command_result(buffer: io.StringIO, result: Any) -> None:
    """Write Commander return values into the capture buffer without process stdout."""
    if isinstance(result, bytes):
        buffer.write(result.decode("utf-8", errors="replace"))
    elif isinstance(result, str):
        buffer.write(result)
    elif isinstance(result, (dict, list)):
        buffer.write(json.dumps(result))


def _is_silent_failure(args: list[str], stdout: str = "", stderr: str = "") -> bool:
    """Return True when Commander exited 0 but printed a known error marker on stderr."""
    if stdout.strip() or not stderr:
        return False
    if not any(args[: len(prefix)] == list(prefix) for prefix in _SILENT_FAIL_COMMANDS):
        return False
    return any(marker in stderr for marker in _SILENT_FAIL_MARKERS)


def _share_command_action(args: list[str]) -> str | None:
    """Extract the ``-a`` / ``--action`` flag value from a share command argv."""
    for index, token in enumerate(args):
        if token in {"-a", "--action"} and index + 1 < len(args):
            return args[index + 1]
        if token.startswith("--action="):
            return token.split("=", 1)[1]
    return None


def _in_process_share_command_failed(args: list[str], stderr: str = "") -> bool:
    """Return True when an in-process share grant reported an unresolved target on stderr."""
    if not stderr.strip() or not args or args[0] not in {"share-folder", "share-record"}:
        return False
    if _share_command_action(args) != "grant":
        return False
    return any(marker in stderr for marker in _IN_PROCESS_SHARE_FAILURE_MARKERS)


def _stderr_shows_rotation_set_record_rotation_http_500(stderr: str) -> bool:
    """Match Commander's ``pam rotation edit`` KeeperApiError surfacing used as WARNING text."""
    if not stderr:
        return False
    return ("Set rotation error" in stderr and '"500"' in stderr) or (
        "set_record_rotation" in stderr.lower() and "500" in stderr
    )


_NEGATIVE_INT_RE = re.compile(r"^-\d+$")
_BATCH_ALLOWED_SHARED_FLAGS: frozenset[str] = frozenset({"--config", "--user"})


def _validate_and_escape_batch_arg(arg: str, *, allow_flag: bool = True) -> str:
    """Validate and double-quote a single argument token for ``keeper --batch-mode`` stdin."""
    if (
        not isinstance(arg, str)
        or _BATCH_CONTROL_CHAR_RE.search(arg)
        or any(
            ord(c) < 32
            or 0x7F <= ord(c) <= 0x9F
            or (c.isspace() and c != " ")
            or unicodedata.category(c) == "Cf"
            for c in arg
        )
    ):
        raise CapabilityError(
            reason=(
                "Command injection vulnerability detected: control characters and "
                "non-space whitespace are not allowed in batch command arguments"
            ),
            next_action="Clean input parameters and retry",
        )
    norm_arg = unicodedata.normalize("NFKC", arg).strip().lower()
    head, _, _ = norm_arg.partition("=")
    if head in km_exec.COMMANDER_TOP_LEVEL_FLAGS or any(
        head.startswith(sf) for sf in ("-ks", "-ku", "-kp", "-lwsc")
    ):
        if not (
            allow_flag
            and head in _BATCH_ALLOWED_SHARED_FLAGS
            and (arg == head or arg.startswith(f"{head}="))
        ):
            raise CapabilityError(
                reason=f"Command injection vulnerability detected: Commander top-level flag {arg!r} is forbidden in batch arguments",
                next_action="Clean input parameters and retry",
            )
    if not allow_flag and norm_arg.startswith("-") and not _NEGATIVE_INT_RE.fullmatch(norm_arg):
        raise CapabilityError(
            reason=f"Command injection vulnerability detected: option operand {arg!r} must not start with '-'",
            next_action="Clean input parameters and retry",
        )
    escaped_arg = arg.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped_arg}"'


def _format_batch_command_line(cmd: list[str]) -> str:
    """Format a command argv list into a single escaped batch stdin line."""
    try:
        validated_cmd = km_exec.validate_commander_subcommand_argv(cmd)
    except ValueError as exc:
        raise CapabilityError(
            reason=f"Command injection vulnerability detected: {exc}",
            next_action="Clean input parameters and retry",
        ) from exc
    return " ".join(_validate_and_escape_batch_arg(arg) for arg in validated_cmd)


def _build_batch_stdin_payload(command_lines: list[list[str]]) -> str:
    """Build the newline-terminated stdin payload for ``keeper --batch-mode``."""
    if not command_lines:
        return ""
    lines_to_feed = [_format_batch_command_line(cmd) for cmd in command_lines]
    return "\n".join(lines_to_feed) + "\n"


_VAULT_CMD_FLAG_ARITY: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "mkdir": (
        frozenset(
            {
                "-h",
                "--help",
                "-sf",
                "--shared-folder",
                "-uf",
                "--user-folder",
                "-a",
                "--all",
                "-u",
                "--manage-users",
                "-r",
                "--manage-records",
                "-s",
                "--can-share",
                "-e",
                "--can-edit",
            }
        ),
        frozenset({"--color"}),
    ),
    "mv": (
        frozenset(
            {
                "-h",
                "--help",
                "-f",
                "--force",
                "-s",
                "--can-reshare",
                "-e",
                "--can-edit",
                "--shared-folder",
                "--user-folder",
            }
        ),
        frozenset(),
    ),
    "rmdir": (frozenset({"-h", "--help", "-f", "--force", "-q", "--quiet"}), frozenset()),
    "rm": (frozenset({"-h", "--help", "-f", "--force", "--purge"}), frozenset()),
    "share-folder": (
        frozenset({"-h", "--help", "-roe", "--rotate-on-expiration", "-f", "--force"}),
        frozenset(
            {
                "-a",
                "--action",
                "-e",
                "--email",
                "-p",
                "--manage-records",
                "-o",
                "--manage-users",
                "--expire-at",
                "--expire-in",
                "-r",
                "--record",
                "-s",
                "--can-share",
                "-d",
                "--can-edit",
            }
        ),
    ),
    "share-record": (
        frozenset(
            {
                "-h",
                "--help",
                "--contacts-only",
                "-f",
                "--force",
                "-s",
                "--share",
                "-w",
                "--write",
                "-R",
                "--recursive",
                "--dry-run",
                "-roe",
                "--rotate-on-expiration",
            }
        ),
        frozenset({"-e", "--email", "-a", "--action", "--expire-at", "--expire-in"}),
    ),
    "record-add": (
        frozenset({"-h", "--help", "--syntax-help", "-f", "--force"}),
        frozenset(
            {
                "-t",
                "--title",
                "-rt",
                "--record-type",
                "--labels",
                "-n",
                "--notes",
                "--folder",
                "--self-destruct",
                "--pam-config",
                "--send-email",
                "--email-config",
                "--email-message",
                "--format",
            }
        ),
    ),
    "record-update": (
        frozenset({"-h", "--help", "--syntax-help", "-f", "--force"}),
        frozenset({"-t", "--title", "-rt", "--record-type", "-n", "--notes", "-r", "--record"}),
    ),
}
_DEFAULT_VAULT_CMD_FLAG_ARITY: tuple[frozenset[str], frozenset[str]] = (frozenset(), frozenset())


def _prepare_share_or_vault_argv(args: list[str]) -> list[str]:
    """Separate known Commander flags from positionals and insert ``--`` before positionals."""
    if len(args) <= 1:
        return []
    bool_flags, value_flags = _VAULT_CMD_FLAG_ARITY.get(args[0], _DEFAULT_VAULT_CMD_FLAG_ARITY)
    raw_args = args[1:]
    flags: list[str] = []
    positionals: list[str] = []
    index = 0
    while index < len(raw_args):
        token = raw_args[index]
        if token == "--":  # nosec B105 - POSIX option terminator, not a password
            positionals.extend(raw_args[index + 1 :])
            break
        if token in value_flags:
            if index + 1 < len(raw_args):
                flags.extend([token, raw_args[index + 1]])
                index += 2
            else:
                flags.append(token)
                index += 1
            continue
        if "=" in token and token.split("=", 1)[0] in value_flags:
            flags.append(token)
            index += 1
            continue
        if token in bool_flags:
            flags.append(token)
            index += 1
            continue
        positionals.append(token)
        index += 1
    return flags + (["--"] + positionals if positionals else [])


def _parse_secrets_manager_share_argv(args: list[str]) -> tuple[str, str, str, bool]:
    """Parse ``secrets-manager share <action> --app <APP> --secret <UID> [--editable]``."""
    action = args[2] if len(args) > 2 else ""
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
    return action, app_uid, secret_uid, is_editable


def _split_flags_and_positionals(
    raw_args: list[str],
    *,
    known_value_flags: set[str] | frozenset[str],
) -> list[str]:
    """Separate known flags from positionals and insert ``--`` before positionals."""
    flags: list[str] = []
    positionals: list[str] = []
    index = 0
    while index < len(raw_args):
        token = raw_args[index]
        if token == "--":  # nosec B105 - POSIX option terminator, not a password
            positionals.extend(raw_args[index + 1 :])
            break
        if token in known_value_flags and index + 1 < len(raw_args):
            flags += [token, raw_args[index + 1]]
            index += 2
        elif token.startswith("--"):
            flags.append(token)
            index += 1
        else:
            positionals.append(token)
            index += 1
    return flags + (["--"] + positionals if positionals else [])


def _build_ls_in_process_argv(args: list[str]) -> list[str]:
    """Build argparse-safe argv for in-process ``ls`` commands."""
    return _split_flags_and_positionals(list(args[1:]), known_value_flags={"--format"})


def _build_record_get_in_process_argv(args: list[str]) -> list[str]:
    """Build argparse-safe argv for in-process ``get`` commands."""
    return _split_flags_and_positionals(
        list(args[1:]),
        known_value_flags={"--format", "--output"},
    )


_VAULT_COMMAND_SPECS: dict[str, tuple[str, str]] = {
    "mkdir": ("keepercommander.commands.folder", "FolderMakeCommand"),
    "mv": ("keepercommander.commands.folder", "FolderMoveCommand"),
    "rmdir": ("keepercommander.commands.folder", "FolderRemoveCommand"),
    "rm": ("keepercommander.commands.record", "RecordRemoveCommand"),
    "record-update": ("keepercommander.commands.record_edit", "RecordUpdateCommand"),
    "share-folder": ("keepercommander.commands.register", "ShareFolderCommand"),
    "share-record": ("keepercommander.commands.register", "ShareRecordCommand"),
}

_PAM_GATEWAY_COMMAND_SPECS: dict[str, tuple[str, str]] = {
    "new": ("keepercommander.commands.discoveryrotation", "PAMCreateGatewayCommand"),
    "edit": ("keepercommander.commands.discoveryrotation", "PAMEditGatewayCommand"),
    "remove": ("keepercommander.commands.discoveryrotation", "PAMGatewayRemoveCommand"),
}


def _make_vault_command_instance(command_name: str) -> Any:
    """Instantiate the Commander command class for an in-process vault/share verb."""
    spec = _VAULT_COMMAND_SPECS.get(command_name)
    if spec is None:
        raise CapabilityError(
            reason=f"unsupported in-process Commander command {command_name!r}",
            next_action="fall back to a supported Commander CLI command",
        )
    from keeper_manifest.providers._commander_facade import commander_attr

    return commander_attr(*spec)()


_make_legacy_command_instance = _make_vault_command_instance


def _make_pam_gateway_command_instance(subcmd: str) -> Any:
    """Instantiate the Commander command class for ``pam gateway <new|edit|remove>``."""
    spec = _PAM_GATEWAY_COMMAND_SPECS.get(subcmd)
    if spec is None:
        raise CapabilityError(
            reason=f"unsupported PAM gateway subcommand {subcmd!r}",
            next_action="use pam gateway new, edit, or remove",
        )
    from keeper_manifest.providers._commander_facade import commander_attr

    return commander_attr(*spec)()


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
