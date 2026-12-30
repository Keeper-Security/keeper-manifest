"""Subprocess and bound in-process invocation of ``keeper`` (shared by report verbs)."""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import io
import json
import os
import subprocess
import tempfile
import weakref
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import keeper_manifest._obs as _obs
from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries.exec import resolve_safe_keeper_executable
from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.redact import _redact_argv, redact_command_output

# Keep in sync with ``CommanderCliProvider`` session retry heuristics.
_SESSION_EXPIRED_CODE = "session_token_expired"
_KEEPER_REPORT_TIMEOUT_SECONDS = 60
_MAX_KEEPER_OUTPUT_BYTES = 5 * 1024 * 1024
_IN_PROCESS_REPORT_VERBS: frozenset[str] = frozenset({"enterprise-info", "enterprise-role"})
_REPORT_ENTERPRISE_CTX_ATTR = "_km_report_enterprise_ctx_key"
_FALLBACK_REPORT_CTX_KEYS: weakref.WeakKeyDictionary[Any, tuple[Any, ...]] = (
    weakref.WeakKeyDictionary()
)


@dataclass
class _BoundReportSession:
    params: Any
    hydrated_key: tuple[Any, ...] | None = None


_ACTIVE_REPORT_SESSION: contextvars.ContextVar[_BoundReportSession | None] = contextvars.ContextVar(
    "keeper_manifest_active_report_session",
    default=None,
)


def _session_token_digest(params: Any) -> str:
    raw_token = getattr(params, "session_token", None)
    if not raw_token:
        return ""
    if isinstance(raw_token, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(raw_token)
    else:
        raw_bytes = str(raw_token).encode("utf-8", errors="surrogatepass")
    return hashlib.sha256(raw_bytes).hexdigest()


def _effective_mc_context_id(params: Any) -> str:
    mc_attr = getattr(params, "mc_enterprise_id", None)
    if mc_attr is not None and str(mc_attr).strip():
        return str(mc_attr).strip()
    try:
        from keeper_manifest.providers._commander_facade import (
            import_commander_module,  # noqa: PLC0415
        )

        _msp_mod = import_commander_module("keepercommander.commands.msp")

        current_mc = getattr(_msp_mod, "current_mc_id", None)
        mc_dict = getattr(_msp_mod, "mc_params_dict", None) or {}
        if current_mc is not None and mc_dict.get(current_mc) is params:
            return str(current_mc)
    except Exception:  # noqa: BLE001
        pass
    return ""


def _session_context_key(params: Any) -> tuple[int, str, str, str, str, str]:
    ent_id = getattr(params, "enterprise_id", None)
    if ent_id is None:
        ent_id = getattr(params, "tenant_id", None)
    return (
        id(params),
        str(getattr(params, "user", "") or ""),
        str(getattr(params, "server", "") or ""),
        _session_token_digest(params),
        str(ent_id) if ent_id is not None else "",
        _effective_mc_context_id(params),
    )


def _clear_params_enterprise_state(params: Any, *, clear_loader: bool) -> None:
    try:
        params.enterprise = None
    except (AttributeError, TypeError):
        pass
    if clear_loader and hasattr(params, "enterprise_loader"):
        try:
            params.enterprise_loader = None
        except (AttributeError, TypeError):
            pass


def _get_bound_enterprise_ctx_key(params: Any) -> tuple[Any, ...] | None:
    try:
        existing = getattr(params, _REPORT_ENTERPRISE_CTX_ATTR, None)
        if isinstance(existing, tuple):
            return existing
    except Exception:  # noqa: BLE001
        pass
    try:
        return _FALLBACK_REPORT_CTX_KEYS.get(params)
    except TypeError:
        return None


def _set_bound_enterprise_ctx_key(params: Any, ctx_key: tuple[Any, ...] | None) -> None:
    if ctx_key is None:
        try:
            if hasattr(params, _REPORT_ENTERPRISE_CTX_ATTR):
                setattr(params, _REPORT_ENTERPRISE_CTX_ATTR, None)
        except (AttributeError, TypeError):
            pass
        try:
            _FALLBACK_REPORT_CTX_KEYS.pop(params, None)
        except TypeError:
            pass
        return
    try:
        setattr(params, _REPORT_ENTERPRISE_CTX_ATTR, ctx_key)
        return
    except (AttributeError, TypeError):
        pass
    try:
        _FALLBACK_REPORT_CTX_KEYS[params] = ctx_key
    except TypeError:
        pass


@contextlib.contextmanager
def keeper_report_session(params: Any) -> Iterator[Any]:
    """Bind an authenticated Commander params object for reusable in-process report execution."""
    state = _BoundReportSession(params=params)
    reset_handle = _ACTIVE_REPORT_SESSION.set(state)
    try:
        yield params
    finally:
        _ACTIVE_REPORT_SESSION.reset(reset_handle)


def open_in_process_report_session(
    *,
    keeper_bin: str | None = None,
    config_file: str | None = None,
    password: str | None = None,
) -> contextlib.AbstractContextManager[Any]:
    """Return an in-process ``keeper_report_session`` when Commander login is available.

    Falls back to ``contextlib.nullcontext()`` when a report session is already
    bound, when ``keeper_bin`` is explicitly overridden, when tests monkeypatch
    ``run_keeper_batch``, or when in-process login cannot be initialized.
    """
    if (
        keeper_bin is not None
        or _ACTIVE_REPORT_SESSION.get() is not None
        or getattr(run_keeper_batch, "__module__", "") != __name__
    ):
        return contextlib.nullcontext()
    try:
        from keeper_manifest.providers.commander_cli import CommanderCliProvider

        prov = CommanderCliProvider(
            keeper_bin=keeper_bin,
            config_file=config_file,
            keeper_password=password,
        )
        if prov._can_attempt_in_process_login():
            params = prov._get_keeper_params()
            return keeper_report_session(params)
    except Exception:  # noqa: BLE001 - fall back to subprocess batch runner
        return contextlib.nullcontext()
    return contextlib.nullcontext()


def _run_in_process_report_command(
    session: _BoundReportSession,
    argv: list[str],
    *,
    password: str | None,
) -> str:
    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers._commander_facade import (
        commander_attr,
        enterprise_role_command_class,
        keeper_api_module,
    )
    from keeper_manifest.providers._commander_mixins import _shared

    kc_api = keeper_api_module()
    EnterpriseInfoCommand = commander_attr(
        "keepercommander.commands.enterprise", "EnterpriseInfoCommand"
    )
    EnterpriseRoleCommand = enterprise_role_command_class()

    params = session.params
    ctx_key = _session_context_key(params)
    prev_ctx_key = _get_bound_enterprise_ctx_key(params)
    shared_owner_key = _shared._get_recorded_enterprise_loader_owner(params)
    shared_invalidated = _shared._is_enterprise_session_invalidated(params)
    try:
        context_mutated = (
            (prev_ctx_key is not None and prev_ctx_key != ctx_key)
            or (session.hydrated_key is not None and session.hydrated_key != ctx_key)
            or (shared_owner_key is not None and shared_owner_key != ctx_key)
        )
        current_ent = getattr(params, "enterprise", None)
        ent_hydrated = isinstance(current_ent, dict) and bool(current_ent)
        needs_hydration = (not ent_hydrated) or context_mutated or shared_invalidated
        if needs_hydration:
            if context_mutated:
                _clear_params_enterprise_state(params, clear_loader=True)
                _set_bound_enterprise_ctx_key(params, None)
                _shared._set_recorded_enterprise_loader_owner(params, None)
                session.hydrated_key = None
            had_preseeded_loader = getattr(params, "enterprise_loader", None) is not None
            if getattr(params, "enterprise", None) is not None:
                _clear_params_enterprise_state(params, clear_loader=False)
            try:
                hydrated_ok = _shared._invoke_query_enterprise(kc_api, params)
                post_ent = getattr(params, "enterprise", None)
                if not hydrated_ok or not isinstance(post_ent, dict) or not post_ent:
                    raise RuntimeError("Commander enterprise hydration returned empty state")
            except Exception:
                _clear_params_enterprise_state(
                    params,
                    clear_loader=not had_preseeded_loader,
                )
                _shared._invalidate_enterprise_session_cache(params)
                raise
            refreshed_key = _session_context_key(params)
            session.hydrated_key = refreshed_key
            _set_bound_enterprise_ctx_key(params, refreshed_key)
            _shared._record_enterprise_session_queried(params)
            _obs.record_metric(
                "enterprise_queries_executed", 1, stage="enterprise_query", outcome="ok"
            )
        else:
            session.hydrated_key = ctx_key
            if prev_ctx_key is None:
                _set_bound_enterprise_ctx_key(params, ctx_key)
            if shared_owner_key is None:
                _shared._set_recorded_enterprise_loader_owner(params, ctx_key)
            _obs.record_metric(
                "enterprise_queries_coalesced",
                1,
                stage="enterprise_query",
                outcome="coalesced",
            )

        cmd_instance: Any = (
            EnterpriseInfoCommand() if argv[0] == "enterprise-info" else EnterpriseRoleCommand()
        )
        parsed_ns = cmd_instance.get_parser().parse_args(argv[1:])
        capture_buf = io.StringIO()
        with contextlib.redirect_stdout(capture_buf):
            raw_result = cmd_instance.execute(params, **vars(parsed_ns))
        if isinstance(raw_result, str):
            out_text = raw_result
        elif isinstance(raw_result, (dict, list)):
            out_text = json.dumps(raw_result)
        else:
            out_text = capture_buf.getvalue()
        _obs.record_metric("commander_in_process_calls", 1, stage="report", outcome="ok")
        _obs.record_metric(
            "stdout_bytes", len(out_text.encode("utf-8")), stage="report", outcome="ok"
        )
        return out_text.strip()
    except Exception as exc:
        _obs.record_metric("errors_count", 1, stage="report", outcome="error")
        env_cred = os.environ.get("KEEPER_PASSWORD")
        extra = (
            password,
            env_cred,
            getattr(params, "password", None),
            getattr(params, "session_token", None),
        )
        safe_msg = redact_command_output(
            argv,
            f"keeper {' '.join(_redact_argv(argv))} in-process execution failed: {exc}",
            extra_secrets=extra,
        )
        raise CapabilityError(
            reason=safe_msg,
            context={"command": _redact_argv(list(argv))},
            next_action="inspect Commander enterprise session health and retry the report",
        ) from None


@dataclass(frozen=True)
class _BoundedResult:
    args: Any
    returncode: int
    stdout: str
    stderr: str


def _run_bounded(cmd: list[str], *, timeout: int, env: dict[str, str]) -> _BoundedResult:
    """Run Commander with output spooled outside process memory."""
    cap = _MAX_KEEPER_OUTPUT_BYTES
    with (
        tempfile.TemporaryFile(mode="w+b") as stdout_file,
        tempfile.TemporaryFile(mode="w+b") as stderr_file,
    ):
        with private_child_cwd() as cwd:
            resolved = km_exec.UserCommandExec.resolve_and_audit(cmd, cwd=cwd)
            result = km_exec.UserCommandExec.run(
                resolved,
                env=child_env_for_private_cwd(env),
                stdin=subprocess.DEVNULL,
                stdout=stdout_file.fileno(),
                stderr=stderr_file.fileno(),
                timeout=timeout,
            )
        if result.stdout is not None or result.stderr is not None:
            # Test doubles and compatible wrappers may return captured text
            # directly; retain that contract while bounding real subprocesses.
            raw_stdout_bytes = (
                len(result.stdout)
                if isinstance(result.stdout, bytes)
                else len((result.stdout or "").encode("utf-8"))
            )
            raw_stderr_bytes = (
                len(result.stderr)
                if isinstance(result.stderr, bytes)
                else len((result.stderr or "").encode("utf-8"))
            )
            stdout = (
                result.stdout.decode("utf-8", errors="replace")
                if isinstance(result.stdout, bytes)
                else (result.stdout or "")
            )
            stderr = (
                result.stderr.decode("utf-8", errors="replace")
                if isinstance(result.stderr, bytes)
                else (result.stderr or "")
            )
        else:
            stdout_file.flush()
            stdout_file.seek(0, os.SEEK_END)
            raw_stdout_bytes = stdout_file.tell()
            stdout_file.seek(0)

            stderr_file.flush()
            stderr_file.seek(0, os.SEEK_END)
            raw_stderr_bytes = stderr_file.tell()
            stderr_file.seek(0)

            stdout = stdout_file.read(cap + 1).decode("utf-8", errors="replace")
            stderr = stderr_file.read(cap + 1).decode("utf-8", errors="replace")

    truncated = (
        raw_stdout_bytes > cap or raw_stderr_bytes > cap or len(stdout) > cap or len(stderr) > cap
    )
    _obs.record_metric(
        "stdout_bytes",
        raw_stdout_bytes,
        stage="transport",
        outcome="truncated" if raw_stdout_bytes > cap else "ok",
    )
    _obs.record_metric(
        "stderr_bytes",
        raw_stderr_bytes,
        stage="transport",
        outcome="truncated" if raw_stderr_bytes > cap else "ok",
    )
    if truncated:
        _obs.record_metric("output_truncated_count", 1, stage="transport", outcome="truncated")

    return _BoundedResult(
        args=result.args,
        returncode=result.returncode,
        stdout=stdout[:cap],
        stderr=stderr[:cap],
    )


def extract_json_array_stdout(stdout: str) -> str:
    """Return the first JSON array embedded in Commander stdout, if present."""
    text = (stdout or "").strip()
    if not text:
        return ""
    if text.startswith("[") and text.endswith("]"):
        return text
    decoder = json.JSONDecoder()
    for index, char in enumerate(text):
        if char != "[":
            continue
        try:
            parsed, end = decoder.raw_decode(text[index:])
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, list):
            return text[index : index + end].strip()
    return text


def _is_retryable_keeper_session_text(stdout: str | None, stderr: str | None) -> bool:
    text = f"{stdout or ''}\n{stderr or ''}".casefold()
    return _SESSION_EXPIRED_CODE in text or ("session token" in text and "expired" in text)


def _assert_config_matches_requested_email(cfg: str | None) -> None:
    """Refuse to run a ``keeper`` subprocess when ``KEEPER_EMAIL`` mismatches the config file."""
    requested_email = os.environ.get("KEEPER_EMAIL", "").strip()
    if not requested_email:
        return
    from keeper_manifest.auth._config_probe import normalize_commander_config_path  # noqa: PLC0415

    norm_cfg = normalize_commander_config_path(cfg)
    config_path = (
        os.path.abspath(os.path.expanduser(norm_cfg))
        if norm_cfg
        else os.path.abspath(os.path.expanduser("~/.keeper/config.json"))
    )
    if not os.path.isfile(config_path):
        return
    try:
        cfg_p = Path(config_path)
        with km_fs.WorkspaceRoot(cfg_p.parent, label="commander config") as cfg_root:
            data = json.loads(
                km_fs.read_text(
                    cfg_root,
                    cfg_p.name,
                    max_bytes=1024 * 1024,
                    label="commander config",
                )
            )
    except (OSError, ValueError, json.JSONDecodeError):
        return
    if not isinstance(data, dict):
        return
    cached_email = str(data.get("user") or "").strip()
    if cached_email and requested_email.casefold() != cached_email.casefold():
        from keeper_manifest.core.errors import CapabilityError

        raise CapabilityError(
            reason=(
                f"KEEPER_EMAIL requests {requested_email!r}, but the Commander "
                f"config is authorized for {cached_email!r}"
            ),
            next_action=(
                "select a Commander config for the requested account with KEEPER_CONFIG, "
                "or unset KEEPER_EMAIL only when the cached account is intended"
            ),
        )


def run_keeper_batch(
    argv: list[str],
    *,
    keeper_bin: str | None,
    config_file: str | None,
    password: str | None,
) -> str:
    """Run ``keeper --batch-mode … argv``; return stdout (trimmed).

    Mirrors ``CommanderCliProvider._run_cmd``: ``--batch-mode``, optional
    ``--config``, ``KEEPER_PASSWORD`` in env, ``stdin=DEVNULL``, and up to
    **two** attempts when stderr/stdout indicates a refreshable session error.
    """
    from keeper_manifest.core.errors import CapabilityError

    with _obs.phase_span("report"):
        try:
            km_exec.validate_commander_subcommand_argv(argv)
        except ValueError as exc:
            _obs.record_metric("errors_count", 1, stage="report", outcome="error")
            raise CapabilityError(
                reason=f"refused unsafe Commander report argv: {exc}",
                next_action="pass a valid Commander report subcommand without top-level flag overrides",
            ) from exc
        active_session = _ACTIVE_REPORT_SESSION.get()
        if (
            active_session is not None
            and argv
            and argv[0] in _IN_PROCESS_REPORT_VERBS
            and keeper_bin is None
        ):
            return _run_in_process_report_command(active_session, argv, password=password)

        bin_name = keeper_bin or os.environ.get("KEEPER_BIN", "keeper")
        try:
            if os.sep in bin_name or (os.altsep and os.altsep in bin_name):
                keeper_exe = resolve_safe_keeper_executable(bin_name, explicit_operator_pin=True)
            else:
                keeper_exe = resolve_safe_keeper_executable(bin_name)
        except (FileNotFoundError, ValueError) as exc:
            _obs.record_metric("errors_count", 1, stage="report", outcome="error")
            raise CapabilityError(
                reason=f"keeper CLI not found or refused on PATH (looked up '{bin_name}'): {exc}",
                next_action="install Keeper Commander in a trusted directory or set KEEPER_BIN",
            ) from exc
        base = [os.path.abspath(keeper_exe), "--batch-mode"]
        from keeper_manifest.auth._config_probe import resolve_commander_config_env  # noqa: PLC0415

        cfg = resolve_commander_config_env(config_file)
        _assert_config_matches_requested_email(cfg)
        if cfg:
            base += ["--config", os.path.abspath(os.path.expanduser(cfg))]
        env = os.environ.copy()
        pwd = password or os.environ.get("KEEPER_PASSWORD")
        if pwd:
            env["KEEPER_PASSWORD"] = pwd
        result: _BoundedResult | None = None
        cmd = km_exec.build_safe_commander_argv(base, argv)
        try:
            for attempt in range(2):
                _obs.record_metric("commander_subprocess_calls", 1, stage="transport", outcome="ok")
                result = _run_bounded(cmd, timeout=_KEEPER_REPORT_TIMEOUT_SECONDS, env=env)
                if result.returncode == 0 or attempt == 1:
                    break
                if not _is_retryable_keeper_session_text(result.stdout, result.stderr):
                    break
                _obs.record_metric("commander_retries", 1, stage="transport", outcome="retried")
        except subprocess.TimeoutExpired:
            _obs.record_metric("errors_count", 1, stage="report", outcome="timeout")
            raise CapabilityError(
                reason=(
                    f"keeper {' '.join(_redact_argv(argv))} timed out after "
                    f"{_KEEPER_REPORT_TIMEOUT_SECONDS}s"
                ),
                next_action="inspect Commander session health and retry the report",
            ) from None
        assert result is not None
        if result.returncode != 0:
            _obs.record_metric("errors_count", 1, stage="report", outcome="error")
            from keeper_manifest.auth._config_probe import (  # noqa: PLC0415
                format_missing_commander_config_hint,
                resolve_missing_commander_config_path,
            )

            missing_cfg = resolve_missing_commander_config_path(config_file)
            next_action = "inspect Commander stderr; ensure session is logged in"
            if missing_cfg is not None:
                next_action = (
                    f"{next_action} | [keeper-manifest] "
                    f"{format_missing_commander_config_hint(missing_cfg)}"
                )
            raise CapabilityError(
                reason=f"keeper {' '.join(_redact_argv(argv))} failed (rc={result.returncode})",
                context={
                    "stdout": redact_command_output(
                        argv, (result.stdout or "")[-6000:], extra_secrets=(pwd,)
                    ),
                    "stderr": redact_command_output(
                        argv, (result.stderr or "")[-4000:], extra_secrets=(pwd,)
                    ),
                },
                next_action=next_action,
            )
        return (result.stdout or "").strip()


def run_keeper_passthrough(
    argv: list[str],
    *,
    keeper_bin: str | None,
    config_file: str | None,
    password: str | None,
) -> subprocess.CompletedProcess[str]:
    """Run ``keeper --batch-mode … argv`` and return Commander's raw exit result.

    Used by ``keeper-manifest run`` where non-zero Commander exits are intentional passthrough
    results, not SDK capability failures. Missing local Commander remains a
    capability error because there is no command to delegate to.
    """
    from keeper_manifest.core.errors import CapabilityError

    bin_name = keeper_bin or os.environ.get("KEEPER_BIN", "keeper")
    try:
        if os.sep in bin_name or (os.altsep and os.altsep in bin_name):
            keeper_exe = resolve_safe_keeper_executable(bin_name, explicit_operator_pin=True)
        else:
            keeper_exe = resolve_safe_keeper_executable(bin_name)
    except (FileNotFoundError, ValueError) as exc:
        raise CapabilityError(
            reason=f"keeper CLI not found or refused on PATH (looked up '{bin_name}'): {exc}",
            next_action="install Keeper Commander in a trusted directory or set KEEPER_BIN",
        ) from exc
    base = [os.path.abspath(keeper_exe), "--batch-mode"]
    from keeper_manifest.auth._config_probe import (  # noqa: PLC0415
        format_missing_commander_config_hint,
        resolve_commander_config_env,
        resolve_missing_commander_config_path,
    )

    cfg = resolve_commander_config_env(config_file)
    resolved_cfg = os.path.abspath(os.path.expanduser(cfg)) if cfg else None
    if resolved_cfg:
        base += ["--config", resolved_cfg]
    if argv:
        allowed_top_flags = (["--help"], ["-h"], ["--version"], ["-v"])
        if argv not in allowed_top_flags:
            if argv[0].strip().startswith("-") and not (argv[0] == "--" and len(argv) >= 2):
                raise CapabilityError(
                    reason=(
                        f"keeper-run refuses top-level Commander flag override {argv[0]!r}; "
                        "pass a subcommand instead"
                    ),
                    next_action=(
                        "configure credentials via KEEPER_CONFIG / keeper-manifest options "
                        "instead of top-level Commander flags"
                    ),
                )
            sub_argv = argv[1:] if argv[0] == "--" else argv
            try:
                km_exec.validate_commander_subcommand_argv(sub_argv)
            except ValueError as exc:
                raise CapabilityError(
                    reason=f"keeper-run refuses top-level Commander flag override: {exc}",
                    next_action=(
                        "configure credentials via KEEPER_CONFIG / keeper-manifest options "
                        "instead of top-level Commander flags"
                    ),
                ) from exc
    from keeper_manifest.core.child_cwd import child_env_for_private_cwd  # noqa: PLC0415

    env = child_env_for_private_cwd(os.environ.copy())
    pwd = password or os.environ.get("KEEPER_PASSWORD")
    if pwd:
        env["KEEPER_PASSWORD"] = pwd
    # Separate Commander top-level flags from subcommand flags with `--` when
    # invoking a subcommand so options like `ls -l` are never parsed as
    # abbreviations of `--launched-with-shortcut`/`-lwsc` by Commander.
    passthrough_argv = ["--", *argv] if argv and not argv[0].startswith("-") else list(argv)
    result: _BoundedResult | None = None
    try:
        for attempt in range(2):
            result = _run_bounded(
                base + passthrough_argv, timeout=_KEEPER_REPORT_TIMEOUT_SECONDS, env=env
            )
            if result.returncode == 0 or attempt == 1:
                break
            if not _is_retryable_keeper_session_text(result.stdout, result.stderr):
                break
    except subprocess.TimeoutExpired:
        raise CapabilityError(
            reason=f"keeper {' '.join(_redact_argv(argv))} timed out after {_KEEPER_REPORT_TIMEOUT_SECONDS}s",
            next_action="inspect Commander session health and retry the report",
        ) from None
    assert result is not None
    missing_cfg = (
        resolve_missing_commander_config_path(config_file) if result.returncode != 0 else None
    )
    if missing_cfg is not None and any(
        marker in f"{result.stdout or ''}\n{result.stderr or ''}".casefold()
        for marker in (
            "email:",
            "not logged in",
            "not authenticated",
            "no such file",
            "cannot find",
            "cannot open",
            "unable to open",
            "does not exist",
            "missing",
        )
    ):
        hint = f"\n[keeper-manifest] note: {format_missing_commander_config_hint(missing_cfg)}\n"
        result = _BoundedResult(
            args=result.args,
            returncode=result.returncode,
            stdout=result.stdout,
            stderr=(result.stderr or "") + hint,
        )
    return cast("subprocess.CompletedProcess[str]", result)
