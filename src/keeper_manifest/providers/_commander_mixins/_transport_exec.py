"""In-process command execution mixin for Commander transport."""

from __future__ import annotations

import contextlib
import io
import logging
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

import keeper_manifest.providers._commander_mixins.transport as _transport_mod
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.redact import _redact_argv, redact_command_output
from keeper_manifest.providers._commander.transport_helpers import (
    _STDERR_TAIL_BYTES,
    _STDOUT_TAIL_BYTES,
    _build_ls_in_process_argv,
    _build_record_get_in_process_argv,
    _in_process_share_command_failed,
    _make_pam_gateway_command_instance,
    _make_vault_command_instance,
    _parse_secrets_manager_share_argv,
    _prepare_share_or_vault_argv,
    _share_command_action,
    _stderr_shows_rotation_set_record_rotation_http_500,
    _write_command_result,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _assert_pam_scaffold_shared_folder,
    _pam_shared_folder_owner_uids,
    _parse_pam_project_args,
)
from keeper_manifest.providers._commander_facade import (
    commander_attr,
    keeper_api_module,
    keeper_vault_module,
    ksm_command_class,
    pam_gateway_list_command_class,
    pam_project_extend_command_class,
    pam_project_import_command_class,
    pam_project_kcm_cleanup_command_class,
    pam_project_kcm_import_command_class,
)
from keeper_manifest.providers._commander_mixins.transport_service_mode import (
    _ServiceModeTransportMixin,
)
from keeper_manifest.providers._commander_pace import (
    sync_down_coalesced,
)
from keeper_manifest.providers._gateway._contracts_ksm import _verify_ksm_app_owned

if TYPE_CHECKING:
    pass

_ORIG_MAKE_VAULT_CMD = _make_vault_command_instance


class _TransportExecMixin(_ServiceModeTransportMixin):
    """Mixin providing in-process execution handlers for Commander commands."""

    if TYPE_CHECKING:
        _stub_vault_sync_entry: tuple[Any, Any, float] | None

        def _get_keeper_params(self) -> Any: ...
        def _with_keeper_session_refresh(self, operation: Any) -> Any: ...
        def _context_identity_for_params(
            self, params: Any = None, *, target_mc: str | None = None
        ) -> Any: ...
        def _scrub_cmd_text(self, args: list[str] | None, text: str) -> str: ...
        def _in_process_read_sync_ttl(self) -> float: ...
        def _ensure_vault_synced(
            self, params: Any = None, *, force: bool = False, ttl_seconds: float | None = None
        ) -> bool: ...
        def _has_fresh_in_process_vault_cache(self, params: Any, *, ttl_seconds: float) -> bool: ...

    def _run_pam_config_new_in_process(self: Any, args: list[str]) -> str:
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
            PAMConfigurationNewCommand = commander_attr(
                "keepercommander.commands.discoveryrotation", "PAMConfigurationNewCommand"
            )

            def run_once() -> str:
                command = PAMConfigurationNewCommand()
                params = self._get_keeper_params()
                if getattr(params, "root_folder", None) is None and getattr(
                    params, "session_token", None
                ):
                    import sys as _sys  # noqa: PLC0415

                    _kc_api: Any = _sys.modules.get("keepercommander.api")
                    if _kc_api is None or not hasattr(_kc_api, "sync_down"):
                        _kc_api = keeper_api_module()  # noqa: PLC0415
                    _kc_api.sync_down(params)
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                    kwargs = vars(command.get_parser().parse_args(args[3:]))
                    result = command.execute(params, **kwargs)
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

    def _run_vault_command_in_process(self: Any, args: list[str]) -> str:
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

    def _run_secrets_manager_share_in_process(self: Any, args: list[str]) -> str:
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

            api = keeper_api_module()
            KSMCommand = ksm_command_class()

            params = self._get_keeper_params()
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            api.sync_down(params)
            _verify_ksm_app_owned(
                params,
                KSMCommand,
                app_uid,
                label="secrets-manager share",
                require_command_identity=True,
            )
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
        except (CapabilityError, OwnershipError):
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper {argv_str} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_secrets_manager_app_list_in_process(self: Any, args: list[str]) -> str:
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
            api = keeper_api_module()
            KSMCommand = ksm_command_class()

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
        except (CapabilityError, OwnershipError):
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper {argv_str} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_list_in_process(self: Any, args: list[str]) -> str:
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
                api = keeper_api_module()

                api.sync_down(params)
                # PAMGatewayListCommand reads enterprise-managed gateway
                # records which are populated by query_enterprise, not just
                # sync_down. Without this call the gateway list returns empty
                # JSON even when gateways are present, causing reference-
                # existing lookups to fail with "gateway not found".
                try:
                    api.query_enterprise(params)
                except PermissionError:
                    raise
                except (CapabilityError, AttributeError, TypeError, OSError):
                    pass
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    if args[:3] == ["pam", "gateway", "list"]:
                        PAMGatewayListCommand = pam_gateway_list_command_class()

                        result = PAMGatewayListCommand().execute(params, format="json")
                    elif args[:3] == ["pam", "config", "list"]:
                        PAMConfigurationListCommand = commander_attr(
                            "keepercommander.commands.discoveryrotation",
                            "PAMConfigurationListCommand",
                        )

                        result = PAMConfigurationListCommand().execute(params, format="json")
                    else:
                        PAMListRecordRotationCommand = commander_attr(
                            "keepercommander.commands.discoveryrotation",
                            "PAMListRecordRotationCommand",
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
        except (CapabilityError, OwnershipError):
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper {' '.join(args)} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_gateway_in_process(self: Any, args: list[str]) -> str:
        """Run ``pam gateway new/edit/remove`` via Commander's command classes."""
        subcmd = args[2]
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            api = keeper_api_module()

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

    def _run_pam_connection_edit_in_process(self: Any, args: list[str]) -> str:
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
            api = keeper_api_module()
            PAMConnectionEditCommand = commander_attr(
                "keepercommander.commands.tunnel_and_connections", "PAMConnectionEditCommand"
            )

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

    def _run_pam_rbi_edit_in_process(self: Any, args: list[str]) -> str:
        """Run ``pam rbi edit <FLAGS> <RECORD_UID>`` in-process.

        Mirrors ``_run_pam_connection_edit_in_process``: subprocess invocation
        hits ``User(Email):`` because the macOS Commander bundle is 17.x.
        PAMRbiEditCommand lives in ``tunnel_and_connections``.
        """
        stdout = ""
        stderr = ""

        def run_once() -> str:
            nonlocal stdout, stderr
            api = keeper_api_module()
            PAMRbiEditCommand = commander_attr(
                "keepercommander.commands.tunnel_and_connections", "PAMRbiEditCommand"
            )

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

    def _run_pam_project_in_process(self: Any, args: list[str]) -> str:
        """Run ``pam project`` apply and KCM helper verbs in-process."""
        subcmd = args[2]
        import_verbs = {"import", "extend", "update"}
        parsed = _parse_pam_project_args(args[3:]) if subcmd in import_verbs else None
        is_mutating_project = subcmd in import_verbs and not bool(
            parsed and parsed.get("dry_run", False)
        )

        stdout = ""
        stderr = ""

        def _verify_pam_project_attempt(params: Any) -> None:
            """Reprove folder ownership and exact config UID on the actual session."""
            assert parsed is not None
            api = keeper_api_module()  # noqa: PLC0415

            api.sync_down(params)
            if subcmd == "extend":
                res_uid = str(parsed.get("resources_folder") or "").strip()
                usr_uid = str(parsed.get("users_folder") or "").strip()
                if not res_uid or not usr_uid:
                    raise OwnershipError(
                        reason="PAM project extend requires explicit owned resources and users folder UIDs"
                    )
                if res_uid == usr_uid:
                    raise OwnershipError(reason="PAM scaffold resources and users must be distinct")
                owner_uids = _pam_shared_folder_owner_uids(params, api)
                for uid in (res_uid, usr_uid):
                    _assert_pam_scaffold_shared_folder(
                        params,
                        uid,
                        owner_uids=owner_uids,
                        allow_shared_members=True,
                    )
            if subcmd in {"extend", "update"}:
                config_uid = str(parsed.get("config") or "").strip()
                if not config_uid:
                    raise CapabilityError(
                        reason=f"PAM project {subcmd} requires an exact verified configuration UID"
                    )
                record_cache = getattr(params, "record_cache", None)
                if not isinstance(record_cache, Mapping) or config_uid not in record_cache:
                    raise CapabilityError(
                        reason=(
                            f"PAM project {subcmd} requires an exact configuration UID present in "
                            "the active session; refusing name-only lookup"
                        )
                    )
                vault = keeper_vault_module()  # noqa: PLC0415
                load_pam_record = commander_attr(
                    "keepercommander.commands.pam_import.record_loader", "load_pam_record"
                )

                cfg_rec = load_pam_record(params, config_uid)
                if not (
                    cfg_rec
                    and isinstance(cfg_rec, vault.TypedRecord)
                    and getattr(cfg_rec, "version", None) == 6
                    and getattr(cfg_rec, "record_uid", None) == config_uid
                ):
                    raise CapabilityError(
                        reason=(
                            f"PAM project {subcmd} configuration selector did not match an exact "
                            "version-6 PAM configuration UID"
                        )
                    )
            elif subcmd == "import":
                project_name = str(parsed.get("name") or "").strip()
                folders = getattr(params, "folder_cache", None)
                if not isinstance(folders, Mapping):
                    raise CapabilityError(
                        reason="PAM import native folder authority is unavailable"
                    )
                if project_name:
                    import_owner_uids: dict[str, str] | None = None

                    def _find_child(parent: str, name: str, *, shared: bool) -> str | None:
                        nonlocal import_owner_uids
                        matches = [
                            (uid, node)
                            for uid, node in folders.items()
                            if (getattr(node, "parent_uid", None) or "") == parent
                            and str(getattr(node, "name", "")).casefold() == name.casefold()
                        ]
                        if len(matches) > 1:
                            raise OwnershipError(reason=f"ambiguous PAM scaffold folder '{name}'")
                        if not matches:
                            return None
                        uid, node = matches[0]
                        if not isinstance(uid, str) or not uid or getattr(node, "uid", None) != uid:
                            raise CapabilityError(reason="PAM scaffold folder identity unavailable")
                        if shared:
                            if import_owner_uids is None:
                                import_owner_uids = _pam_shared_folder_owner_uids(params, api)
                            _assert_pam_scaffold_shared_folder(
                                params, uid, owner_uids=import_owner_uids
                            )
                        elif getattr(node, "type", None) != "user_folder":
                            raise OwnershipError(reason="PAM scaffold parent is shared or foreign")
                        return uid

                    root = _find_child("", "PAM Environments", shared=False)
                    project = _find_child(root, project_name, shared=False) if root else None
                    if project:
                        _find_child(project, f"{project_name} - Resources", shared=True)
                        _find_child(project, f"{project_name} - Users", shared=True)

        def run_once() -> str:
            nonlocal stdout, stderr
            params = self._get_keeper_params()
            if is_mutating_project:
                _verify_pam_project_attempt(params)
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            err_log_handler = logging.StreamHandler(buf_err)
            err_log_handler.setLevel(logging.WARNING)
            root_logger = logging.getLogger()
            root_logger.addHandler(err_log_handler)
            try:
                with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                    if subcmd == "import":
                        PAMProjectImportCommand = pam_project_import_command_class()

                        assert parsed is not None
                        cmd = PAMProjectImportCommand()
                        cmd.execute(
                            params,
                            project_name=parsed.get("name"),
                            file_name=parsed.get("file"),
                            dry_run=parsed.get("dry_run", False),
                        )
                    elif subcmd == "extend":
                        PAMProjectExtendCommand = pam_project_extend_command_class()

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
                    elif subcmd == "update":
                        PAMProjectUpdateCommand = commander_attr(
                            "keepercommander.commands.pam_import.update",
                            "PAMProjectUpdateCommand",
                        )

                        assert parsed is not None
                        cmd = PAMProjectUpdateCommand()
                        cmd.execute(
                            params,
                            config=parsed.get("config"),
                            file_name=parsed.get("file"),
                            dry_run=parsed.get("dry_run", False),
                            yes=True,
                            skip_attachments=True,
                        )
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
                            PAMProjectKCMImportCommand = pam_project_kcm_import_command_class()

                            cmd = PAMProjectKCMImportCommand()
                        else:
                            PAMProjectKCMCleanupCommand = pam_project_kcm_cleanup_command_class()

                            cmd = PAMProjectKCMCleanupCommand()
                        parsed_kcm = vars(cmd.get_parser().parse_args(args[3:]))
                        cmd.execute(params, **parsed_kcm)
            finally:
                stdout = buf_out.getvalue()
                stderr = buf_err.getvalue()
                root_logger.removeHandler(err_log_handler)
            return stdout

        try:
            # Never replay mutating import/extend calls on session refresh:
            # destination ownership proof is tied to one session attempt and
            # uncertain writes must not be retried automatically.
            if is_mutating_project:
                return run_once()
            return self._with_keeper_session_refresh(run_once)
        except (CapabilityError, OwnershipError):
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper pam project {subcmd} failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_pam_rotation_edit_in_process(self: Any, args: list[str]) -> str:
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
                api = keeper_api_module()
                PAMCreateRecordRotationCommand = commander_attr(
                    "keepercommander.commands.discoveryrotation",
                    "PAMCreateRecordRotationCommand",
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

    def _ensure_in_process_vault_read_synced(self: Any, params: Any) -> bool:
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
        api = keeper_api_module()  # noqa: PLC0415

        if hasattr(api, "sync_down"):
            api.sync_down(params)
        self._stub_vault_sync_entry = (params, ctx.cache_key, time.monotonic())
        self._vault_synced = True
        _record_obs_metric("sync_down_executed", 1, stage="sync_down", outcome="ok")
        _record_obs_metric("cache_misses", 1, stage="sync_down", outcome="cache_miss")
        return True

    def _run_ls_in_process(self: Any, args: list[str]) -> str:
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
                FolderListCommand = commander_attr(
                    "keepercommander.commands.folder",
                    "FolderListCommand",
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
        except (CapabilityError, OwnershipError):
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper ls failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc

    def _run_record_get_in_process(self: Any, args: list[str]) -> str:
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
                api = keeper_api_module()
                RecordGetUidCommand = commander_attr(
                    "keepercommander.commands.record",
                    "RecordGetUidCommand",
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

                        setattr(api, "get_record_shares", _skip_hydrated_single_share)
                        try:
                            result = cmd.execute(params, **parsed)
                        finally:
                            setattr(api, "get_record_shares", orig_get_shares)
                    elif teams_unhydrated and callable(orig_get_shares):

                        def _paced_single_share(
                            call_params: Any,
                            record_uids: Any,
                            *s_args: Any,
                            **s_kwargs: Any,
                        ) -> Any:
                            _transport_mod.pace_before_commander_api()
                            return orig_get_shares(
                                call_params, list(record_uids), *s_args, **s_kwargs
                            )

                        setattr(api, "get_record_shares", _paced_single_share)
                        try:
                            result = cmd.execute(params, **parsed)
                        finally:
                            setattr(api, "get_record_shares", orig_get_shares)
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
        except (CapabilityError, OwnershipError):
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"in-process keeper get failed: {type(exc).__name__}: {exc}",
                context={
                    "stdout": stdout[-_STDOUT_TAIL_BYTES:],
                    "stderr": stderr[-_STDERR_TAIL_BYTES:],
                },
                next_action="inspect the Commander output above and retry",
            ) from exc
