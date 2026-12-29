"""Commander library (SDK) provider - gated implementation.

:public: ``CommanderLibraryProvider`` is exported for preview/testing only.
:internal: Runtime promotion remains operator-gated; helper functions are not
stable API.

Library-provider gated path - DO NOT wire as production provider without operator approval.

This module defines :class:`CommanderLibraryProvider`, a native-library
counterpart to :class:`~keeper_manifest.providers.commander_service.CommanderServiceProvider`
(the current production-oriented Commander Service Mode REST + adapter stack).

All methods raise :exc:`NotImplementedError` by default. Setting
``KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE=1`` enables the reviewable SDK-backed implementation while
leaving the production provider selection unchanged.

Cross-reference: production interface today lives in
``keeper_manifest/providers/commander_service.py`` (:class:`CommanderServiceProvider`).
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.errors import CapabilityError, OwnershipError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord, Provider
from keeper_manifest.core.normalize import to_pam_import_json
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact_command_output
from keeper_manifest.providers._commander_facade import (
    keeper_api_module,
    keeper_params_class,
    keeper_vault_module,
    pam_project_extend_command_class,
    pam_project_import_command_class,
    pam_project_kcm_cleanup_command_class,
    pam_project_kcm_import_command_class,
    record_remove_command_class,
)
from keeper_manifest.providers._write_leases import (
    acquire_write_lease,
    consume_write_lease,
    params_tenant_context,
    require_verified_owner_flag,
)
from keeper_manifest.providers.commander_cli import (
    _detect_unsupported_capabilities,
    _rotation_apply_is_enabled,
)
from keeper_manifest.providers.commander_service import (
    _keeper_uid_from_result,
    _live_record_from_row,
)
from keeper_manifest.providers.service_client import CommanderServiceClient

_PROMOTION_GATE_CONDITIONS = [
    "E2E Path B (anonymised fixture) green",
    "E2E Path C (live tenant) green on at least 1 tenant pair",
    "CommanderLibraryProvider unit tests passing with mocked keepercommander",
    "AGENTS.md Library-provider section updated",
]

_LIBRARY_LIVE_ENV = "KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE"
_SCAFFOLD_ERROR = (
    "CommanderLibraryProvider scaffold not yet promoted to live default. "
    "Set KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE=1 to enable (operator nod required first; "
    "see docs/capabilities/CAPABILITY_STATUS.md)."
)


class _CommanderSdkAdapter:
    def __init__(self, *, config_file: str | None, timeout: int) -> None:
        self.config_file = config_file
        self.timeout = timeout
        self._params: Any | None = None

    def discover(self) -> list[LiveRecord]:
        params = self._sync_down(record_types=True)
        rows = [_row_from_cached_record(params, uid, row) for uid, row in _record_cache(params)]
        return [record for row in rows if (record := _live_record_from_row(row)) is not None]

    def apply_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool,
        manifest_source: dict[str, Any],
    ) -> list[ApplyOutcome]:
        outcomes: list[ApplyOutcome] = []
        ordered = plan.ordered()
        create_update = [c for c in ordered if c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)]
        if create_update:
            if not manifest_source:
                raise CapabilityError(
                    reason=(
                        "CommanderLibraryProvider SDK apply requires manifest_source for "
                        "create/update rows"
                    ),
                    next_action=(
                        "construct CommanderLibraryProvider with the loaded manifest_source "
                        "or use dry-run planning only"
                    ),
                )
            result = self._apply_pam_project(
                plan,
                manifest_source,
                dry_run=dry_run,
                has_existing=any(c.kind is ChangeKind.UPDATE for c in create_update),
            )
            created_uid = _keeper_uid_from_result(result) if isinstance(result, Mapping) else None
            for change in create_update:
                keeper_uid = change.keeper_uid or (created_uid or "" if not dry_run else "")
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action=str(change.kind),
                        details={"dry_run": dry_run, "transport": "keepercommander-sdk"},
                    )
                )

        for change in [c for c in ordered if c.kind is ChangeKind.DELETE]:
            if not dry_run and change.keeper_uid:
                self._delete_record(change.keeper_uid)
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="delete",
                    details={"dry_run": dry_run, "transport": "keepercommander-sdk"},
                )
            )

        for change in plan.conflicts:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or ""},
                )
            )
        for change in plan.noops:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                )
            )
        return outcomes

    def unsupported_capabilities(self, manifest: Any = None) -> list[str]:
        return _detect_unsupported_capabilities(
            manifest or {},
            allow_nested_rotation=_rotation_apply_is_enabled(),
        )

    def check_tenant_bindings(self, manifest: Any = None) -> list[str]:  # noqa: ARG002
        return []

    def _params_or_login(self) -> Any:
        if self._params is not None:
            return self._params
        try:
            api = keeper_api_module()
            KeeperParams = keeper_params_class()
        except CapabilityError as exc:
            raise CapabilityError(
                reason=f"keepercommander SDK unavailable: {exc.reason}",
                next_action=(
                    "install keepercommander>=18.0.0,<19 before enabling "
                    "KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE"
                ),
            ) from exc

        params = (
            KeeperParams(config_filename=self.config_file) if self.config_file else KeeperParams()
        )
        token = getattr(params, "session_token", "") or ""
        if not token and not sys.stdin.isatty():
            raise CapabilityError(
                reason="Commander SDK session has no token in a non-interactive context",
                next_action=(
                    "run keeper login interactively first, or provide a Commander config "
                    "with a valid session token"
                ),
            )
        api.login(params)
        self._params = params
        return params

    def _sync_down(self, *, record_types: bool = False) -> Any:
        params = self._params_or_login()
        api = keeper_api_module()

        try:
            api.sync_down(params, record_types=record_types)
        except TypeError:
            api.sync_down(params)
        return params

    def _apply_pam_project(
        self,
        plan: Plan,
        manifest_source: dict[str, Any],
        *,
        dry_run: bool,
        has_existing: bool,
        project_subcommand: str | None = None,
        command_kwargs: Mapping[str, Any] | None = None,
        resources_folder: str | None = None,
        users_folder: str | None = None,
    ) -> Mapping[str, Any]:
        params = self._params_or_login()
        subcommand = project_subcommand or ("extend" if has_existing else "import")
        try:
            if subcommand in {"import", "extend"}:
                payload = to_pam_import_json(manifest_source)
                with km_fs.private_temp_root(prefix=".km-pam-") as tmp_root:
                    temp_path = km_fs.write_text_atomic(
                        tmp_root,
                        "pam-project.json",
                        json.dumps(payload, indent=2),
                        mode=0o600,
                        label="commander sdk pam project payload",
                    )
                    if subcommand == "extend":
                        extra = dict(command_kwargs or {})
                        config_uid = _resolve_pam_extend_config_uid(
                            plan=plan,
                            manifest_source=manifest_source,
                            payload=payload,
                            command_kwargs=extra,
                        )
                        extend_kwargs: dict[str, Any] = {
                            "config": config_uid,
                            "file_name": str(temp_path),
                            "dry_run": dry_run,
                        }
                        res_folder = resources_folder or extra.get("resources_folder")
                        usr_folder = users_folder or extra.get("users_folder")
                        if res_folder:
                            extend_kwargs["resources_folder"] = str(res_folder)
                        if usr_folder:
                            extend_kwargs["users_folder"] = str(usr_folder)
                        result = pam_project_extend_command_class()().execute(
                            params,
                            **extend_kwargs,
                        )
                    else:
                        result = pam_project_import_command_class()().execute(
                            params,
                            project_name=plan.manifest_name,
                            file_name=str(temp_path),
                            dry_run=dry_run,
                        )
            elif subcommand in {"kcm-import", "kcm-cleanup"}:
                from keeper_manifest.providers.commander_version import (
                    supports_pam_project_kcm_commands,
                )

                if not supports_pam_project_kcm_commands():
                    raise CapabilityError(
                        reason=(
                            "PAM project KCM helpers are unavailable: keepercommander is "
                            "missing kcm-import/kcm-cleanup support (requires 18.0.9+)"
                        ),
                        next_action="upgrade with pip install -U 'keepercommander>=18.0.9,<19'",
                    )
                kwargs = dict(command_kwargs or {})
                if subcommand == "kcm-import":
                    kwargs.setdefault("project_name", plan.manifest_name)
                    kwargs.setdefault("dry_run", dry_run)
                    result = pam_project_kcm_import_command_class()().execute(params, **kwargs)
                else:
                    kwargs.setdefault("dry_run", dry_run)
                    result = pam_project_kcm_cleanup_command_class()().execute(params, **kwargs)
            else:
                raise CapabilityError(
                    reason=f"unsupported PAM project helper subcommand: {subcommand}",
                    next_action="use import, extend, kcm-import, or kcm-cleanup",
                )
            return result if isinstance(result, Mapping) else {}
        except CapabilityError:
            raise
        except Exception as exc:
            safe_exc = redact_command_output(None, str(exc))
            raise CapabilityError(
                reason=f"Commander SDK pam project apply failed: {type(exc).__name__}: {safe_exc}",
                next_action="inspect Commander SDK output and retry after fixing the manifest",
            ) from None

    def _delete_record(self, keeper_uid: str) -> None:
        params = self._params_or_login()
        owners = getattr(params, "record_owner_cache", None)
        owner_ok = require_verified_owner_flag(owners, keeper_uid)
        if not owner_ok:
            raise OwnershipError(
                reason=f"Commander SDK record delete refused: native ownership is unverified for {keeper_uid!r}",
                next_action="delete only records owned by the authenticated account",
            )
        tenant_id, mc_context_id = params_tenant_context(params)
        cache = getattr(params, "record_cache", None)
        cached_row = cache.get(keeper_uid) if isinstance(cache, Mapping) else None
        revision = str(
            (cached_row.get("revision") if isinstance(cached_row, Mapping) else None)
            or "verified-owner"
        )
        _verified, lease = acquire_write_lease(
            [{"uid": keeper_uid, "title": keeper_uid}],
            id_key=lambda item: str(item["uid"]),
            name_key=lambda item: str(item["title"]),
            action="delete",
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            resource_type="record",
            observed_revision=revision,
            owner_proof=owner_ok,
            target_id=keeper_uid,
            entity_label="record",
        )
        try:
            RecordRemoveCommand = record_remove_command_class()
        except CapabilityError as exc:
            raise CapabilityError(
                reason="Commander SDK record delete command is unavailable",
                next_action="upgrade keepercommander or use CommanderServiceProvider for deletes",
            ) from exc
        tenant_id, mc_context_id = params_tenant_context(params)
        consume_write_lease(
            lease,
            target_id=keeper_uid,
            action="delete",
            tenant_id=tenant_id,
            mc_context_id=mc_context_id,
            observed_revision=revision,
        )
        RecordRemoveCommand().execute(params, record=keeper_uid, force=True)


def _record_cache(params: Any) -> list[tuple[str, Any]]:
    cache = getattr(params, "record_cache", None) or {}
    if isinstance(cache, Mapping):
        return [(str(uid), row) for uid, row in cache.items()]
    return []


def _row_from_cached_record(params: Any, uid: str, cached: Any) -> dict[str, Any]:
    try:
        vault = keeper_vault_module()
        record = vault.KeeperRecord.load(params, uid)
    except Exception:  # noqa: BLE001 - intentional broad catch: SDK record load fallback to cache
        record = cached
    if isinstance(record, Mapping):
        row = dict(record)
    else:
        row = {
            "keeper_uid": getattr(record, "record_uid", None)
            or getattr(record, "uid", None)
            or uid,
            "title": getattr(record, "title", None) or uid,
            "record_type": getattr(record, "record_type", None)
            or getattr(record, "type", None)
            or getattr(cached, "record_type", None),
            "custom": getattr(record, "custom", None) or getattr(record, "custom_fields", None),
            "fields": getattr(record, "fields", None),
        }
    row.setdefault("keeper_uid", row.get("record_uid") or row.get("uid") or uid)
    row.setdefault("title", row.get("name") or row.get("record_title") or uid)
    row.setdefault("record_type", row.get("type") or row.get("resource_type") or "login")
    return row


_PAM_CONFIG_UID_RE = re.compile(r"^[A-Za-z0-9_-]{22}$")


def _first_pam_config_name(payload: Mapping[str, Any]) -> str | None:
    """Return a canonical 22-character PAM configuration UID; refuse name/title fallbacks."""
    configs = payload.get("pam_configuration")
    entries: list[Mapping[str, Any]] = []
    if isinstance(configs, Mapping):
        entries = [configs]
    elif isinstance(configs, list):
        entries = [item for item in configs if isinstance(item, Mapping)]
    if len(entries) > 1:
        raise CapabilityError(
            reason="multiple pam_configuration entries present; explicit canonical config UID required",
            next_action="specify a single canonical 22-character PAM configuration UID for extend",
        )
    if entries:
        first = entries[0]
        raw_uid = first.get("keeper_uid") or first.get("uid") or first.get("config_uid")
        if isinstance(raw_uid, str) and _PAM_CONFIG_UID_RE.fullmatch(raw_uid.strip()):
            return raw_uid.strip()
    return None


def _resolve_pam_extend_config_uid(
    *,
    plan: Plan,
    manifest_source: Mapping[str, Any],
    payload: Mapping[str, Any],
    command_kwargs: Mapping[str, Any],
) -> str:
    candidates: set[str] = set()
    for key in ("config", "config_uid", "pam_config_uid"):
        raw = command_kwargs.get(key)
        if raw not in (None, ""):
            text = str(raw).strip()
            if not _PAM_CONFIG_UID_RE.fullmatch(text):
                raise CapabilityError(
                    reason=(
                        f"Commander SDK pam project extend requires a canonical 22-character "
                        f"PAM configuration UID (got {key}={text!r})"
                    ),
                    next_action="supply the canonical 22-character PAM configuration UID instead of a name",
                )
            candidates.add(text)

    for change in plan.changes:
        if change.resource_type in {"pam_configuration", "pam_config"} and change.keeper_uid:
            kuid = str(change.keeper_uid).strip()
            if _PAM_CONFIG_UID_RE.fullmatch(kuid):
                candidates.add(kuid)

    src_configs = manifest_source.get("pam_configurations")
    if isinstance(src_configs, list):
        src_maps = [item for item in src_configs if isinstance(item, Mapping)]
        if len(src_maps) > 1 and not candidates:
            raise CapabilityError(
                reason="Commander SDK pam project extend is ambiguous across multiple pam_configurations",
                next_action="target a single canonical 22-character PAM configuration UID",
            )
        for item in src_maps:
            for key in ("keeper_uid", "uid", "config_uid"):
                val = item.get(key)
                if isinstance(val, str) and _PAM_CONFIG_UID_RE.fullmatch(val.strip()):
                    candidates.add(val.strip())

    payload_uid = _first_pam_config_name(payload)
    if payload_uid is not None:
        candidates.add(payload_uid)

    if len(candidates) > 1:
        raise CapabilityError(
            reason="Commander SDK pam project extend found conflicting PAM configuration UIDs",
            next_action="re-plan from live state so a single canonical PAM configuration UID is used",
        )
    if len(candidates) == 1:
        return next(iter(candidates))

    raise CapabilityError(
        reason=(
            "Commander SDK pam project extend requires a canonical 22-character PAM "
            "configuration UID; refusing name-only extend"
        ),
        next_action="re-plan against live PAM state so the target pam_configuration carries keeper_uid",
    )


class CommanderLibraryProvider(Provider):
    """Commander SDK provider - interface locked to CommanderServiceProvider.

    Library-provider gated implementation - wire after operator nod. Methods
    mirror :class:`~keeper_manifest.providers.commander_service.CommanderServiceProvider`;
    the SDK body is available only when ``KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE``
    is set.
    """

    def __init__(
        self,
        base_url: str = "http://localhost:4020",
        api_key: str | None = None,
        timeout: int = 300,
        *,
        manifest_source: dict[str, Any] | None = None,
        folder_uid: str | None = None,
        client: CommanderServiceClient | None = None,
    ) -> None:
        """Gated SDK path - wire after operator nod.

        Signature matches :meth:`CommanderServiceProvider.__init__`.
        """
        if not os.environ.get("KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE"):
            raise NotImplementedError(_SCAFFOLD_ERROR)
        self.base_url = base_url
        self.api_key = api_key
        self.timeout = timeout
        self._manifest_source = manifest_source or {}
        from keeper_manifest.auth._config_probe import (  # noqa: PLC0415
            resolve_commander_config_env,
        )

        self._adapter: Any = client or _CommanderSdkAdapter(
            config_file=resolve_commander_config_env(),
            timeout=timeout,
        )

    def discover(self) -> list[LiveRecord]:
        """Gated SDK path - wire after operator nod.

        Signature matches :meth:`CommanderServiceProvider.discover`.
        """
        if not os.environ.get("KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE"):
            raise NotImplementedError(_SCAFFOLD_ERROR)
        return list(self._adapter.discover())

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Gated SDK path - wire after operator nod.

        Signature matches :meth:`CommanderServiceProvider.apply_plan`.
        """
        if not os.environ.get("KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE"):
            raise NotImplementedError(_SCAFFOLD_ERROR)
        try:
            return list(
                self._adapter.apply_plan(
                    plan,
                    dry_run=dry_run,
                    manifest_source=self._manifest_source,
                )
            )
        except TypeError:
            return list(self._adapter.apply_plan(plan, dry_run=dry_run))

    def unsupported_capabilities(self, manifest: Any = None) -> list[str]:
        """Gated SDK path - wire after operator nod.

        Signature matches :meth:`CommanderServiceProvider.unsupported_capabilities`.
        """
        if not os.environ.get("KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE"):
            raise NotImplementedError(_SCAFFOLD_ERROR)
        if hasattr(self._adapter, "unsupported_capabilities"):
            return list(self._adapter.unsupported_capabilities(manifest))
        source = manifest if manifest is not None else self._manifest_source
        return _detect_unsupported_capabilities(
            source,
            allow_nested_rotation=_rotation_apply_is_enabled(),
        )

    def check_tenant_bindings(self, manifest: Any = None) -> list[str]:  # noqa: ARG002
        """Gated SDK path - wire after operator nod.

        Signature matches :meth:`CommanderServiceProvider.check_tenant_bindings`.
        """
        if not os.environ.get("KEEPER_MANIFEST_LIBRARY_PROVIDER_LIVE"):
            raise NotImplementedError(_SCAFFOLD_ERROR)
        if hasattr(self._adapter, "check_tenant_bindings"):
            return list(self._adapter.check_tenant_bindings(manifest))
        return []


__all__ = ["_PROMOTION_GATE_CONDITIONS", "CommanderLibraryProvider"]
