"""Mixin — pam_core resource family of CommanderCliProvider.

Private implementation module. Not a public API.
"""

from __future__ import annotations

import json
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError, CollisionError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord
from keeper_manifest.core.metadata import (
    encode_marker,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.vault_models import (
    VAULT_SUPPORTED_RECORD_TYPES,
    normalize_vault_record_type,
)
from keeper_manifest.providers._commander.enterprise import (
    _enterprise_manifest_from_commander_rows,
)
from keeper_manifest.providers._commander.rotation import (
    _rotation_apply_is_enabled,
    _rotation_settings_from_readback,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _entry_uid_by_name,
    _field_drift,
    _has_existing,
    _load_json,
    _merge_rbi_dag_options_into_pam_settings,
    _pam_configuration_uid_ref,
    _payload_for_extend,
    _record_from_get,
    _reference_existing_pam_configs,
    _uses_reference_existing,
)
from keeper_manifest.providers._commander_mixins._shared import (
    _ensure_keepercommander_version_for_apply,
)
from keeper_manifest.providers.commander_cli import (
    _KSM_APP_RESOURCE_TYPE,
    _KSM_BLOCKS,
    LOGGER,
    _checkpoint_manifest_hash,
    _checkpoint_uid,
    _commander_mc_dict_to_sdk_row,
    _db_proxy_post_import_argvs,
    _db_proxy_tunnel_settings_for_uid_ref,
    _ensure_pam_workflow_config_commands_available,
    _index_live_records_for_title_matching,
    _live_matches_by_identity,
    _manifest_source_dict,
    _manifest_source_is_epm,
    _manifest_source_is_epm_policy,
    _manifest_source_is_gateway_ha,
    _manifest_source_is_pam_extended,
    _manifest_source_is_privileged_access,
    _manifest_source_is_saas_rotation,
    _manifest_source_is_sharing,
    _manifest_source_is_vault,
    _manifest_source_is_workflow,
    _nested_rotation_user_targets,
    _pam_database_db_proxy_apply_gate,
    _preview_post_import_tuning_argvs,
    _preview_rotation_argvs_by_ref,
    _resolve_post_import_tuning_argvs,
)

if TYPE_CHECKING:
    pass


# ── MODULE-LEVEL HELPERS ────────────────────────────────────────────────────────


def utc_timestamp() -> str:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m.utc_timestamp()  # type: ignore[no-any-return]


def to_pam_import_json(source: Any) -> dict[str, Any]:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m.to_pam_import_json(source)  # type: ignore[no-any-return]


def _detect_unsupported_capabilities(
    manifest: Any, *, allow_nested_rotation: bool = False
) -> list[str]:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._detect_unsupported_capabilities(
        manifest, allow_nested_rotation=allow_nested_rotation
    )  # type: ignore[no-any-return]


def _supports_pam_project_export() -> bool:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._supports_pam_project_export()  # type: ignore[no-any-return]


def _supports_rotation_info_json() -> bool:
    """Proxy — delegates to commander_cli so tests can monkeypatch there."""
    import keeper_manifest.providers.commander_cli as _cli_m  # noqa: PLC0415

    return _cli_m._supports_rotation_info_json()  # type: ignore[no-any-return]


class _PamCoreMixin:
    """Method carrier — pam_core resource family."""

    if TYPE_CHECKING:
        # Instance attrs
        _apply_manifest_path: str | None
        _folder_uid: str | None
        last_resolved_folder_uid: str | None
        last_resolved_users_folder_uid: str | None
        _resolved_resources_folder_uid: str | None
        _keeper_params: Any | None
        _manifest_name: str | None
        _manifest_source: dict[str, Any]

        # Cross-mixin methods (transport)
        def _get_keeper_params(self) -> Any: ...
        def _invalidate_keeper_params(self) -> None: ...
        def _run_cmd(self, args: list[str]) -> str: ...
        def _run_enterprise_info_cmd(
            self,
            args: list[str],
            *,
            command: str,
            mc_params: Any | None = None,
        ) -> str: ...
        def _with_mc_context(self, mc: str | int, fn: Any) -> Any: ...
        def _run_pam_gateway_in_process(self, args: list[str]) -> str: ...
        def _with_keeper_session_refresh(self, fn: Any, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (vault)
        def _apply_pam_user_saas_plugins(self, *a: Any, **kw: Any) -> Any: ...
        def _apply_resource_attachments(self, *a: Any, **kw: Any) -> Any: ...
        def _apply_rotation_scripts(self, *a: Any, **kw: Any) -> Any: ...
        def _apply_rotation_settings(self, *a: Any, **kw: Any) -> Any: ...
        def _apply_vault_plan(self, *a: Any, **kw: Any) -> Any: ...
        def _discover_folder_uids(self, *a: Any, **kw: Any) -> Any: ...
        def _ensure_folder_exists(self, *a: Any, **kw: Any) -> Any: ...
        def _ensure_operator_project_folder(self) -> str | None: ...
        def _ensure_shared_folder_exists(self, *a: Any, **kw: Any) -> Any: ...
        def _write_marker(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (sharing)
        def _apply_sharing_plan(self, *a: Any, **kw: Any) -> Any: ...
        def _discover_sharing_rows(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (ksm)
        def _gateway_bound_app_name(self, *a: Any, **kw: Any) -> Any: ...
        def _create_ksm_app(self, app_name: str) -> str: ...
        def _ksm_app_marker(self, *a: Any, **kw: Any) -> Any: ...
        def _ksm_app_rows(self) -> list[dict[str, str]]: ...
        def _ksm_app_share_rows(self, *a: Any, **kw: Any) -> Any: ...
        def _share_folder_to_ksm_app(self, *a: Any, **kw: Any) -> Any: ...
        def _share_folder_to_grantee(self, *a: Any, **kw: Any) -> Any: ...
        # Cross-mixin methods (workflow_epm)
        def _manifest_source_is_ai_agent(self, plan: object) -> bool: ...
        def _manifest_source_is_nhi(self, plan: object) -> bool: ...
        def apply_ai_agent_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_epm_policy_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_gateway_ha_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_nhi_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_pam_extended_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_privileged_access_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_saas_rotation_plan(self, *a: Any, **kw: Any) -> Any: ...
        def apply_workflow_plan(self, *a: Any, **kw: Any) -> Any: ...
        def discover_privileged_access(self, *a: Any, **kw: Any) -> Any: ...

    def _manifest_has_resource_entries(self) -> bool:
        """True when ``manifest_source`` includes a non-empty ``resources`` list."""
        ms = self._manifest_source
        if not isinstance(ms, dict):
            return False
        resources = ms.get("resources")
        return isinstance(resources, list) and bool(resources)

    # ── DISCOVERY ─────────────────────────────────────────────────────────────────
    def discover(self) -> list[LiveRecord]:
        """Discover live records in the configured Commander folder scope."""
        if _manifest_source_is_sharing(self._manifest_source):
            return self._discover_sharing_rows()

        folder_uids = self._discover_folder_uids()
        if not folder_uids:
            raise CapabilityError(
                reason=(
                    "CommanderCliProvider has no folder_uid for discover(); "
                    "pass an explicit folder_uid or run apply_plan() first so "
                    "the provider can resolve the project Resources folder"
                ),
                next_action="pass --folder-uid (or KEEPER_DECLARATIVE_FOLDER), or call apply_plan() first",
            )

        records: list[LiveRecord] = []
        seen_uids: set[str] = set()
        for folder_uid in folder_uids:
            payload = self._run_cmd(["ls", folder_uid, "--format", "json"])
            entries = _load_json(payload, command="ls --format json")
            if not isinstance(entries, list):
                raise CapabilityError(
                    reason="Commander returned non-array JSON from `ls --format json`",
                    next_action=(
                        "upgrade Commander to >= 18.0 or verify the folder UID is accessible"
                    ),
                )
            for entry in entries:
                if not isinstance(entry, dict) or entry.get("type") != "record":
                    continue
                keeper_uid = entry.get("uid")
                if not keeper_uid:
                    continue
                keeper_uid = str(keeper_uid)
                if keeper_uid in seen_uids:
                    continue
                seen_uids.add(keeper_uid)
                listing_entry = dict(entry)
                listing_entry.setdefault("folder_uid", folder_uid)
                item_payload = self._run_cmd(["get", keeper_uid, "--format", "json"])
                item = _load_json(item_payload, command="get --format json")
                if not isinstance(item, dict):
                    raise CapabilityError(
                        reason="Commander returned non-object JSON from `get --format json`",
                        next_action=(
                            "upgrade Commander to >= 18.0 or check that the record UID is correct"
                        ),
                    )
                record = _record_from_get(item, listing_entry=listing_entry)
                if record is not None:
                    records.append(record)
        if _manifest_source_is_vault(self._manifest_source):
            records = [
                r
                for r in records
                if normalize_vault_record_type(r.resource_type) in VAULT_SUPPORTED_RECORD_TYPES
            ]
        elif (config_record := self._synthetic_reference_configuration_record()) is not None:
            records.append(config_record)
        # Inject LiveRecords for pam_configurations with mode=reference_existing + keeper_uid.
        # These do not require a gateway scaffolding pass — the UID is provided directly.
        records.extend(self._keeper_uid_reference_pam_config_records())
        if any(r.resource_type == "pamRemoteBrowser" for r in records):
            if self._keeper_params is None and self._manifest_has_resource_entries():
                try:
                    self._get_keeper_params()
                except CapabilityError:
                    # Subprocess-only discover remains valid; TunnelDAG merge is best-effort.
                    pass
        if self._keeper_params is not None:
            self._enrich_pam_remote_browser_dag_options(records)
        self._enrich_pam_user_rotation_settings(records)
        return records

    def discover_managed_companies(self) -> list[dict[str, Any]]:
        """Load managed companies via in-process ``api.query_enterprise`` (MSP admin)."""
        try:
            from keepercommander import api
        except ImportError as exc:
            raise CapabilityError(
                reason=f"MSP discover requires keepercommander: {exc}",
                next_action="pip install 'keepercommander>=18.0.0,<19'",
            ) from exc

        def _run_discover() -> list[dict[str, Any]]:
            params = self._get_keeper_params()
            api.query_enterprise(params)
            ent = getattr(params, "enterprise", None) or {}
            raw = ent.get("managed_companies")
            if not isinstance(raw, list):
                return []
            rows: list[dict[str, Any]] = []
            for mc in raw:
                if not isinstance(mc, dict):
                    continue
                try:
                    rows.append(_commander_mc_dict_to_sdk_row(mc))
                except (KeyError, TypeError, ValueError):
                    continue
            rows.sort(key=lambda r: str(r["name"]).casefold())
            return rows

        try:
            return self._with_keeper_session_refresh(_run_discover)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"MSP managed-company discover failed: {type(exc).__name__}: {exc}",
                next_action="ensure MSP admin session; run `keeper msp-down` then retry",
            ) from exc

    def discover_ksm_state(self) -> dict[str, list[dict[str, Any]]]:
        """Load SDK-owned KSM applications from Commander app-list output."""
        state: dict[str, list[dict[str, Any]]] = {block: [] for block in _KSM_BLOCKS}
        rows = self._ksm_app_rows()
        for row in rows:
            app_uid = row.get("app_uid") or ""
            if not app_uid:
                continue
            marker = self._ksm_app_marker(app_uid)
            if not marker:
                continue
            if marker.get("resource_type") != _KSM_APP_RESOURCE_TYPE:
                continue
            if self._manifest_name and marker.get("manifest") != self._manifest_name:
                continue
            uid_ref = marker.get("uid_ref")
            if not isinstance(uid_ref, str) or not uid_ref:
                continue
            title = row.get("app_title") or uid_ref
            state["apps"].append(
                {
                    "uid_ref": uid_ref,
                    "name": title,
                    "keeper_uid": app_uid,
                    "scopes": [],
                    "allowed_ips": [],
                }
            )
            state["record_shares"].extend(self._ksm_app_share_rows(app_uid, app_uid_ref=uid_ref))
        return state

    def discover_enterprise(self, *, mc_params: Any | None = None) -> dict[str, Any]:
        """Load enterprise nodes/users/roles/teams via Commander ``enterprise-info``.

        When ``mc_params`` is provided (typically by
        :meth:`discover_enterprise_for_target_mc` via ``_with_mc_context``
        for ``keeper-enterprise.v1`` manifests with ``target_mc`` set), the
        in-process ``EnterpriseInfoCommand`` runs against the
        managed-company-scoped ``KeeperParams`` so plan-time discover
        sees the MC tenant's enterprise tree, not the MSP parent's.
        Without ``mc_params`` the call uses MSP-direct/cached params,
        preserving the legacy contract for non-target_mc paths.
        """

        def rows(args: list[str], *, command: str) -> list[dict[str, Any]]:
            # Pass ``mc_params`` only when set so legacy monkeypatched callers
            # (older tests + plain MSP-direct discover paths) keep their original
            # ``(args, *, command)`` signature contract. The transport mixin's
            # default ``mc_params=None`` resolves to ``self._get_keeper_params()``,
            # so omitting the kwarg is equivalent.
            if mc_params is not None:
                raw = self._run_enterprise_info_cmd(args, command=command, mc_params=mc_params)
            else:
                raw = self._run_enterprise_info_cmd(args, command=command)
            payload = _load_json(raw, command=command)
            if not isinstance(payload, list):
                raise CapabilityError(
                    reason=f"Commander returned non-array JSON from `{command}`",
                    next_action="upgrade Commander to a version with enterprise-info JSON list output",
                )
            return [dict(row) for row in payload if isinstance(row, Mapping)]

        try:
            node_rows = rows(
                ["enterprise-info", "-n", "-v", "--format", "json"],
                command="enterprise-info -n -v --format json",
            )
            if not node_rows:
                raise CapabilityError(
                    reason="Commander enterprise-info returned no node rows",
                    next_action="run `keeper enterprise-info -n -v --format json` and confirm admin access",
                )
            user_rows = rows(
                ["enterprise-info", "-u", "-v", "--format", "json"],
                command="enterprise-info -u -v --format json",
            )
            role_rows = rows(
                [
                    "enterprise-info",
                    "-r",
                    "-v",
                    "--format",
                    "json",
                    "--columns",
                    "visible_below,default_role,admin,node,user_count,users,team_count,teams",
                ],
                command="enterprise-info -r -v --format json",
            )
            team_rows = rows(
                [
                    "enterprise-info",
                    "-t",
                    "-v",
                    "--format",
                    "json",
                    "--columns",
                    "restricts,node,user_count,users,role_count,roles",
                ],
                command="enterprise-info -t -v --format json",
            )
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError(
                reason=f"enterprise-info discover failed: {type(exc).__name__}: {exc}",
                next_action="ensure enterprise admin session; run `keeper enterprise-info` then retry",
            ) from exc

        return _enterprise_manifest_from_commander_rows(
            nodes=node_rows,
            users=user_rows,
            roles=role_rows,
            teams=team_rows,
        )

    def discover_enterprise_for_target_mc(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Discover enterprise tree, optionally inside a managed-company switch context.

        Plan-path helper that mirrors :meth:`apply_enterprise_plan`'s
        ``target_mc`` framing for the read side. When ``target_mc`` is
        truthy and ``dry_run`` is ``False``, wraps the inner discover in
        ``self._with_mc_context(target_mc, ...)`` so plan-time
        ``EnterpriseInfoCommand`` runs against the managed-company
        tenant via switched session params. Without these conditions
        (``target_mc`` unset, or dry-run requested) the call falls
        through to the legacy MSP/direct-scoped
        :meth:`discover_enterprise` and ``SwitchToMcCommand`` is not
        invoked — matching the dry-run short-circuit semantics of
        :meth:`apply_enterprise_plan`.

        Closes the target_mc framing gap where plan-time discover ran at
        MSP-parent session scope instead of the MC tenant scope:
        without this wrap, plan-time discover ran at MSP-parent session
        scope regardless of ``manifest.target_mc``, producing
        false-CREATE risks (when an MC owns a user with the manifest's
        email) and unconditional MSP-parent skip-row noise.
        """
        if target_mc and not dry_run:
            return self._with_mc_context(
                target_mc,
                lambda mc_params: self.discover_enterprise(mc_params=mc_params),
            )
        return self.discover_enterprise()

    def _resolve_pam_configuration_keeper_uid(
        self, live: LiveRecord, records: list[LiveRecord]
    ) -> str | None:
        """Resolve manifest ``pam_configuration_uid_ref`` to a live pam_configuration UID."""
        marker = live.marker or {}
        uid_ref = marker.get("uid_ref")
        if not isinstance(uid_ref, str) or not uid_ref.strip():
            return None
        ms = self._manifest_source
        if not isinstance(ms, dict):
            return None
        pam_cfg_ref: str | None = None
        for res in ms.get("resources") or []:
            if isinstance(res, dict) and res.get("uid_ref") == uid_ref:
                pref = res.get("pam_configuration_uid_ref")
                if isinstance(pref, str) and pref.strip():
                    pam_cfg_ref = pref.strip()
                break
        if not pam_cfg_ref:
            return None
        for lr in records:
            if lr.resource_type != "pam_configuration":
                continue
            m = lr.marker or {}
            if m.get("uid_ref") == pam_cfg_ref:
                return str(lr.keeper_uid)
        return None

    # ── LIVE READBACK ENRICHMENT ──────────────────────────────────────────────────
    def _enrich_pam_remote_browser_dag_options(self, records: list[LiveRecord]) -> None:
        """Merge DAG ``allowedSettings`` into discovered RBI ``pam_settings.options``.

        Commander's ``pam rbi edit --remote-browser-isolation`` persists the RBI
        toggle on the resource vertex as ``allowedSettings.connections``; session
        recording uses ``allowedSettings.sessionRecording``. When an in-process
        ``KeeperParams`` session exists (for example after apply), map those
        tri-states back onto manifest-shaped ``pam_settings.options`` so smoke
        verify and re-plan can see post-tuning state without direct DAG writes
        from the SDK. :meth:`discover` may call :meth:`_get_keeper_params` once
        when RBI records are present and ``manifest_source`` lists resources so
        ``pam_configuration_uid_ref`` can resolve for TunnelDAG.
        """
        try:
            from keepercommander.commands.tunnel.port_forward.tunnel_helpers import (
                get_keeper_tokens,
            )
            from keepercommander.commands.tunnel.port_forward.TunnelGraph import (
                TunnelDAG,
            )
        except ImportError:
            return
        if self._keeper_params is None:
            return
        params = self._keeper_params
        encrypted_session_token, encrypted_transmission_key, transmission_key = get_keeper_tokens(
            params
        )
        tdag_cache: dict[str, Any] = {}
        for live in records:
            if live.resource_type != "pamRemoteBrowser":
                continue
            cfg_uid = self._resolve_pam_configuration_keeper_uid(live, records)
            if not cfg_uid:
                continue
            if cfg_uid not in tdag_cache:
                tdag_cache[cfg_uid] = TunnelDAG(
                    params,
                    encrypted_session_token,
                    encrypted_transmission_key,
                    cfg_uid,
                    transmission_key=transmission_key,
                )
            tdag = tdag_cache[cfg_uid]
            if tdag is None or not getattr(tdag.linking_dag, "has_graph", False):
                continue
            rid = str(live.keeper_uid)
            connections = tdag.get_resource_setting(rid, "allowedSettings", "connections")
            session_rec = tdag.get_resource_setting(rid, "allowedSettings", "sessionRecording")
            ps = live.payload.setdefault("pam_settings", {})
            _merge_rbi_dag_options_into_pam_settings(
                ps, connections=connections, session_recording=session_rec
            )

    def _enrich_pam_user_rotation_settings(self, records: list[LiveRecord]) -> None:
        """Attach Commander rotation readback to discovered nested ``pamUser`` rows."""
        source = _manifest_source_dict(self._manifest_source)
        targets = _nested_rotation_user_targets(source)
        if not targets.refs and not targets.titles:
            return

        for live in records:
            if live.resource_type != "pamUser":
                continue
            marker_ref = None
            if isinstance(live.marker, dict):
                marker_ref = live.marker.get("uid_ref")
            if marker_ref not in targets.refs and live.title not in targets.titles:
                continue
            rotation_settings = self._get_pam_rotation_state(str(live.keeper_uid))
            if rotation_settings:
                live.payload["rotation_settings"] = rotation_settings

    def _get_pam_rotation_state(self, uid: str) -> dict[str, Any]:
        """Return Commander rotation settings for a PAM user record."""
        if not _supports_rotation_info_json():
            return {}
        raw = self._run_cmd(["pam", "rotation", "info", "--record-uid", uid, "--format", "json"])
        data = _load_json(raw, command="pam rotation info --record-uid <uid> --format json")
        return _rotation_settings_from_readback(data, uid=uid)

    def unsupported_capabilities(self, manifest: Any = None) -> list[str]:
        """Enumerate manifest-declared capabilities this provider cannot drive.

        Called by the CLI at plan / dry-run / apply time. Each item becomes a
        CONFLICT row in the plan so ``plan == apply --dry-run == apply``
        (DELIVERY_PLAN.md L94). Previously this ran only inside ``apply_plan``
        as a late-apply guard, producing green plans followed by red applies
        for the same input.

        ``manifest`` argument is accepted for protocol parity; the provider
        introspects its own ``self._manifest_source`` in practice.
        """
        source = manifest if manifest is not None else self._manifest_source
        hits = _detect_unsupported_capabilities(
            source,
            allow_nested_rotation=_rotation_apply_is_enabled(),
        )
        hits.extend(self._reference_existing_keeper_uid_plan_warnings(source))
        return hits

    def _reference_existing_keeper_uid_plan_warnings(self, manifest: Any) -> list[str]:
        """Warn at plan time when a reference_existing config UID is not live."""
        source = _manifest_source_dict(manifest)
        ref_configs = _reference_existing_pam_configs(source)
        if not ref_configs:
            return []

        try:
            live_config_uids = {row.get("config_uid") for row in self._pam_config_rows()}
        except CapabilityError:
            return []

        warnings: list[str] = []
        for config in ref_configs:
            uid = str(config.get("keeper_uid") or "").strip()
            if not uid or uid in live_config_uids:
                continue
            title = str(config.get("title") or config.get("uid_ref") or uid)
            warnings.append(
                f"reference_existing config '{title}' specifies keeper_uid '{uid}' "
                "which does not exist in the live tenant. Plan will fail at apply."
            )
        return warnings

    def check_tenant_bindings(self, manifest: Any = None) -> list[str]:
        """Stage-5 online checks: verify every declared binding resolves.

        For each ``reference_existing`` gateway, confirm a live gateway with
        that name exists. For each PAM configuration declared in the manifest,
        confirm a live PAM configuration with the same title resolves and
        carries a valid ``shared_folder_uid`` + ``gateway_uid`` pairing.
        When a ``gateway_uid_ref`` is declared on a PAM configuration, verify
        the live config is actually paired with that gateway. When a gateway
        declares ``ksm_application_name``, verify the tenant's bound KSM app
        matches it or report that the CLI output cannot prove the binding.

        Each returned string is a human-readable binding failure ready for
        ``click.echo(..., err=True)`` and maps 1:1 to a stage-5 violation
        documented in ``docs/VALIDATION_STAGES.md``. Returning ``[]`` means
        stage-5 passed.

        Accepts either the typed :class:`Manifest` (preferred; used by the
        CLI) or the raw manifest dict (for SDK callers bypassing typed
        loading). One round-trip to ``pam gateway list`` + ``pam config list``
        per call; no caching — validate is short-lived.
        """

        def _as_list(value: Any, attr: str) -> list[Any]:
            if value is None:
                return []
            if hasattr(value, attr):
                return list(getattr(value, attr))
            if isinstance(value, dict):
                return list(value.get(attr) or [])
            return []

        source: Any = manifest if manifest is not None else self._manifest_source
        gateways = _as_list(source, "gateways")
        pam_configs = _as_list(source, "pam_configurations")

        def _get(item: Any, key: str) -> Any:
            if hasattr(item, key):
                return getattr(item, key)
            if isinstance(item, dict):
                return item.get(key)
            return None

        if not gateways and not pam_configs:
            return []

        try:
            gateway_rows = self._pam_gateway_rows()
        except (CapabilityError, OSError) as exc:
            return [f"could not list tenant gateways: {exc}"]
        try:
            config_rows = self._pam_config_rows()
        except (CapabilityError, OSError) as exc:
            return [f"could not list tenant PAM configurations: {exc}"]

        live_gateways_by_name: dict[str, dict[str, str]] = {
            row["gateway_name"]: row for row in gateway_rows if row.get("gateway_name")
        }
        live_gateways_by_uid: dict[str, dict[str, str]] = {
            row["gateway_uid"]: row for row in gateway_rows if row.get("gateway_uid")
        }
        live_configs_by_title: dict[str, dict[str, str]] = {
            row["config_name"]: row for row in config_rows if row.get("config_name")
        }

        gateway_uid_by_ref: dict[str, str] = {}
        issues: list[str] = []

        for gateway in gateways:
            mode = _get(gateway, "mode") or "reference_existing"
            name = _get(gateway, "name") or ""
            uid_ref = _get(gateway, "uid_ref") or ""
            keeper_uid = _get(gateway, "keeper_uid") or ""
            if mode != "reference_existing":
                continue
            if keeper_uid:
                # UID-based bypass for cross-enterprise gateways that are invisible
                # to the authenticating user's pam gateway list (BUG-34).
                row = live_gateways_by_uid.get(keeper_uid)
                if row is not None:
                    gateway_uid_by_ref[uid_ref] = row["gateway_uid"]
                else:
                    # Not in pam gateway list (cross-enterprise) — store the declared
                    # UID directly so downstream config associations still work.
                    gateway_uid_by_ref[uid_ref] = keeper_uid
                continue
            row = live_gateways_by_name.get(name)
            if row is None:
                issues.append(
                    f"gateway '{name}' (uid_ref={uid_ref}) not found on tenant; "
                    "check the enterprise's `pam gateway list --format json` output"
                )
                continue
            gateway_uid_by_ref[uid_ref] = row["gateway_uid"]
            declared_app = _get(gateway, "ksm_application_name")
            if declared_app:
                actual_app, binding_issue = self._gateway_bound_app_name(row)
                if actual_app and declared_app != actual_app:
                    issues.append(
                        f"gateway '{name}' declares ksm_application_name='{declared_app}' "
                        f"but tenant has it bound to '{actual_app}'"
                    )
                elif binding_issue:
                    issues.append(
                        f"gateway '{name}' declares ksm_application_name='{declared_app}' "
                        f"but the tenant binding could not be verified: {binding_issue}"
                    )

        for config in pam_configs:
            if _get(config, "mode") == "reference_existing":
                continue  # pre-existing config provided via keeper_uid — not health-checked
            title = _get(config, "title")
            uid_ref = _get(config, "uid_ref") or ""
            if not title:
                continue
            row = live_configs_by_title.get(title)
            if row is None:
                issues.append(
                    f"pam_configuration '{title}' (uid_ref={uid_ref}) not found on tenant; "
                    "declare a matching title or create the configuration in Keeper first"
                )
                continue
            if not row.get("shared_folder_uid"):
                issues.append(
                    f"pam_configuration '{title}' has no shared_folder on tenant — "
                    "apply cannot write resources without a bound shared folder"
                )
            gateway_ref = _get(config, "gateway_uid_ref")
            if gateway_ref:
                expected_gateway_uid = gateway_uid_by_ref.get(gateway_ref)
                actual_gateway_uid = row.get("gateway_uid") or ""
                if (
                    expected_gateway_uid
                    and actual_gateway_uid
                    and expected_gateway_uid != actual_gateway_uid
                ):
                    issues.append(
                        f"pam_configuration '{title}' declares gateway_uid_ref='{gateway_ref}' "
                        f"(uid={expected_gateway_uid}) but tenant pairs it with gateway uid "
                        f"'{actual_gateway_uid}'"
                    )

        return issues

    def _apply_gateway_lifecycle_changes(
        self,
        plan: Plan,
        changes: list[Change],
        *,
        dry_run: bool,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        """Apply gateway create/update/delete changes outside PAM project import."""
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            payload = change.after if change.kind is not ChangeKind.DELETE else change.before
            name = str(payload.get("name") or change.title or change.uid_ref or "")
            ck_uid = str(change.uid_ref or name)
            if checkpoint and not dry_run and ck_uid and checkpoint.is_applied(ck_uid):
                LOGGER.info("apply checkpoint: skipping gateway uid_ref=%s", ck_uid)
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=ck_uid,
                        keeper_uid=change.keeper_uid or "",
                        action=change.kind.value,
                        details={"checkpoint_skipped": True},
                    )
                )
                continue
            if change.kind is ChangeKind.CREATE:
                ksm_app_name = str(payload.get("ksm_application_name") or "")
                if not ksm_app_name:
                    raise CapabilityError(
                        reason="gateway mode:create requires ksm_application_name",
                        uid_ref=change.uid_ref,
                        resource_type=change.resource_type,
                        next_action="set gateways[].ksm_application_name before apply",
                    )
                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid="",
                            action="create",
                            details={
                                "dry_run": True,
                                "commander_argv": [
                                    "pam",
                                    "gateway",
                                    "new",
                                    "--name",
                                    name,
                                    "--application",
                                    ksm_app_name,
                                    "--return_value",
                                ],
                                "marker_written": False,
                            },
                        )
                    )
                    continue
                existing_ksm_app = next(
                    (
                        row
                        for row in self._ksm_app_rows()
                        if str(row.get("app_title") or "").casefold() == ksm_app_name.casefold()
                    ),
                    None,
                )
                if existing_ksm_app is None:
                    LOGGER.info(
                        "Auto-creating KSM application '%s' for gateway '%s'",
                        ksm_app_name,
                        name,
                    )
                    self._create_ksm_app(ksm_app_name)
                self._pam_gateway_new(
                    name,
                    ksm_app_name,
                    node_id=payload.get("node_id"),
                )
                self._invalidate_pam_gateway_rows_cache()
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action="create",
                        details={
                            "dry_run": False,
                            "manager_marker": "not-applicable",
                            "one_time_token_returned": True,
                            "manifest": plan.manifest_name,
                        },
                    )
                )
                if checkpoint and ck_uid:
                    checkpoint.mark_applied(ck_uid, "create")
                continue

            if change.kind is ChangeKind.UPDATE:
                gateway = change.keeper_uid or name
                new_name = change.after.get("name")
                node_id = change.after.get("node_id")
                if dry_run:
                    details: dict[str, Any] = {"dry_run": True}
                    argv = ["pam", "gateway", "edit", "--gateway", gateway]
                    if new_name:
                        argv += ["--name", str(new_name)]
                    if node_id:
                        argv += ["--node-id", str(node_id)]
                    details["commander_argv"] = argv
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or "",
                            action="update",
                            details=details,
                        )
                    )
                    continue
                if not new_name and not node_id:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or "",
                            action="noop",
                            details={"reason": "no gateway edit fields changed"},
                        )
                    )
                    continue
                self._pam_gateway_edit(
                    gateway=gateway,
                    name=str(new_name) if new_name else None,
                    node_id=str(node_id) if node_id else None,
                )
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action="update",
                        details={"dry_run": False},
                    )
                )
                if checkpoint and ck_uid:
                    checkpoint.mark_applied(ck_uid, "update")
                continue

            if change.kind is ChangeKind.DELETE:
                gateway = change.keeper_uid or name
                if dry_run:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or name,
                            keeper_uid=change.keeper_uid or "",
                            action="delete",
                            details={
                                "dry_run": True,
                                "commander_argv": [
                                    "pam",
                                    "gateway",
                                    "remove",
                                    "--gateway",
                                    gateway,
                                ],
                            },
                        )
                    )
                    continue
                self._pam_gateway_remove(gateway)
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or name,
                        keeper_uid=change.keeper_uid or "",
                        action="delete",
                        details={"dry_run": False, "removed": True},
                    )
                )
                if checkpoint and ck_uid:
                    checkpoint.mark_applied(ck_uid, "delete")
                continue

            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or name,
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"reason": change.reason or "non-actionable gateway row"},
                )
            )
        return outcomes

    # ── APPLY: TOP-LEVEL DISPATCH ────────────────────────────────────────────────
    def _apply_with_checkpoint(
        self,
        fn: Any,
        plan: Any,
        *,
        dry_run: bool,
        checkpoint: Any | None,
    ) -> list[Any]:
        """Call ``fn(plan, dry_run=dry_run)`` then clear the checkpoint if present."""
        result = fn(plan, dry_run=dry_run)
        if checkpoint:
            checkpoint.clear()
        return result

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply a plan through the manifest-family-specific Commander path."""
        checkpoint: ApplyCheckpoint | None = None
        manifest_apply_path = getattr(self, "_apply_manifest_path", None)
        if not dry_run and manifest_apply_path:
            checkpoint = ApplyCheckpoint.load_or_create(
                manifest_apply_path, _checkpoint_manifest_hash(manifest_apply_path)
            )

        # ── VAULT AND SHARING DISPATCH ─────────────────────────────────
        if _manifest_source_is_vault(self._manifest_source):
            applied = self._apply_vault_plan(plan, dry_run=dry_run, checkpoint=checkpoint)
            if checkpoint:
                checkpoint.clear()
            return applied
        if _manifest_source_is_sharing(self._manifest_source):
            applied = self._apply_sharing_plan(plan, dry_run=dry_run, checkpoint=checkpoint)
            if checkpoint:
                checkpoint.clear()
            return applied

        # ── OTHER FAMILY DISPATCH ──────────────────────────────────────
        if _manifest_source_is_privileged_access(self._manifest_source):
            return self._apply_with_checkpoint(
                self.apply_privileged_access_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_workflow(self._manifest_source):
            return self._apply_with_checkpoint(
                self.apply_workflow_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_saas_rotation(self._manifest_source):
            return self._apply_with_checkpoint(
                self.apply_saas_rotation_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_pam_extended(self._manifest_source):
            return self._apply_with_checkpoint(
                self.apply_pam_extended_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_epm(self._manifest_source) or _manifest_source_is_epm_policy(
            self._manifest_source
        ):
            return self._apply_with_checkpoint(
                self.apply_epm_policy_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if self._manifest_source_is_ai_agent(plan):
            return self._apply_with_checkpoint(
                self.apply_ai_agent_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if self._manifest_source_is_nhi(plan):
            return self._apply_with_checkpoint(
                self.apply_nhi_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )
        if _manifest_source_is_gateway_ha(self._manifest_source):
            return self._apply_with_checkpoint(
                self.apply_gateway_ha_plan, plan, dry_run=dry_run, checkpoint=checkpoint
            )

        # ── PAM CORE DISPATCH ──────────────────────────────────────────
        # Last-line defence — CLI should have surfaced these as conflicts
        # already (see unsupported_capabilities above). If an SDK caller
        # bypasses the CLI and hands us a plan directly, we still refuse.
        hits = _detect_unsupported_capabilities(
            self._manifest_source,
            allow_nested_rotation=_rotation_apply_is_enabled(),
        )
        if hits:
            raise CapabilityError(
                reason="manifest declares capabilities the CommanderCliProvider does not implement yet: "
                + "; ".join(hits),
                next_action=(
                    "remove the declarations, or drive the Commander hook manually before "
                    "re-running apply."
                ),
            )

        _ensure_keepercommander_version_for_apply()

        outcomes: list[ApplyOutcome] = []
        creates_updates = [
            c for c in plan.ordered() if c.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
        ]
        gateway_creates_updates = [
            change for change in creates_updates if change.resource_type == "gateway"
        ]
        pam_creates_updates = [
            change for change in creates_updates if change.resource_type != "gateway"
        ]
        gateway_deletes = [change for change in plan.deletes if change.resource_type == "gateway"]
        deletes = [change for change in plan.deletes if change.resource_type != "gateway"]

        if gateway_creates_updates:
            outcomes.extend(
                self._apply_gateway_lifecycle_changes(
                    plan,
                    gateway_creates_updates,
                    dry_run=dry_run,
                    checkpoint=checkpoint,
                )
            )

        if pam_creates_updates:
            _pam_database_db_proxy_apply_gate(
                self._manifest_source,
                pam_creates_updates,
                dry_run=dry_run,
            )
            rotation_preview_argvs = (
                _preview_rotation_argvs_by_ref(self._manifest_source)
                if dry_run and _rotation_apply_is_enabled()
                else {}
            )
            payload = to_pam_import_json(self._manifest_source)
            has_pam_configuration_create = any(
                change.resource_type == "pam_configuration" and change.kind is ChangeKind.CREATE
                for change in pam_creates_updates
            )
            all_gateways_reference_existing = self._all_gateways_reference_existing()
            existing_gateway_for_create = (
                self._existing_gateway_for_import_payload(
                    payload,
                    require_existing=all_gateways_reference_existing,
                )
                if has_pam_configuration_create
                else None
            )
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as handle:
                temp_path = Path(handle.name)
                try:
                    cmd = [
                        "pam",
                        "project",
                        "import"
                        if has_pam_configuration_create
                        else "extend"
                        if _has_existing(pam_creates_updates)
                        else "import",
                    ]
                    synthetic_config = None
                    created_reference_config = False
                    if ref_pam_cfgs := _reference_existing_pam_configs(self._manifest_source):
                        # Direct keeper_uid reference: use pam project extend against the existing config.
                        # Strip the reference_existing entry from the import payload so Commander
                        # doesn't try to create a new PAM configuration.
                        ref_cfg_info = self._resolve_pam_config_by_keeper_uid(
                            ref_pam_cfgs[0]["keeper_uid"]
                        )
                        synthetic_config = ref_cfg_info
                        payload.pop("pam_configuration", None)
                        # Prefer the PAM config's EXISTING folder names (derived from pam config list)
                        # over the manifest-name-based ones. Using the wrong folder names in
                        # pam project extend causes resources to be created in an unlinked folder
                        # that Commander cannot reconcile back to the PAM project.
                        existing_res = ref_cfg_info.get("existing_resources_folder_title") or ""
                        existing_usr = ref_cfg_info.get("existing_users_folder_title") or ""
                        res_folder = existing_res or f"{plan.manifest_name} - Resources"
                        usr_folder = existing_usr or f"{plan.manifest_name} - Users"
                        if not dry_run:
                            scaffold = self._ensure_reference_project_scaffold(
                                project_name=plan.manifest_name,
                                gateway_app_uid=ref_cfg_info["app_uid"],
                                existing_resources_folder_name=existing_res or None,
                                existing_users_folder_name=existing_usr or None,
                            )
                            self._invalidate_keeper_params()
                            self._folder_uid = scaffold["resources_uid"]
                            self.last_resolved_folder_uid = scaffold["resources_uid"]
                            self.last_resolved_users_folder_uid = scaffold["users_uid"]
                            payload = _payload_for_extend(
                                payload,
                                resources_folder_name=scaffold["resources_name"],
                                users_folder_name=scaffold["users_name"],
                            )
                        else:
                            payload = _payload_for_extend(
                                payload,
                                resources_folder_name=res_folder,
                                users_folder_name=usr_folder,
                            )
                        cmd = [
                            "pam",
                            "project",
                            "extend",
                            "--config",
                            ref_cfg_info["config_name"],
                            "--file",
                        ]
                    elif (
                        _uses_reference_existing(self._manifest_source)
                        or existing_gateway_for_create is not None
                    ):
                        try:
                            synthetic_config = self._resolve_reference_configuration(payload)
                        except CapabilityError:
                            if not has_pam_configuration_create:
                                raise
                            config_name = self._extend_config_name_for_create(payload)
                            if not dry_run:
                                gateway_row = (
                                    existing_gateway_for_create
                                    or self._resolve_reference_gateway(payload)
                                )
                                scaffold = self._ensure_reference_project_scaffold(
                                    project_name=plan.manifest_name,
                                    gateway_app_uid=gateway_row["app_uid"],
                                )
                                self._invalidate_keeper_params()
                                self._folder_uid = scaffold["resources_uid"]
                                self.last_resolved_folder_uid = scaffold["resources_uid"]
                                self.last_resolved_users_folder_uid = scaffold["users_uid"]
                                self._create_pam_configuration_for_existing_gateway(
                                    gateway=gateway_row,
                                    shared_folder_uid=scaffold["resources_uid"],
                                )
                                if hasattr(self, "_pam_config_rows_cache"):
                                    delattr(self, "_pam_config_rows_cache")
                                synthetic_config = self._resolve_reference_configuration(payload)
                                created_reference_config = True
                                payload = _payload_for_extend(
                                    payload,
                                    resources_folder_name=scaffold["resources_name"],
                                    users_folder_name=scaffold["users_name"],
                                )
                                cmd = [
                                    "pam",
                                    "project",
                                    "extend",
                                    "--config",
                                    synthetic_config["config_name"],
                                    "--file",
                                ]
                            else:
                                payload = _payload_for_extend(
                                    payload,
                                    resources_folder_name=f"{plan.manifest_name} - Resources",
                                    users_folder_name=f"{plan.manifest_name} - Users",
                                )
                                synthetic_config = None
                                cmd = [
                                    "pam",
                                    "project",
                                    "extend",
                                    "--config",
                                    config_name,
                                    "--file",
                                ]
                        if synthetic_config is not None and not created_reference_config:
                            if not dry_run:
                                scaffold = self._ensure_reference_project_scaffold(
                                    project_name=plan.manifest_name,
                                    gateway_app_uid=synthetic_config["app_uid"],
                                )
                                # Scaffold uses subprocess `keeper` while earlier stage-5
                                # work may have warmed in-process KeeperParams. Idle or
                                # alternate sessions can leave cached params stale for the
                                # graph-heavy `pam project extend` call (session_token_expired).
                                self._invalidate_keeper_params()
                                self._folder_uid = scaffold["resources_uid"]
                                self.last_resolved_folder_uid = scaffold["resources_uid"]
                                self.last_resolved_users_folder_uid = scaffold["users_uid"]
                                payload = _payload_for_extend(
                                    payload,
                                    resources_folder_name=scaffold["resources_name"],
                                    users_folder_name=scaffold["users_name"],
                                )
                            else:
                                payload = _payload_for_extend(
                                    payload,
                                    resources_folder_name=f"{plan.manifest_name} - Resources",
                                    users_folder_name=f"{plan.manifest_name} - Users",
                                )
                            cmd = [
                                "pam",
                                "project",
                                "extend",
                                "--config",
                                synthetic_config["config_name"],
                                "--file",
                            ]
                    json.dump(payload, handle, indent=2)
                except Exception:
                    temp_path.unlink(missing_ok=True)
                    raise
            try:
                if cmd[:3] == ["pam", "project", "import"]:
                    cmd += ["--file", str(temp_path)]
                    cmd += ["--name", plan.manifest_name]
                else:
                    cmd.append(str(temp_path))
                if dry_run:
                    cmd.append("--dry-run")
                self._run_cmd(cmd)
                if not dry_run:
                    for _tunnel_argv in _db_proxy_post_import_argvs(
                        self._manifest_source, pam_creates_updates, dry_run=False
                    ):
                        self._run_cmd(_tunnel_argv)
                if not dry_run and not synthetic_config:
                    self._resolve_project_resources_folder(plan.manifest_name)
                if not dry_run:
                    # Wire `shared_folders.{resources,users}.permissions[]`
                    # through to `share-folder grant`. Schema-defined since
                    # the v1 PAM manifest shipped but provider had no caller —
                    # the array round-tripped through the Pydantic model and
                    # disappeared. Closing the gap here means a single apply
                    # of `02-pam-environment.yaml` (or any pam-env manifest
                    # with declared per-user grants) reaches a steady state
                    # without an out-of-band `keeper share-folder grant` step.
                    self._pam_apply_manifest_shared_folder_permissions(
                        resources_uid=self.last_resolved_folder_uid,
                        users_uid=self.last_resolved_users_folder_uid,
                    )
                if created_reference_config:
                    synthetic_config = None
                for change in pam_creates_updates:
                    keeper_uid = ""
                    if synthetic_config and change.resource_type == "pam_configuration":
                        keeper_uid = synthetic_config["config_uid"]
                    details: dict[str, Any] = {"dry_run": dry_run}
                    if dry_run:
                        preview_argvs = _preview_post_import_tuning_argvs(
                            change, self._manifest_source
                        )
                        if preview_argvs:
                            details["post_import_tuning_argvs"] = preview_argvs
                            details["post_import_tuning_dry_run"] = True
                        rotation_argvs = rotation_preview_argvs.get(change.uid_ref or change.title)
                        if rotation_argvs:
                            details["rotation_argvs"] = rotation_argvs
                            details["rotation_dry_run"] = True
                        if change.resource_type == "pamDatabase":
                            _ts = _db_proxy_tunnel_settings_for_uid_ref(
                                self._manifest_source, change.uid_ref or ""
                            )
                            if _ts and _ts.get("db_proxy_enabled"):
                                details["db_proxy_note"] = (
                                    "tunnel_settings.db_proxy_enabled=True; "
                                    "after apply run: pam tunnel edit "
                                    "<tunnel-record-uid> --keeper-db-proxy on"
                                )
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=change.uid_ref or "",
                            keeper_uid=keeper_uid or change.keeper_uid or "",
                            action=change.kind.value,
                            details=details,
                        )
                    )
            finally:
                temp_path.unlink(missing_ok=True)

            if not dry_run:
                try:
                    live_records = self.discover()
                except CapabilityError as exc:
                    raise CapabilityError(
                        reason=f"discover() after pam import/extend failed: {exc.reason}",
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc
                live_by_key, live_by_title = _index_live_records_for_title_matching(live_records)

                now = utc_timestamp()
                # outcomes is built by iterating creates_updates in the same
                # order above, so lengths must match — strict=True turns any
                # future drift into a loud failure rather than a silent
                # mis-association of markers to changes.
                pam_outcomes = outcomes[-len(pam_creates_updates) :]
                for change, outcome in zip(pam_creates_updates, pam_outcomes, strict=True):
                    try:
                        if synthetic_config and change.resource_type == "pam_configuration":
                            outcome.details.update(
                                {
                                    "marker_written": True,
                                    "keeper_uid": synthetic_config["config_uid"],
                                    "verified": True,
                                    "reused_existing": True,
                                }
                            )
                            continue
                        exact_matches = live_by_key.get((change.resource_type, change.title), [])
                        matches = exact_matches or _live_matches_by_identity(
                            live_by_key=live_by_key,
                            live_by_title=live_by_title,
                            resource_type=change.resource_type,
                            title=change.title,
                        )
                        if len(matches) > 1:
                            match_label = (
                                f"{change.resource_type} records" if exact_matches else "records"
                            )
                            raise CollisionError(
                                reason=(
                                    f"live tenant has {len(matches)} {match_label} titled "
                                    f"'{change.title}' after apply"
                                ),
                                uid_ref=change.uid_ref,
                                resource_type=change.resource_type,
                                next_action=(
                                    "rename duplicates or add ownership markers so matching "
                                    "is unambiguous"
                                ),
                                context={"live_identifiers": [live.keeper_uid for live in matches]},
                            )
                        if not matches:
                            outcome.details.update(
                                {
                                    "marker_written": False,
                                    "reason": "record not found after apply",
                                }
                            )
                            continue

                        live = matches[0]
                        post_import_argvs = _resolve_post_import_tuning_argvs(
                            self._manifest_source,
                            plan=plan,
                            live_records=live_records,
                            changes=[change],
                        ).get(change.uid_ref or "", [])
                        for argv in post_import_argvs:
                            if len(argv) >= 2 and argv[0] == "pam" and argv[1] == "workflow":
                                _ensure_pam_workflow_config_commands_available()
                            self._run_cmd(argv)
                        marker = encode_marker(
                            uid_ref=change.uid_ref or change.title,
                            manifest=plan.manifest_name,
                            resource_type=change.resource_type,
                            last_applied_at=now,
                        )
                        self._write_marker(live.keeper_uid, marker)
                        outcome.details.update(
                            {
                                "marker_written": True,
                                "keeper_uid": live.keeper_uid,
                            }
                        )
                        if post_import_argvs:
                            outcome.details["post_import_tuning_argvs"] = post_import_argvs
                            outcome.details["post_import_tuning_executed"] = True
                        drift = _field_drift(change.after or {}, live.payload)
                        if drift:
                            outcome.details["field_drift"] = drift
                        else:
                            outcome.details["verified"] = True
                    except CapabilityError as exc:
                        outcome.details["apply_failed"] = True
                        outcome.details["apply_failure_reason"] = exc.reason
                        if exc.next_action:
                            outcome.details["apply_failure_next_action"] = exc.next_action
                        raise CapabilityError(
                            reason=(
                                f"apply stopped mid-batch while processing "
                                f"{change.resource_type} uid_ref={change.uid_ref!r}: {exc.reason}"
                            ),
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action=exc.next_action,
                            context={**exc.context, "partial_outcomes": list(outcomes)},
                        ) from exc

                try:
                    outcomes.extend(self._apply_rotation_settings(plan, live_records))
                except CapabilityError as exc:
                    raise CapabilityError(
                        reason=f"rotation apply failed after resource writes: {exc.reason}",
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc

                try:
                    outcomes.extend(self._apply_rotation_scripts(live_records))
                except CapabilityError as exc:
                    raise CapabilityError(
                        reason=f"rotation script attach failed: {exc.reason}",
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc

                try:
                    outcomes.extend(self._apply_resource_attachments(live_records))
                except CapabilityError as exc:
                    raise CapabilityError(
                        reason=f"resource attachment upload failed: {exc.reason}",
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc

                try:
                    outcomes.extend(self._apply_pam_user_saas_plugins(plan, live_records))
                except CapabilityError as exc:
                    raise CapabilityError(
                        reason=f"pamUser saas_plugins apply failed: {exc.reason}",
                        next_action=exc.next_action,
                        context={**exc.context, "partial_outcomes": list(outcomes)},
                    ) from exc

        if gateway_deletes:
            outcomes.extend(
                self._apply_gateway_lifecycle_changes(
                    plan,
                    gateway_deletes,
                    dry_run=dry_run,
                    checkpoint=checkpoint,
                )
            )

        for change in deletes:
            ck_uid = _checkpoint_uid(change)
            if checkpoint and not dry_run and ck_uid and checkpoint.is_applied(ck_uid):
                LOGGER.info("apply checkpoint: skipping delete uid_ref=%s", ck_uid)
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=ck_uid,
                        keeper_uid=change.keeper_uid or "",
                        action="delete",
                        details={"checkpoint_skipped": True},
                    )
                )
                continue
            if not change.keeper_uid:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid="",
                        action="delete",
                        details={
                            "skipped": True,
                            "reason": "no keeper_uid on delete change",
                            "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                        },
                    )
                )
                continue

            if dry_run:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid,
                        action="delete",
                        details={
                            "dry_run": True,
                            "keeper_uid": change.keeper_uid,
                            "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                        },
                    )
                )
                continue

            outcome = ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid,
                action="delete",
                details={
                    "keeper_uid": change.keeper_uid,
                    "removed": False,
                    "warning": "dependency checks are enforced by Keeper CLI/server, not client-side",
                },
            )
            outcomes.append(outcome)
            try:
                self._run_cmd(["rm", "--force", change.keeper_uid])
            except CapabilityError:
                raise
            outcome.details["removed"] = True
            if checkpoint and ck_uid:
                checkpoint.mark_applied(ck_uid, "delete")

        # ── FALLTHROUGH ────────────────────────────────────────────────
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
        if checkpoint:
            checkpoint.clear()
        return outcomes

    def _manifest_name_from_source(self) -> str | None:
        """Return the manifest's declared project/name value."""
        name = self._manifest_source.get("name") or self._manifest_source.get("project")
        return str(name) if isinstance(name, str) and name.strip() else None

    def _maybe_resolve_project_resources_folder(self, project_name: str) -> str | None:
        """Best-effort resolve of the PAM project resources folder UID."""
        cached_uid = getattr(self, "_resolved_resources_folder_uid", None)
        if cached_uid or self.last_resolved_folder_uid:
            resources_uid = cached_uid or self.last_resolved_folder_uid
            self._folder_uid = resources_uid
            self.last_resolved_folder_uid = resources_uid
            self._resolved_resources_folder_uid = resources_uid
            return resources_uid

        # For reference_existing PAM configs the PAM project folder in "PAM Environments"
        # was created by Commander during pam project import and is named after the
        # PAM config (e.g., "Healthcare — Core PAM"), NOT after the manifest name
        # (e.g., "acme-demo-healthcare-pam"). Using the manifest name causes discover()
        # to silently find nothing, making every plan show all resources as CREATE even
        # after a successful apply. BUG-33 fix: resolve via the existing config folder.
        ref_cfgs = _reference_existing_pam_configs(self._manifest_source)
        if ref_cfgs:
            try:
                ref_cfg_info = self._resolve_pam_config_by_keeper_uid(ref_cfgs[0]["keeper_uid"])
                existing_res = ref_cfg_info.get("existing_resources_folder_title") or ""
                if existing_res:
                    base_name = existing_res.replace(" - Resources", "").strip()
                    try:
                        scaffold = self._resolve_project_scaffold_folders(base_name)
                        return scaffold["resources_uid"]
                    except CapabilityError:
                        pass
            except CapabilityError:
                pass
        try:
            return self._resolve_project_resources_folder(project_name)
        except CapabilityError:
            return None

    def _synthetic_reference_configuration_record(self) -> LiveRecord | None:
        """Build a synthetic LiveRecord for a reused reference PAM configuration."""
        if not _uses_reference_existing(self._manifest_source):
            return None
        project_name = self._manifest_name
        if not project_name:
            return None
        if not self.last_resolved_folder_uid and not self._maybe_resolve_project_resources_folder(
            project_name
        ):
            return None

        payload = to_pam_import_json(self._manifest_source)
        try:
            config = self._resolve_reference_configuration(payload)
        except CapabilityError:
            return None
        uid_ref = _pam_configuration_uid_ref(self._manifest_source)
        marker = encode_marker(
            uid_ref=uid_ref or config["config_name"],
            manifest=project_name,
            resource_type="pam_configuration",
        )
        # Reflect the manifest's declared fields onto the synthetic payload so
        # the planner's field diff treats a reused reference config as noop.
        # We don't actually own the record — we're just asserting the caller
        # declared it identically to what's already in the vault.
        declared: dict[str, Any] = {}
        configs = self._manifest_source.get("pam_configurations") or []
        if isinstance(configs, list) and configs and isinstance(configs[0], dict):
            for key, value in configs[0].items():
                if key in {"uid_ref", "mode"}:
                    continue
                declared[key] = value
        declared.setdefault("title", config["config_name"])
        return LiveRecord(
            keeper_uid=config["config_uid"],
            title=config["config_name"],
            resource_type="pam_configuration",
            folder_uid=None,
            payload=declared,
            marker=marker,
        )

    def _keeper_uid_reference_pam_config_records(self) -> list[LiveRecord]:
        """Build synthetic LiveRecords for pam_configurations with mode=reference_existing + keeper_uid.

        These entries declare a pre-existing PAM configuration by its Keeper UID so
        that industry manifests can reference it via uid_ref without the planner
        trying to create it. The LiveRecord anchors the uid_ref → keeper_uid mapping
        for any resources that use pam_configuration_uid_ref.
        """
        project_name = self._manifest_name or "unknown"
        records: list[LiveRecord] = []
        for cfg in _reference_existing_pam_configs(self._manifest_source):
            uid_ref = cfg.get("uid_ref") or ""
            title = cfg.get("title") or uid_ref
            keeper_uid = cfg["keeper_uid"]
            marker = encode_marker(
                uid_ref=uid_ref,
                manifest=project_name,
                resource_type="pam_configuration",
            )
            records.append(
                LiveRecord(
                    keeper_uid=keeper_uid,
                    title=title,
                    resource_type="pam_configuration",
                    folder_uid=None,
                    payload={"title": title, "keeper_uid": keeper_uid},
                    marker=marker,
                )
            )
        return records

    # ── APPLY: PAM PROJECT SCAFFOLD ─────────────────────────────────────────────
    def _ensure_reference_project_scaffold(
        self,
        *,
        project_name: str,
        gateway_app_uid: str,
        existing_resources_folder_name: str | None = None,
        existing_users_folder_name: str | None = None,
    ) -> dict[str, str]:
        """Create or locate PAM project shared folders and share them with the gateway KSM app.

        When ``existing_resources_folder_name`` / ``existing_users_folder_name`` are
        supplied (derived from the PAM config's pre-existing shared folder titles via
        ``_resolve_pam_config_by_keeper_uid``), those folder names are used directly and
        the scaffold lookup is performed against the PAM environment's existing folder
        tree rather than inventing a new ``project_name``-based path. This prevents
        a case where resources would be written to an unlinked folder and ``pam project extend``
        silently ignores them.

        Folder names containing ``/`` (e.g. ``OT/Manufacturing — Core PAM - Resources``)
        are escaped as ``//`` in Commander path strings per Commander's convention.
        """
        root_name = "PAM Environments"

        def _escape_folder_name(name: str) -> str:
            """Escape literal '/' in a folder name component for use in Commander paths."""
            return name.replace("/", "//")

        if existing_resources_folder_name and existing_users_folder_name:
            # Use the existing PAM project folder structure — avoid creating orphaned folders.
            # The existing folders live under PAM Environments/<base_project>/; discover the
            # parent by stripping the " - Resources" suffix from the existing folder name.
            base_name = existing_resources_folder_name.replace(" - Resources", "").strip()
            project_path = f"{root_name}/{_escape_folder_name(base_name)}"
            resources_name = existing_resources_folder_name
            users_name = existing_users_folder_name
        else:
            project_path = f"{root_name}/{project_name}"
            resources_name = f"{project_name} - Resources"
            users_name = f"{project_name} - Users"

        resources_path = f"{project_path}/{_escape_folder_name(resources_name)}"
        users_path = f"{project_path}/{_escape_folder_name(users_name)}"

        self._ensure_folder_exists(root_name)
        self._ensure_folder_exists(project_path)
        self._ensure_shared_folder_exists(resources_path)
        self._ensure_shared_folder_exists(users_path)

        project_entries = _load_json(
            self._run_cmd(["ls", "--format", "json", project_path]),
            command=f"ls --format json {project_path}",
        )
        resources_uid = _entry_uid_by_name(project_entries, resources_name)
        users_uid = _entry_uid_by_name(project_entries, users_name)
        if not resources_uid or not users_uid:
            raise CapabilityError(
                reason=f"Commander did not return the shared folders for {project_path}",
                next_action=f'inspect `keeper ls --format json "{project_path}"` and confirm scaffold creation succeeded',
            )

        if gateway_app_uid:
            self._share_folder_to_ksm_app(folder_uid=resources_uid, app_uid=gateway_app_uid)
            self._share_folder_to_ksm_app(folder_uid=users_uid, app_uid=gateway_app_uid)
        self._folder_uid = resources_uid
        self.last_resolved_folder_uid = resources_uid
        self._resolved_resources_folder_uid = resources_uid
        self.last_resolved_users_folder_uid = users_uid
        return {
            "resources_uid": resources_uid,
            "users_uid": users_uid,
            "resources_name": resources_name,
            "users_name": users_name,
            # Escaped names for use in pam-project-extend JSON payloads.
            # PAMProjectExtendCommand.split_folder_path() also interprets '/'
            # as a path separator, so folder names containing a literal '/'
            # (e.g. "OT/Manufacturing — Core PAM - Resources") must be escaped
            # to "OT//Manufacturing — Core PAM - Resources" in folder_path fields.
            "resources_name_escaped": _escape_folder_name(resources_name),
            "users_name_escaped": _escape_folder_name(users_name),
        }

    def _pam_apply_manifest_shared_folder_permissions(
        self, *, resources_uid: str | None, users_uid: str | None
    ) -> None:
        """Apply manifest-declared per-user grants on the PAM project shared folders.

        Reads ``shared_folders.{resources,users}.permissions[]`` from
        ``_manifest_source`` and grants each entry via
        ``share-folder -a grant -e <name> -f -p <manage_records> -o <manage_users>``.

        Schema vs provider gap: ``pam-environment.v1`` has shipped with
        ``shared_folder_block.permissions[]`` (each row carrying
        ``name`` / ``manage_users`` / ``manage_records`` / ``can_edit``
        / ``can_share``) since the v1 manifest landed, and the Pydantic model
        in ``core/models.py::SharedFolderBlock`` parses it without error.
        The provider scaffold (``_ensure_reference_project_scaffold``) only
        shared the folders with the gateway KSM app — the per-user grants
        round-tripped through the parser and were dropped. This method closes
        the wire-through.

        Scope:

        - ``manage_records`` and ``manage_users`` map to ``-p`` and ``-o`` on
          ``share-folder grant``.
        - ``can_edit`` and ``can_share`` are folder-default record permissions
          (``-d`` / ``-s``) — they live on the parent ``shared_folder_block``
          itself, NOT per-user, and are applied at folder-create time via
          ``_create_shared_folder``. Per-user record-permission overrides are
          not supported by Commander's ``share-folder grant`` for user
          grantees; if a manifest carries those fields on a permission row
          we accept them through validation (schema-defined) but do not act
          on them here — adding them would silently mislead the operator
          since Commander would reject the argv combination.
        - A single failing grant emits a WARN and continues — apply does not
          abort because one bad row should not undo the other declarative
          grants or the gateway scaffold.
        """
        blocks = self._manifest_source.get("shared_folders") or {}
        if not isinstance(blocks, Mapping):
            return
        for kind, folder_uid in (("resources", resources_uid), ("users", users_uid)):
            block = blocks.get(kind)
            if not folder_uid or not isinstance(block, Mapping):
                continue
            permissions = block.get("permissions") or []
            if not isinstance(permissions, list):
                continue
            for perm in permissions:
                if not isinstance(perm, Mapping):
                    continue
                name = str(perm.get("name") or "").strip()
                if not name:
                    continue
                try:
                    self._share_folder_to_grantee(
                        shared_folder_uid=folder_uid,
                        grantee_kind="user",
                        identifier=name,
                        manage_records=bool(perm.get("manage_records")),
                        manage_users=bool(perm.get("manage_users")),
                    )
                except CapabilityError as exc:
                    LOGGER.warning(
                        "pam-environment: share-folder grant to '%s' on %s folder %s failed: %s",
                        name,
                        kind,
                        folder_uid,
                        exc,
                    )

    # ── APPLY: REFERENCE RESOLUTION ────────────────────────────────────────────
    def _invalidate_pam_gateway_rows_cache(self) -> None:
        for attr in tuple(vars(self)):
            if attr.startswith("_pam_gateway_rows_cache"):
                delattr(self, attr)

    def _all_gateways_reference_existing(self) -> bool:
        gateways = self._manifest_source.get("gateways")
        if not isinstance(gateways, list) or not gateways:
            return False
        return all(
            isinstance(gateway, Mapping)
            and gateway.get("mode", "reference_existing") == "reference_existing"
            for gateway in gateways
        )

    def _declared_gateway_uid_for_import(self, payload: dict[str, Any]) -> str:
        config = payload.get("pam_configuration") or {}
        if not isinstance(config, Mapping):
            return ""
        direct_uid = str(config.get("gateway_uid") or "").strip()
        if direct_uid:
            return direct_uid
        gateway_name = str(config.get("gateway_name") or "").strip()
        gateways = self._manifest_source.get("gateways") or []
        for gateway in gateways:
            if not isinstance(gateway, Mapping):
                continue
            if gateway_name and str(gateway.get("name") or "").strip() != gateway_name:
                continue
            keeper_uid = str(gateway.get("keeper_uid") or "").strip()
            if keeper_uid:
                return keeper_uid
        return ""

    def _existing_gateway_for_import_payload(
        self,
        payload: dict[str, Any],
        *,
        require_existing: bool,
    ) -> dict[str, str] | None:
        config = payload.get("pam_configuration") or {}
        if not isinstance(config, Mapping):
            return None
        gateway_uid = self._declared_gateway_uid_for_import(payload)
        gateway_name = str(config.get("gateway_name") or "").strip()
        if not gateway_uid and not gateway_name:
            return None
        gateway_rows = self._pam_gateway_rows()
        if gateway_uid:
            row = next(
                (row for row in gateway_rows if row.get("gateway_uid") == gateway_uid),
                None,
            )
            if row is not None:
                return row
            raise CapabilityError(
                reason=f"gateway_uid '{gateway_uid}' not found in `keeper pam gateway list`",
                next_action="register the gateway first or update the manifest to a live gateway UID",
            )
        row = next(
            (row for row in gateway_rows if row.get("gateway_name") == gateway_name),
            None,
        )
        if row is not None:
            return row
        if require_existing:
            raise CapabilityError(
                reason=f"reference-existing gateway '{gateway_name}' not found in `keeper pam gateway list`",
                next_action="update the manifest to a real gateway name/keeper_uid or create the gateway first",
            )
        return None

    def _extend_config_name_for_create(self, payload: dict[str, Any]) -> str:
        config = payload.get("pam_configuration") or {}
        if isinstance(config, Mapping):
            name = str(config.get("title") or "").strip()
            if name:
                return name
        declared = self._declared_managed_pam_configuration()
        name = str(declared.get("title") or declared.get("uid_ref") or "").strip()
        if name:
            return name
        raise CapabilityError(
            reason="pam_configuration create requires title for pam project extend",
            next_action="set pam_configurations[].title before apply",
        )

    def _resolve_reference_gateway(self, payload: dict[str, Any]) -> dict[str, str]:
        """Resolve a manifest-declared reference gateway to live row data."""
        config = payload.get("pam_configuration") or {}
        gateway_name = str(config.get("gateway_name") or "").strip()
        try:
            gateway_row = self._existing_gateway_for_import_payload(
                payload,
                require_existing=True,
            )
        except CapabilityError as exc:
            ident = self._declared_gateway_uid_for_import(payload) or gateway_name
            raise CapabilityError(
                reason=f"reference-existing gateway '{ident}' not found in `keeper pam gateway list`",
                next_action="update the manifest to a real gateway name/keeper_uid or create the gateway first",
            ) from exc
        if gateway_row is None:
            raise CapabilityError(
                reason="manifest does not declare a gateway for this PAM configuration",
                next_action="set pam_configurations[].gateway_uid_ref before apply",
            )
        return gateway_row

    def _declared_managed_pam_configuration(self) -> dict[str, Any]:
        configs = self._manifest_source.get("pam_configurations") or []
        for config in configs:
            if isinstance(config, dict) and config.get("mode") != "reference_existing":
                return config
        raise CapabilityError(
            reason="manifest has no managed pam_configuration to create",
            next_action="add pam_configurations[] with environment/title or use mode: reference_existing + keeper_uid",
        )

    def _create_pam_configuration_for_existing_gateway(
        self,
        *,
        gateway: dict[str, str],
        shared_folder_uid: str,
    ) -> None:
        """Create the declared PAM config without creating a duplicate gateway."""
        config = self._declared_managed_pam_configuration()
        title = str(config.get("title") or config.get("uid_ref") or "").strip()
        environment = str(config.get("environment") or "").strip()
        if not title or not environment:
            raise CapabilityError(
                reason="pam_configuration create requires title and environment",
                next_action="set pam_configurations[].title and pam_configurations[].environment",
            )
        argv = [
            "pam",
            "config",
            "new",
            "--environment",
            environment,
            "--title",
            title,
            "--gateway",
            gateway["gateway_uid"],
            "--shared-folder",
            shared_folder_uid,
        ]
        option_flags = {
            "connections": "--connections",
            "tunneling": "--tunneling",
            "rotation": "--rotation",
            "remote_browser_isolation": "--remote-browser-isolation",
            "graphical_session_recording": "--connections-recording",
            "text_session_recording": "--typescript-recording",
            "ai_threat_detection": "--ai-threat-detection",
            "ai_terminate_session_on_detection": "--ai-terminate-session-on-detection",
        }
        options = config.get("options") or {}
        if isinstance(options, Mapping):
            for key, flag in option_flags.items():
                value = options.get(key)
                if value:
                    argv.extend([flag, str(value)])
        field_flags = {
            "network_id": "--network-id",
            "network_cidr": "--network-cidr",
            "aws_id": "--aws-id",
            "aws_access_key_id": "--access-key-id",
            "aws_secret_access_key": "--access-secret-key",
            "az_entra_id": "--azure-id",
            "az_client_id": "--client-id",
            "az_client_secret": "--client-secret",
            "az_subscription_id": "--subscription_id",
            "az_tenant_id": "--tenant-id",
            "dom_domain_id": "--domain-id",
            "dom_hostname": "--domain-hostname",
            "dom_port": "--domain-port",
            "dom_network_cidr": "--domain-network-cidr",
            "dom_administrative_credential_uid_ref": "--domain-admin",
            "oci_id": "--oci-id",
            "oci_admin_id": "--oci-admin-id",
            "oci_admin_public_key": "--oci-admin-public-key",
            "oci_admin_private_key": "--oci-admin-private-key",
            "oci_tenancy": "--oci-tenancy",
            "oci_region": "--oci-region",
            "gcp_id": "--gcp-id",
            "gcp_service_account_key": "--service-account-key",
            "gcp_google_admin_email": "--google-admin-email",
        }
        for key, flag in field_flags.items():
            value = config.get(key)
            if value not in (None, ""):
                argv.extend([flag, str(value)])
        for key, flag in (
            ("aws_region_names", "--region-name"),
            ("az_resource_groups", "--resource-group"),
            ("gcp_region_names", "--gcp-region"),
            ("port_mapping", "--port-mapping"),
        ):
            values = config.get(key) or []
            if isinstance(values, list):
                for value in values:
                    argv.extend([flag, str(value)])
        for key, flag in (
            ("dom_use_ssl", "--domain-use-ssl"),
            ("dom_scan_dc_cidr", "--domain-scan-dc-cidr"),
        ):
            value = config.get(key)
            if value is not None:
                argv.extend([flag, "true" if bool(value) else "false"])
        schedule = config.get("default_rotation_schedule")
        if isinstance(schedule, Mapping) and schedule.get("cron"):
            argv.extend(["--schedule", str(schedule["cron"])])
        self._run_cmd(argv)

    def _resolve_reference_configuration(self, payload: dict[str, Any]) -> dict[str, str]:
        """Resolve manifest-declared reference gateway/config names to live UIDs."""
        config_name = str((payload.get("pam_configuration") or {}).get("title", "")).strip()
        gateway_name = str((payload.get("pam_configuration") or {}).get("gateway_name", "")).strip()

        config_rows = self._pam_config_rows()

        gateway_row = self._resolve_reference_gateway(payload)
        config_row = next((row for row in config_rows if row["config_name"] == config_name), None)
        if config_row is None and not config_name and gateway_row is not None:
            matches = [
                row for row in config_rows if row["gateway_uid"] == gateway_row["gateway_uid"]
            ]
            if len(matches) == 1:
                config_row = matches[0]

        if gateway_row is None:
            raise CapabilityError(
                reason=f"reference-existing gateway '{gateway_name}' not found in `keeper pam gateway list`",
                next_action="update the manifest to a real gateway name or create the gateway first",
            )
        if config_row is None:
            raise CapabilityError(
                reason=(
                    f"reference-existing PAM configuration '{config_name}' not found and no unique configuration "
                    f"was attached to gateway '{gateway_name}'"
                ),
                next_action="update the manifest title or bind the gateway to exactly one PAM configuration",
            )
        return {
            "gateway_name": gateway_row["gateway_name"],
            "gateway_uid": gateway_row["gateway_uid"],
            "app_uid": gateway_row["app_uid"],
            "config_uid": config_row["config_uid"],
            "config_name": config_row["config_name"],
        }

    def _resolve_pam_config_by_keeper_uid(self, keeper_uid: str) -> dict[str, str]:
        """Resolve a PAM configuration to its live row data using its Keeper UID.

        Used when a manifest declares ``mode: reference_existing`` + ``keeper_uid``
        directly (no gateway name required). Returns the same shape dict as
        ``_resolve_reference_configuration`` so the apply flow can use ``pam project extend``.
        """
        gateway_rows = self._pam_gateway_rows()
        config_rows = self._pam_config_rows()
        config_row = next((row for row in config_rows if row.get("config_uid") == keeper_uid), None)
        if config_row is None:
            raise CapabilityError(
                reason=f"pam_configuration with keeper_uid='{keeper_uid}' not found in `keeper pam config list`",
                next_action=(
                    "ensure the PAM configuration exists and is accessible to the logged-in user; "
                    "run `keeper pam config list --format json` to inspect"
                ),
            )
        # Find the associated gateway for its app_uid (needed for scaffold sharing)
        gateway_uid = config_row.get("gateway_uid") or ""
        gateway_row = next(
            (row for row in gateway_rows if row.get("gateway_uid") == gateway_uid), None
        )
        app_uid = gateway_row["app_uid"] if gateway_row else ""
        if not app_uid:
            LOGGER.warning(
                "pam_configuration keeper_uid='%s' has no linked gateway; "
                "shared folder KSM app sharing will be skipped",
                keeper_uid,
            )
        return {
            "gateway_name": gateway_row["gateway_name"] if gateway_row else "",
            "gateway_uid": gateway_uid,
            "app_uid": app_uid,
            "config_uid": config_row["config_uid"],
            "config_name": config_row["config_name"],
            # Include existing shared folder info so the apply flow can use the
            # PAM project's pre-existing folder names instead of inventing new ones
            # based on the manifest name.  shared_folder_title is the USERS folder
            # (e.g. "acme-fintech-pam - Users"); derive resources folder by suffix swap.
            "existing_users_folder_title": config_row.get("shared_folder_title", ""),
            "existing_resources_folder_title": (
                config_row.get("shared_folder_title", "").replace(" - Users", " - Resources")
                if config_row.get("shared_folder_title", "").endswith(" - Users")
                else config_row.get("shared_folder_title", "").replace(" - users", " - Resources")
            ),
        }

    def _pam_gateway_cache_attr(self, target_mc: Any) -> str:
        if target_mc is None:
            return "_pam_gateway_rows_cache"
        suffix = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in str(target_mc))
        return f"_pam_gateway_rows_cache_{suffix}"

    def _pam_gateway_rows_from_payload(self, data: Any) -> list[dict[str, str]]:
        if isinstance(data, dict):
            items = data.get("gateways") or []
        else:
            items = []
        rows: list[dict[str, str]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            rows.append(
                {
                    "gateway_uid": str(item.get("gateway_uid") or ""),
                    "gateway_name": str(item.get("gateway_name") or ""),
                    "app_uid": str(item.get("ksm_app_uid") or item.get("app_uid") or ""),
                    "app_title": str(item.get("ksm_app_name") or item.get("app_title") or ""),
                    "status": str(item.get("status") or ""),
                }
            )
        return rows

    def _pam_gateway_rows_with_params(self, params: Any) -> list[dict[str, str]]:
        """Return gateway rows using MC-scoped KeeperParams from _with_mc_context."""
        try:
            from keepercommander import api
            from keepercommander.commands.discoveryrotation import (
                PAMGatewayListCommand,
            )

            api.sync_down(params)
            try:
                api.query_enterprise(params)
            except Exception:  # noqa: BLE001 - intentional broad catch: best-effort enterprise warmup
                pass
            raw = PAMGatewayListCommand().execute(params, format="json")
        except Exception as exc:
            raise CapabilityError(
                reason=f"MC-scoped pam gateway list failed: {type(exc).__name__}: {exc}",
                next_action="check managed-company context and retry",
            ) from exc
        data = _load_json(
            raw if isinstance(raw, str) else "",
            command="pam gateway list --format json",
        )
        return self._pam_gateway_rows_from_payload(data)

    def _pam_gateway_rows(self) -> list[dict[str, str]]:
        """Return PAM gateway rows using Commander's JSON output.

        Response: ``{"gateways": [{gateway_uid, gateway_name, ksm_app_uid,
        status, ...}, ...]}``.

        Results are cached per session to avoid repeated network calls between
        the plan and apply phases (which can cause timeout failures).
        """
        target_mc = self._manifest_source.get("target_mc")
        cache_attr = self._pam_gateway_cache_attr(target_mc)
        cached = getattr(self, cache_attr, None)
        if cached is not None:
            return cached

        if target_mc:
            rows = self._with_mc_context(
                target_mc,
                lambda mc_params: self._pam_gateway_rows_with_params(mc_params),
            )
            setattr(self, cache_attr, rows)
            return rows

        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                raw = self._run_cmd(["pam", "gateway", "list", "--format", "json"])
                data = _load_json(raw, command="pam gateway list --format json")
                rows = self._pam_gateway_rows_from_payload(data)
                setattr(self, cache_attr, rows)
                return rows
            except Exception as exc:  # noqa: BLE001 - intentional broad catch: PAM gateway discovery fallback
                last_exc = exc
                LOGGER.warning(
                    "_pam_gateway_rows attempt %d failed: %s — retrying", attempt + 1, exc
                )

        raise CapabilityError(
            reason=f"pam gateway list failed after 3 attempts: {last_exc}",
            next_action="check network connectivity and retry",
        )

    def _pam_config_rows(self) -> list[dict[str, str]]:
        """Return PAM configuration rows using Commander's JSON output.

        Commander release `18.0.0+` exposes ``pam config list --format json``
        (``keepercommander/commands/discoveryrotation.py`` L1729-1967).
        Response: ``{"configurations": [{uid, config_name, config_type,
        shared_folder: {name, uid}, gateway_uid, resource_record_uids,
        ...}, ...]}``.

        Results are cached per session to avoid repeated network calls.
        """
        cached = getattr(self, "_pam_config_rows_cache", None)
        if cached is not None:
            return cached

        raw = self._run_cmd(["pam", "config", "list", "--format", "json"])
        data = _load_json(raw, command="pam config list --format json")
        if isinstance(data, dict):
            items = data.get("configurations") or []
        else:
            items = []
        rows: list[dict[str, str]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sf = item.get("shared_folder") or {}
            rows.append(
                {
                    "config_uid": str(item.get("uid") or ""),
                    "config_name": str(item.get("config_name") or ""),
                    "gateway_uid": str(item.get("gateway_uid") or ""),
                    "shared_folder_title": str(sf.get("name") or "")
                    if isinstance(sf, dict)
                    else "",
                    "shared_folder_uid": str(sf.get("uid") or "") if isinstance(sf, dict) else "",
                }
            )
        self._pam_config_rows_cache = rows  # type: ignore[attr-defined]
        return rows

    def _resolve_project_resources_folder(self, project_name: str) -> str:
        """Resolve and cache the resources shared folder UID for a PAM project."""
        return self._resolve_project_scaffold_folders(project_name)["resources_uid"]

    def export_pam_project_json(self, project_uid: str) -> dict[str, Any]:
        """Return Commander-shaped PAM project JSON, preferring probed native export."""
        native = self._try_native_pam_project_export(project_uid)
        if native is not None:
            return native
        LOGGER.debug("using synthesized PAM project export path for project %s", project_uid)
        return self._synthesise_pam_project_export(project_uid)

    def _try_native_pam_project_export(self, project_uid: str) -> dict[str, Any] | None:
        """Try Commander's native PAM project export command."""
        if not _supports_pam_project_export():
            return None
        try:
            raw = self._run_cmd(["pam", "project", "export", "--project-uid", project_uid])
            data = _load_json(
                raw,
                command="pam project export --project-uid <uid>",
            )
            if not isinstance(data, dict):
                raise CapabilityError(
                    reason="Commander returned non-object JSON from `pam project export`",
                    next_action=(
                        "install or align to a Commander build with structured PAM project export "
                        "(18.0.3 or newer)"
                    ),
                )
            LOGGER.debug("using native PAM project export path for project %s", project_uid)
            return data
        except (CapabilityError, OSError, ValueError):
            LOGGER.debug(
                "native PAM project export failed; falling back to synthesized path",
                exc_info=True,
            )
            return None

    def _synthesise_pam_project_export(self, project_uid: str) -> dict[str, Any]:
        """Synthesize PAM project export JSON from folder listing records."""
        entries = _load_json(
            self._run_cmd(["ls", "--format", "json", project_uid]),
            command=f"ls --format json {project_uid}",
        )
        if not isinstance(entries, list):
            raise CapabilityError(
                reason="Commander returned non-array JSON from project folder `ls`",
                next_action="inspect `keeper ls --format json <project_uid>` and retry",
            )
        records: list[dict[str, Any]] = []
        for entry in entries:
            if not isinstance(entry, Mapping) or entry.get("type") != "record":
                continue
            uid = str(entry.get("uid") or "")
            if not uid:
                continue
            payload = _load_json(
                self._run_cmd(["get", uid, "--format", "json"]),
                command=f"get {uid} --format json",
            )
            if isinstance(payload, dict):
                records.append(payload)
        return {"records": records}

    def _resolve_project_scaffold_folders(self, project_name: str) -> dict[str, str]:
        """Resolve and cache PAM project resources/users shared folder UIDs."""
        # Commander's `ls <path>` returns the CHILDREN of that path, not the
        # path entry itself. So `ls "PAM Environments"` already gives us the
        # project folders directly — no extra layer to strip.
        project_entries = _load_json(
            self._run_cmd(["ls", "--format", "json", "PAM Environments"]),
            command="ls --format json PAM Environments",
        )
        project_uid = _entry_uid_by_name(project_entries, project_name)
        if not project_uid:
            raise CapabilityError(
                reason=f"Commander did not return project folder '{project_name}' under PAM Environments",
                next_action='inspect `keeper ls --format json "PAM Environments"` and confirm import created the project folder',
            )

        resources_entries = _load_json(
            self._run_cmd(["ls", "--format", "json", project_uid]),
            command=f"ls --format json {project_uid}",
        )
        resources_name = f"{project_name} - Resources"
        resources_uid = _entry_uid_by_name(resources_entries, resources_name)
        if not resources_uid:
            raise CapabilityError(
                reason=f"Commander did not return resources folder '{resources_name}' under project '{project_name}'",
                next_action=f"inspect `keeper ls --format json {project_uid}` and confirm import created the Resources folder",
            )
        self._folder_uid = resources_uid
        self.last_resolved_folder_uid = resources_uid
        self._resolved_resources_folder_uid = resources_uid
        users_name = f"{project_name} - Users"
        users_uid = _entry_uid_by_name(resources_entries, users_name)
        self.last_resolved_users_folder_uid = users_uid
        return {
            "resources_uid": resources_uid,
            "users_uid": users_uid or "",
        }

    # ── GATEWAY LIFECYCLE ──────────────────────────────────────────────────────
    def _pam_gateway_new(
        self,
        name: str,
        ksm_app_name: str,
        node_id: str | None = None,
    ) -> str:
        """Create a PAM gateway and optionally assign its enterprise node."""
        # BUG-14 FIX: use --config-init b64 so Commander uses
        # DISCOVERY_AND_ROTATION_CONTROLLER client type internally via
        # gateway_helper.create_gateway.  Without --config-init the raw OTT
        # (US:xxx) is returned, but using --config-init b64 we get the
        # base64-encoded JSON that Docker/Podman containers expect as
        # GATEWAY_CONFIG.  Containers initialised with a plain
        # secrets-manager-client-add token (no controller type) always
        # receive HTTP 401 from keepersecurity.com.
        args = [
            "pam",
            "gateway",
            "new",
            "--name",
            name,
            "--application",
            ksm_app_name,
            "--config-init",
            "b64",
            "--return_value",
        ]
        result = self._run_pam_gateway_in_process(args)
        if node_id:
            self._pam_gateway_edit(gateway=name, node_id=node_id)
        return result

    def _pam_gateway_edit(
        self,
        *,
        gateway: str,
        name: str | None = None,
        node_id: str | None = None,
    ) -> str:
        """Edit a PAM gateway's name or enterprise node."""
        args = ["pam", "gateway", "edit", "--gateway", gateway]
        if name:
            args += ["--name", name]
        if node_id:
            args += ["--node-id", node_id]
        return self._run_pam_gateway_in_process(args)

    def _pam_gateway_remove(self, gateway: str) -> str:
        """Remove a PAM gateway by name or UID."""
        return self._run_pam_gateway_in_process(["pam", "gateway", "remove", "--gateway", gateway])


_PAMCoreMixin = _PamCoreMixin
