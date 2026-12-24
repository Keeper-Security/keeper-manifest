"""Gateway lifecycle and scaffold methods mixin for PamCoreHandler."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from keeper_manifest.core.checkpoint import ApplyCheckpoint
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import (
    CapabilityError,
    OwnershipError,
    translates_commander_errors,
)
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    assert_outcomes_postconditions,
    noop_outcome,
    outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.core.redact import redact
from keeper_manifest.providers._commander.provider_helpers import (
    _pilot_observation,
    _pilot_row,
    _pilot_session,
)
from keeper_manifest.providers._commander_cli_helpers import (
    _assert_pam_discovery_folder,
    _assert_pam_scaffold_shared_folder,
    _field_drift,
    _load_json,
    _pam_shared_folder_owner_uids,
)
from keeper_manifest.providers._commander_facade import (
    commander_module,
    keeper_api_module,
    pam_gateway_list_command_class,
    tunnel_dag_class,
)
from keeper_manifest.providers.commander_cli import (
    LOGGER,
)


def _runtime_pam_core() -> Any:
    from keeper_manifest.providers._commander_handlers import pam_core

    return pam_core


class _PamCoreGatewayMixin:
    """Gateway lifecycle, relationships, and scaffold methods for PamCoreHandler."""

    _create_ksm_app: Any
    _declared_managed_pam_configuration: Any
    _discover: Any
    _ensure_folder_exists: Any
    _ensure_shared_folder_exists: Any
    _get_keeper_params: Any
    _get_manifest_source: Any
    _get_provider_attr: Any
    _invalidate_pam_gateway_rows_cache: Any
    _journal_prior: Any
    _ksm_app_rows: Any
    _pam_gateway_cache_attr: Any
    _pam_gateway_edit: Any
    _pam_gateway_new: Any
    _pam_gateway_remove: Any
    _pam_gateway_rows: Any
    _pam_gateway_rows_from_payload: Any
    _pam_gateway_rows_with_params: Any
    _run_cmd: Any
    _run_pam_gateway_in_process: Any
    _set_folder_uid: Any
    _set_last_resolved_folder_uid: Any
    _set_last_resolved_users_folder_uid: Any
    _set_provider_attr: Any
    _set_resolved_resources_folder_uid: Any
    _share_folder_to_grantee: Any
    _share_folder_to_ksm_app: Any
    _supports_pam_project_export: Any
    _with_mc_context: Any

    def apply_gateway_lifecycle_changes(
        self,
        plan: Plan,
        changes: list[Change],
        *,
        dry_run: bool,
        checkpoint: ApplyCheckpoint | None = None,
    ) -> list[ApplyOutcome]:
        """Apply gateway create/update/delete changes outside PAM project import."""
        session = _pilot_session(self)
        if session is not None and not dry_run:
            checkpoint = session.checkpoint
        outcomes: list[ApplyOutcome] = []
        for change in changes:
            if session is not None and not dry_run:
                if change.kind is ChangeKind.CREATE:
                    raise CapabilityError(
                        reason="token/config-only gateway creation lacks a scoped stable UID ownership contract (no native controller UID binding); refusing before app/gateway effects"
                    )
                if change.kind is ChangeKind.UPDATE and not any(
                    (change.after or {}).get(k) for k in ("name", "node_id")
                ):
                    outcomes.append(
                        noop_outcome(change, {"reason": "no gateway edit fields changed"})
                    )
                    continue
            with _pilot_row(
                self, change, outcomes, dry_run=dry_run, observer=self._observe_journal_row
            ):
                payload = change.after if change.kind is not ChangeKind.DELETE else change.before
                name = str(payload.get("name") or change.title or change.uid_ref or "")
                ck_uid = str(change.uid_ref or name)
                if checkpoint and not dry_run and ck_uid and checkpoint.is_applied(ck_uid):
                    LOGGER.info("apply checkpoint: skipping gateway uid_ref=%s", ck_uid)
                    outcomes.append(
                        outcome(
                            change, change.kind.value, {"checkpoint_skipped": True}, uid_ref=ck_uid
                        )
                    )
                    continue
                if change.kind is ChangeKind.CREATE:
                    ksm_app_name = str(payload.get("ksm_application_name") or "")
                    if not ksm_app_name:
                        raise CapabilityError.from_command(
                            family="pam-environment.v1",
                            command="PAMCreateGatewayCommand",
                            reason="gateway mode:create requires ksm_application_name",
                            uid_ref=change.uid_ref,
                            resource_type=change.resource_type,
                            next_action="set gateways[].ksm_application_name before apply",
                        )
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "create",
                                {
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
                        outcome(
                            change,
                            "create",
                            {
                                "dry_run": False,
                                "manager_marker": "not-applicable",
                                "one_time_token_returned": True,  # nosec B105
                                "manifest": plan.manifest_name,
                            },
                        )
                    )
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        assert_outcomes_postconditions(outcomes, dry_run=dry_run)
                        checkpoint.record_outcome(outcomes[-1])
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
                        outcomes.append(outcome(change, "update", details))
                        continue
                    if not new_name and not node_id:
                        outcomes.append(
                            noop_outcome(change, {"reason": "no gateway edit fields changed"})
                        )
                        continue
                    self._pam_gateway_edit(
                        gateway=gateway,
                        name=str(new_name) if new_name else None,
                        node_id=str(node_id) if node_id else None,
                    )
                    outcomes.append(outcome(change, "update", {"dry_run": False}))
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        assert_outcomes_postconditions(outcomes, dry_run=dry_run)
                        checkpoint.record_outcome(outcomes[-1])
                    continue

                if change.kind is ChangeKind.DELETE:
                    gateway = change.keeper_uid or name
                    if dry_run:
                        outcomes.append(
                            outcome(
                                change,
                                "delete",
                                {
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
                    outcomes.append(outcome(change, "delete", {"dry_run": False, "removed": True}))
                    if checkpoint and ck_uid and not hasattr(checkpoint, "journal"):
                        assert_outcomes_postconditions(outcomes, dry_run=dry_run)
                        checkpoint.record_outcome(outcomes[-1])
                    continue

                outcomes.append(
                    noop_outcome(change, {"reason": change.reason or "non-actionable gateway row"})
                )
        return outcomes

    def _fresh_gateway_rows(self) -> list[dict[str, str]]:
        """Expire both observation caches while retaining provider/MC forwarding."""
        self._invalidate_pam_gateway_rows_cache()
        helper = commander_module("keepercommander.commands.pam.gateway_helper")
        helper.invalidate_gateway_cache()
        return self._pam_gateway_rows()

    @staticmethod
    def _relation_uid(value: Any) -> str:
        utils = commander_module("keepercommander.utils")
        try:
            raw = value if isinstance(value, bytes) else utils.base64_url_decode(value)
            if not isinstance(raw, bytes) or len(raw) != 16:
                raise ValueError("UID must contain 16 bytes")
            canonical = str(utils.base64_url_encode(raw))
            if isinstance(value, str) and value != canonical:
                raise ValueError("UID is not canonical")
            return canonical
        except Exception as exc:
            raise CapabilityError(reason="PAM relationship lacks a valid exact native UID") from exc

    def _relation_target(self, ref: str, namespace: str, *, preflight: bool) -> str | None:
        session = _pilot_session(self)
        prefix = namespace + ":"
        from keeper_manifest.core.apply_state import KNOWN_REF_PREFIXES

        local_ref = ref.removeprefix(prefix)
        if not ref.startswith(prefix) and any(
            ref.startswith(known) for known in KNOWN_REF_PREFIXES
        ):
            raise CapabilityError(reason="PAM relationship reference has an unadmitted namespace")
        if session is not None and session.registry is not None:
            view = session.registry.for_scope(session.context, namespace)
            resolved = view.resolve_ref(ref)
            if resolved != ref:
                return self._relation_uid(resolved)
        block = "pam_configurations" if namespace == "keeper-pam:configs" else "gateways"
        declarations = [
            row
            for row in self._get_manifest_source().get(block, [])
            if row.get("uid_ref") == local_ref
        ]
        if len(declarations) != 1:
            raise CapabilityError(reason="PAM relationship reference is unresolved or ambiguous")
        declaration = declarations[0]
        if declaration.get("mode") == "reference_existing" and declaration.get("keeper_uid"):
            return self._relation_uid(declaration["keeper_uid"])
        plan = getattr(self, "_relationship_plan", None)
        changes = [
            row
            for row in (plan.changes if plan is not None else [])
            if row.uid_ref == local_ref
            and row.resource_type
            == ("pam_configuration" if block == "pam_configurations" else "gateway")
        ]
        if len(changes) == 1:
            if changes[0].keeper_uid:
                return self._relation_uid(changes[0].keeper_uid)
            if preflight and changes[0].kind is ChangeKind.CREATE:
                return None  # A same-batch producer is verified before its consumers.
        raise CapabilityError(
            reason="PAM relationship has no verified scoped target UID",
            next_action=f"add keeper_uid to {local_ref!r} under {block}",
        )

    def _configuration_controller(self, params: Any, config_uid: str) -> str:
        """Read the exact synced config facade, or its native controller endpoint."""
        api = getattr(_runtime_pam_core(), "keeper_api_module", keeper_api_module)()
        refresh = getattr(self, "_with_keeper_session_refresh", None)
        attempt = 0

        def _sync_active_params() -> Any:
            nonlocal attempt
            attempt += 1
            active = params if attempt == 1 else self._get_keeper_params()
            api.sync_down(active)
            return active

        active_params = refresh(_sync_active_params) if callable(refresh) else _sync_active_params()
        try:
            vault = commander_module("keepercommander.vault")
            record = vault.KeeperRecord.load(active_params, config_uid)
            if isinstance(record, vault.TypedRecord) and record.record_uid == config_uid:
                facade_module = commander_module("keepercommander.commands.pam.config_facades")
                facade = facade_module.PamConfigurationRecordFacade()
                facade.record = record
                if facade.controller_uid:
                    return self._relation_uid(facade.controller_uid)
        except Exception:
            # An unavailable record read is not authority; try the exact native endpoint.
            pass
        try:
            helper = commander_module("keepercommander.commands.pam.config_helper")
            utils = commander_module("keepercommander.utils")
            response = helper.configuration_controller_get(
                active_params, utils.base64_url_decode(config_uid)
            )
            return self._relation_uid(response.controllerUid)
        except Exception as exc:
            raise CapabilityError(
                reason="authoritative PAM configuration controller is unavailable"
            ) from exc

    def _project_relationships(
        self, change: Any, uid: str, *, session: Any, preflight: bool = False
    ) -> tuple[bool, dict[str, Any]]:
        payload = change.after or {}
        config_ref = payload.get("pam_configuration_uid_ref")
        gateway_ref = (
            payload.get("gateway_uid_ref") if change.resource_type == "pam_configuration" else None
        )
        if (
            not config_ref
            and not gateway_ref
            and change.kind is ChangeKind.UPDATE
            and change.uid_ref
        ):
            fn = getattr(self, "_get_manifest_source", None)
            raw_src = fn() if callable(fn) else None
            src = raw_src if isinstance(raw_src, Mapping) else {}
            local_uid_ref = (
                str(change.uid_ref)
                .removeprefix("keeper-pam:configs:")
                .removeprefix("keeper-pam:resources:")
            )
            block = (
                "pam_configurations" if change.resource_type == "pam_configuration" else "resources"
            )
            matches = [
                row
                for row in (src.get(block) or [])
                if isinstance(row, Mapping)
                and row.get("uid_ref") in {change.uid_ref, local_uid_ref}
            ]
            if len(matches) == 1:
                if change.resource_type == "pam_configuration":
                    gateway_ref = matches[0].get("gateway_uid_ref")
                else:
                    config_ref = matches[0].get("pam_configuration_uid_ref")
        if not config_ref and not gateway_ref:
            return True, {}
        if session is not None:
            session._assert_identity()
            if callable(session._runtime_resolver) and session.runtime_context is not None:
                if session._runtime_resolver() != session.runtime_context:
                    raise CapabilityError(reason="PAM relationship preparation context changed")
        params = self._get_keeper_params()
        proof: dict[str, Any] = {}
        desired = True
        if config_ref:
            expected_config = self._relation_target(
                str(config_ref), "keeper-pam:configs", preflight=preflight
            )
            dag_class = tunnel_dag_class()
            tokens = _runtime_pam_core().tunnel_get_keeper_tokens()(params)
            if expected_config is not None:
                try:
                    dag = dag_class(
                        params,
                        tokens[0],
                        tokens[1],
                        expected_config,
                        is_config=True,
                        transmission_key=tokens[2],
                    )
                    graph = dag.linking_dag
                    if not graph.has_graph:
                        graph.load()  # Constructor logs load errors; a direct read must surface them.
                    config_vertex = graph.get_vertex_by_uid(expected_config)
                    graph_available = bool(
                        graph.has_graph
                        and config_vertex
                        and dag.record.record_uid == expected_config
                    )
                    if not graph_available and not (preflight and change.kind is ChangeKind.CREATE):
                        raise CapabilityError(
                            reason="authoritative expected PAM configuration graph is unavailable"
                        )
                    if not preflight:
                        resource_uid = self._relation_uid(uid)
                        member = bool(
                            graph_available
                            and graph.get_vertex_by_uid(resource_uid)
                            and dag.resource_belongs_to_config(resource_uid)
                        )
                        proof["resource_to_configuration"] = {
                            "configuration_uid": expected_config,
                            "resource_uid": resource_uid,
                            "member": member,
                        }
                        desired = desired and member
                except Exception as exc:
                    raise CapabilityError(
                        reason="authoritative PAM resource membership is unavailable"
                    ) from exc
            elif not preflight:
                raise CapabilityError(reason="new PAM configuration has not been verified")
        if gateway_ref:
            expected_gateway = self._relation_target(
                str(gateway_ref), "keeper-pam:gateways", preflight=preflight
            )
            if uid:
                config_uid = self._relation_uid(uid)
                controller = self._configuration_controller(params, config_uid)
                if not preflight:
                    proof["configuration_to_gateway"] = {
                        "configuration_uid": config_uid,
                        "controller_uid": controller,
                    }
                    desired = desired and expected_gateway == controller
            elif not preflight:
                raise CapabilityError(reason="PAM configuration returned no stable UID")
            else:
                # A new configuration need not exist yet, but its native read capability must.
                helper = commander_module("keepercommander.commands.pam.config_helper")
                if not callable(helper.configuration_controller_get):
                    raise CapabilityError(
                        reason="native PAM controller read capability is unavailable"
                    )
        return desired, proof

    def _journal_preobserve(self, change: Any) -> Any:
        self._journal_prior: Any = None
        if change.resource_type != "gateway":
            if change.kind is ChangeKind.DELETE:
                params = self._get_keeper_params()
                getattr(_runtime_pam_core(), "keeper_api_module", keeper_api_module)().sync_down(
                    params
                )
                cache = getattr(params, "record_cache", None)
                if not isinstance(cache, dict) or change.keeper_uid not in cache:
                    raise CapabilityError(
                        reason="PAM delete lacks authoritative exact UID cache readback; refusing before effects"
                    )
                owners = getattr(params, "record_owner_cache", None)
                if (
                    not isinstance(owners, Mapping)
                    or getattr(owners.get(change.keeper_uid), "owner", None) is not True
                ):
                    raise OwnershipError(
                        reason="PAM delete native record ownership is unproven; refusing before effects"
                    )
            matches = [
                r
                for r in self._discover()
                if r.keeper_uid == change.keeper_uid
                and r.marker
                and r.marker.get("uid_ref") == change.uid_ref
                and r.marker.get("manifest") == getattr(self, "_journal_manifest_name", "")
            ]
            if len(matches) != 1:
                raise CapabilityError(reason="PAM resource lacks fresh exact scoped ownership")
            if (
                matches[0].owned is False
                or matches[0].payload.get("_vault_owner_verified") is False
            ):
                raise OwnershipError(reason="PAM resource is not natively owned; refusing mutation")
            if change.kind is ChangeKind.DELETE and (
                "_vault_owner_verified" in matches[0].payload
                and matches[0].payload["_vault_owner_verified"] is not True
            ):
                raise OwnershipError(
                    reason="PAM delete native record ownership is unverified; refusing before effects"
                )
            self._journal_prior = matches[0]
            return
        if change.kind in {ChangeKind.UPDATE, ChangeKind.DELETE}:
            gateway_matches = [
                r
                for r in self._fresh_gateway_rows()
                if str(r.get("gateway_uid") or "") == str(change.keeper_uid or "")
            ]
            if len(gateway_matches) != 1:
                raise CapabilityError(reason="PAM gateway journal target lacks a fresh stable UID")
            self._journal_prior = gateway_matches[0]

    def _observe_journal_row(self, change: Any, result: Any) -> Any:
        if change.resource_type != "gateway":
            return self._observe_project_row(change, result, session=_pilot_session(self))
        uid = result.keeper_uid or change.keeper_uid or ""
        if not uid:
            raise CapabilityError(
                reason="PAM lifecycle returned no stable UID; manual verification required"
            )
        rows = self._fresh_gateway_rows()
        matches = [r for r in rows if str(r.get("gateway_uid") or "") == uid]
        prior = getattr(self, "_journal_prior", None)
        owned = bool(prior and str(prior.get("gateway_uid")) == uid)
        if change.kind is ChangeKind.DELETE:
            desired = not matches
        else:
            row = matches[0] if len(matches) == 1 else None
            desired = bool(
                row
                and all(
                    row.get({"name": "gateway_name"}.get(k, k)) == v
                    for k, v in (change.after or {}).items()
                    if k not in {"uid_ref", "mode"}
                )
            )

        result = replace(result, keeper_uid=uid)
        return _pilot_observation(
            _pilot_session(self), change, result, rows, owned=owned, desired=desired
        )

    def _observe_project_row(self, change: Any, result: Any, *, session: Any) -> Any:
        if change.kind is ChangeKind.DELETE:
            params = self._get_keeper_params()
            getattr(_runtime_pam_core(), "keeper_api_module", keeper_api_module)().sync_down(params)
            cache = getattr(params, "record_cache", None)
            prior = getattr(self, "_journal_prior", None)
            owned = bool(prior and prior.keeper_uid == result.keeper_uid)
            return _pilot_observation(
                session,
                change,
                result,
                list(cache or {}),
                owned=owned,
                desired=isinstance(cache, dict) and result.keeper_uid not in cache,
            )
        batch_rows = getattr(self, "_batch_observed_rows", None)
        if batch_rows is not None:
            rows = list(batch_rows)
        else:
            getattr(_runtime_pam_core(), "keeper_api_module", keeper_api_module)().sync_down(
                self._get_keeper_params()
            )
            _get_attr = getattr(self, "_get_provider_attr", None)
            _set_fuid = getattr(self, "_set_folder_uid", None)
            if callable(_get_attr) and callable(_set_fuid):
                _prev_fuid = _get_attr("_folder_uid")
                try:
                    rows = self._discover()
                finally:
                    _set_fuid(_prev_fuid)
            else:
                rows = self._discover()
        matches = [r for r in rows if r.keeper_uid == result.keeper_uid]
        row = matches[0] if len(matches) == 1 else None
        owned = bool(
            row
            and row.marker
            and row.marker.get("uid_ref") == change.uid_ref
            and row.marker.get("manifest") == getattr(self, "_journal_manifest_name", "")
        )
        payload = change.after or {}
        desired = bool(
            row
            and row.title == payload.get("title", row.title)
            and row.resource_type == payload.get("type", change.resource_type)
            and row.payload.get("type", row.resource_type)
            == payload.get("type", change.resource_type)
            and not _field_drift(payload, row.payload)
        )
        relationships_match, relationship_proof = self._project_relationships(
            change, result.keeper_uid, session=session
        )
        evidence_rows: list[Any] = list(rows)
        if relationship_proof:
            evidence_rows.append({"native_relationships": relationship_proof})
        return _pilot_observation(
            session,
            change,
            result,
            evidence_rows,
            owned=owned,
            desired=desired and relationships_match,
        )

    # ── APPLY: TOP-LEVEL DISPATCH ────────────────────────────────────────────────

    def ensure_reference_project_scaffold(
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

        Folder names containing ``/`` (e.g. ``OT/Manufacturing - Core PAM - Resources``)
        are escaped as ``//`` in Commander path strings per Commander's convention.
        """

        def _escape_folder_name(name: str) -> str:
            """Escape literal '/' in a folder name component for use in Commander paths."""
            return name.replace("/", "//")

        if existing_resources_folder_name and existing_users_folder_name:
            # Use the existing PAM project folder structure - avoid creating orphaned folders.
            # The existing folders live under PAM Environments/<base_project>/; discover the
            # parent by stripping the " - Resources" suffix from the existing folder name.
            base_name = existing_resources_folder_name.removesuffix(" - Resources").strip()
            resources_name = existing_resources_folder_name
            users_name = existing_users_folder_name
        else:
            base_name = project_name
            resources_name = f"{project_name} - Resources"
            users_name = f"{project_name} - Users"

        folders = self._pam_scaffold_folders(
            base_name, resources_name=resources_name, users_name=users_name, create=True
        )
        resources_uid, users_uid = folders["resources_uid"], folders["users_uid"]

        if gateway_app_uid:
            self._share_folder_to_ksm_app(folder_uid=resources_uid, app_uid=gateway_app_uid)
            self._share_folder_to_ksm_app(folder_uid=users_uid, app_uid=gateway_app_uid)
        self._set_folder_uid(resources_uid)
        self._set_last_resolved_folder_uid(resources_uid)
        self._set_resolved_resources_folder_uid(resources_uid)
        self._set_last_resolved_users_folder_uid(users_uid)
        return {
            "resources_uid": resources_uid,
            "users_uid": users_uid,
            "resources_name": resources_name,
            "users_name": users_name,
            # Escaped names for use in pam-project-extend JSON payloads.
            # PAMProjectExtendCommand.split_folder_path() also interprets '/'
            # as a path separator, so folder names containing a literal '/'
            # (e.g. "OT/Manufacturing - Core PAM - Resources") must be escaped
            # to "OT//Manufacturing - Core PAM - Resources" in folder_path fields.
            "resources_name_escaped": _escape_folder_name(resources_name),
            "users_name_escaped": _escape_folder_name(users_name),
        }

    def pam_apply_manifest_shared_folder_permissions(
        self, *, resources_uid: str | None, users_uid: str | None
    ) -> None:
        """Apply manifest-declared per-user grants on the PAM project shared folders.

        See the wrapper mixin docstring for the full schema wire-through
        contract; behaviour is unchanged from the historical mixin. A single
        failing grant emits a WARN and continues - apply does not abort
        because one bad row should not undo the other declarative grants or
        the gateway scaffold.
        """
        blocks = self._get_manifest_source().get("shared_folders") or {}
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
    def create_pam_configuration_for_existing_gateway(
        self,
        *,
        gateway: dict[str, str],
        shared_folder_uid: str,
        config_title: str | None = None,
    ) -> None:
        """Create the declared PAM config without creating a duplicate gateway."""
        try:
            config = self._declared_managed_pam_configuration(
                config_title=config_title,
                gateway_uid=gateway.get("gateway_uid"),
            )
        except TypeError:
            config = self._declared_managed_pam_configuration()
        title = str(config.get("title") or config.get("uid_ref") or "").strip()
        environment = str(config.get("environment") or "").strip()
        if not title or not environment:
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="pam config new",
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
            "aws_secret_access_key": "--access-secret-key",  # nosec B105
            "az_entra_id": "--azure-id",
            "az_client_id": "--client-id",
            "az_client_secret": "--client-secret",  # nosec B105
            "az_subscription_id": "--subscription_id",
            "az_tenant_id": "--tenant-id",
            "dom_domain_id": "--domain-id",
            "dom_hostname": "--domain-hostname",
            "dom_port": "--domain-port",
            "dom_network_cidr": "--domain-network-cidr",
            "dom_administrative_credential_uid_ref": "--domain-admin",
            "dom_user_match": "--domain-user-match",
            "oci_id": "--oci-id",
            "oci_admin_id": "--oci-admin-id",
            "oci_admin_public_key": "--oci-admin-public-key",
            "oci_admin_private_key": "--oci-admin-private-key",
            "oci_tenancy": "--oci-tenancy",
            "oci_region": "--oci-region",
            "gcp_id": "--gcp-id",
            "gcp_service_account_key": "--service-account-key",
            "gcp_google_admin_email": "--google-admin-email",
            "github_id": "--github-id",
            "personal_access_token": "--personal-access-token",  # nosec B105
            "github_base_url": "--github-base-url",
            "hashicorp_id": "--hashicorp-id",
            "vault_base_url": "--vault-base-url",
            "vault_token": "--vault-token",  # nosec B105
            "vault_namespace": "--vault-namespace",
            "vault_mount_path": "--vault-mount-path",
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

    def pam_gateway_rows_with_params(self, params: Any) -> list[dict[str, str]]:
        """Return gateway rows using MC-scoped KeeperParams from _with_mc_context."""

        @translates_commander_errors(
            action_name="pam_gateway_rows_with_params",
            family="pam-environment.v1",
            command="pam gateway list",
            next_action="check managed-company context and retry",
        )
        def _execute_gateway_list() -> Any:
            api = keeper_api_module()
            gateway_list_command_cls = pam_gateway_list_command_class()

            api.sync_down(params)
            try:
                api.query_enterprise(params)
            except Exception:  # noqa: BLE001 - intentional broad catch: best-effort enterprise warmup
                pass
            return gateway_list_command_cls().execute(params, format="json")

        raw = _execute_gateway_list()
        data = _load_json(
            raw if isinstance(raw, str) else "",
            command="pam gateway list --format json",
        )
        return self._pam_gateway_rows_from_payload(data)

    def pam_gateway_rows(self) -> list[dict[str, str]]:
        """Return PAM gateway rows using Commander's JSON output.

        Response: ``{"gateways": [{gateway_uid, gateway_name, ksm_app_uid,
        status, ...}, ...]}``.

        Results are cached per session to avoid repeated network calls between
        the plan and apply phases (which can cause timeout failures).
        """
        target_mc = self._get_manifest_source().get("target_mc")
        cache_attr = self._pam_gateway_cache_attr(target_mc)
        cached = self._get_provider_attr(cache_attr)
        if cached is not None:
            return cached  # type: ignore[no-any-return]

        if target_mc:
            rows = self._with_mc_context(
                target_mc,
                self._pam_gateway_rows_with_params,
            )
            self._set_provider_attr(cache_attr, rows)
            return rows  # type: ignore[no-any-return]

        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                raw = self._run_cmd(["pam", "gateway", "list", "--format", "json"])
                data = _load_json(raw, command="pam gateway list --format json")
                rows = self._pam_gateway_rows_from_payload(data)
                self._set_provider_attr(cache_attr, rows)
                return rows
            except Exception as exc:  # noqa: BLE001 - intentional broad catch: PAM gateway discovery fallback
                last_exc = exc
                LOGGER.warning(
                    "_pam_gateway_rows attempt %d failed: %s - retrying", attempt + 1, exc
                )

        raise CapabilityError.from_command(
            family="pam-environment.v1",
            command="pam gateway list",
            reason=f"pam gateway list failed after 3 attempts: {last_exc}",
            next_action="check network connectivity and retry",
        )

    def _pam_config_rows_cache_key(self) -> str:
        current_mc_id: Any = None
        try:
            import keepercommander.commands.msp as _msp_mod  # noqa: PLC0415

            current_mc_id = getattr(_msp_mod, "current_mc_id", None)
        except ImportError:
            current_mc_id = None
        source = self._get_manifest_source()
        target_mc = source.get("target_mc") if isinstance(source, Mapping) else None
        provider_ctx = ""
        ctx_fn = self._get_provider_attr("_context_identity_for_params")
        if callable(ctx_fn):
            try:
                provider_ctx = str(ctx_fn() or "")
            except Exception:  # noqa: BLE001
                provider_ctx = ""
        mc_part = str(current_mc_id) if current_mc_id is not None else ""
        target_part = str(target_mc) if target_mc is not None else ""
        return f"mc={mc_part}|target={target_part}|ctx={provider_ctx}"

    def pam_config_rows(self) -> list[dict[str, str]]:
        """Return PAM configuration rows using Commander's JSON output.

        Commander release `18.0.0+` exposes ``pam config list --format json``
        (``keepercommander/commands/discoveryrotation.py`` L1729-1967).
        Response: ``{"configurations": [{uid, config_name, config_type,
        shared_folder: {name, uid}, gateway_uid, resource_record_uids,
        ...}, ...]}``.

        Results are cached per active MC context to avoid repeated network calls.
        """
        cache_key = self._pam_config_rows_cache_key()
        cached = self._get_provider_attr("_pam_config_rows_cache")
        if isinstance(cached, dict) and cache_key in cached:
            return cached[cache_key]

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
        cache_map = dict(cached) if isinstance(cached, dict) else {}
        cache_map[cache_key] = rows
        self._set_provider_attr("_pam_config_rows_cache", cache_map)
        return rows

    # ── PROJECT EXPORT / SCAFFOLD READBACK ──────────────────────────────────────
    def try_native_pam_project_export(
        self,
        project_uid: str,
        *,
        owned_only: bool = False,
    ) -> dict[str, Any] | None:
        """Try Commander's native PAM project export command."""
        if not self._supports_pam_project_export():
            return None
        try:
            from keeper_manifest.providers.commander_version import supports_export_owned_only

            cmd = ["pam", "project", "export", "--project-uid", project_uid]
            if owned_only and supports_export_owned_only():
                cmd.append("--owned-only")
            raw = self._run_cmd(cmd)
            data = _load_json(
                raw,
                command="pam project export --project-uid <uid>",
            )
            if not isinstance(data, dict):
                raise CapabilityError.from_command(
                    family="pam-environment.v1",
                    command="pam project export",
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

    def synthesise_pam_project_export(self, project_uid: str) -> dict[str, Any]:
        """Synthesize PAM project export JSON from folder listing records."""
        entries = _load_json(
            self._run_cmd(["ls", "--format", "json", project_uid]),
            command=f"ls --format json {project_uid}",
        )
        if not isinstance(entries, list):
            raise CapabilityError.from_command(
                family="pam-environment.v1",
                command="ls --format json",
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

    def resolve_project_scaffold_folders(self, project_name: str) -> dict[str, str]:
        """Resolve and cache PAM project resources/users shared folder UIDs."""
        folders = self._pam_scaffold_folders(
            project_name,
            resources_name=f"{project_name} - Resources",
            users_name=f"{project_name} - Users",
            create=False,
        )
        resources_uid, users_uid = folders["resources_uid"], folders["users_uid"]
        self._set_folder_uid(resources_uid)
        self._set_last_resolved_folder_uid(resources_uid)
        self._set_resolved_resources_folder_uid(resources_uid)
        self._set_last_resolved_users_folder_uid(users_uid)
        return folders

    def validate_pam_discovery_folders(self, folder_uids: list[str]) -> tuple[Any, frozenset[str]]:
        """Read-only native preflight of every selected folder and descendant."""
        try:
            api = getattr(_runtime_pam_core(), "keeper_api_module", keeper_api_module)()
            refresh = getattr(self, "_with_keeper_session_refresh", None)
            invalidate = getattr(self, "_invalidate_keeper_params", None)

            def _sync_fresh_params() -> Any:
                fresh = self._get_keeper_params()
                api.sync_down(fresh)
                return fresh

            def _run_sync() -> Any:
                return refresh(_sync_fresh_params) if callable(refresh) else _sync_fresh_params()

            try:
                params = _run_sync()
            except CapabilityError:
                raise
            except Exception:
                if not callable(invalidate):
                    raise
                invalidate()
                params = _run_sync()
        except Exception as exc:
            raise CapabilityError(
                reason="PAM discovery native folder authority unavailable",
                context={"cause": redact(f"{type(exc).__name__}: {exc}")[:200]},
            ) from exc
        folders = getattr(params, "folder_cache", None)
        if not isinstance(folders, Mapping):
            raise CapabilityError(reason="PAM discovery native folder authority unavailable")
        pending = list(folder_uids)
        seen: set[str] = set()
        while pending:
            uid = pending.pop()
            if uid in seen:
                continue
            seen.add(uid)
            node = folders.get(uid)
            pending.extend(getattr(node, "subfolders", ()) or ())
            pending.extend(
                child_uid
                for child_uid, child in folders.items()
                if (
                    getattr(child, "parent_uid", None)
                    or (
                        getattr(child, "shared_folder_uid", None)
                        if getattr(child, "type", None) == "shared_folder_folder"
                        else None
                    )
                )
                == uid
            )
        # Fetch independent ownership once per validation, only when a selected
        # folder (or its ancestry) is shared. Personal-only scopes need no RPC.
        ancestry = list(seen)
        proof_scope = set(seen)
        for uid in ancestry:
            node = folders.get(uid)
            parent = getattr(node, "parent_uid", None) or getattr(node, "shared_folder_uid", None)
            if isinstance(parent, str) and parent and parent not in proof_scope:
                proof_scope.add(parent)
                ancestry.append(parent)
        owner_uids = (
            _pam_shared_folder_owner_uids(params, api)
            if any(
                getattr(folders.get(uid), "type", None) in {"shared_folder", "shared_folder_folder"}
                for uid in proof_scope
            )
            else {}
        )
        for uid in seen:
            _assert_pam_discovery_folder(
                params, uid, owner_uids=owner_uids, allow_shared_members=True
            )
        for uid in dict.fromkeys(folder_uids):
            kind = folders[uid].type
            LOGGER.info(
                "PAM selected folder_uid=%r type=%s owner_proof=%s",
                uid,
                kind,
                "server_ownerAccountUid"
                if kind in {"shared_folder", "shared_folder_folder"}
                else "personal_ancestry_to_root",
            )
        return params, frozenset(seen)

    def _pam_scaffold_folders(
        self,
        project_name: str,
        *,
        resources_name: str,
        users_name: str,
        create: bool,
        allow_missing: bool = False,
    ) -> dict[str, str]:
        """Preflight the entire existing tree before any mkdir/share/cache write.

        Commander ls/path success is not proof of uniqueness or ownership.
        Native folder nodes are resolved one parent at a time from vault root.
        Creation uses UID-anchored absolute escaped paths; sync and prove
        the resulting UID/type/ownership before allowing downstream effects.
        """
        if any(
            not name or name in {".", ".."} or "\x00" in name
            for name in (project_name, resources_name, users_name)
        ):
            raise OwnershipError(reason="PAM scaffold contains an unsafe folder name")
        try:
            params = self._get_keeper_params()
            api = getattr(_runtime_pam_core(), "keeper_api_module", keeper_api_module)()
            api.sync_down(params)
        except Exception as exc:
            raise CapabilityError(
                reason="PAM scaffold native folder authority unavailable"
            ) from exc
        if not isinstance(getattr(params, "folder_cache", None), Mapping):
            raise CapabilityError(reason="PAM scaffold native folder authority unavailable")
        owner_uids: dict[str, str] | None = None

        def child(parent: str, name: str, *, shared: bool) -> str | None:
            nonlocal owner_uids
            matches = [
                (uid, node)
                for uid, node in params.folder_cache.items()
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
                if owner_uids is None:
                    owner_uids = _pam_shared_folder_owner_uids(params, api)
                _assert_pam_scaffold_shared_folder(params, uid, owner_uids=owner_uids)
            elif getattr(node, "type", None) != "user_folder":
                raise OwnershipError(reason="PAM scaffold parent is shared or foreign")
            return uid

        def inspect() -> list[str | None]:
            root = child("", "PAM Environments", shared=False)
            project = child(root, project_name, shared=False) if root else None
            resources = child(project, resources_name, shared=True) if project else None
            users = child(project, users_name, shared=True) if project else None
            return [root, project, resources, users]

        if resources_name.casefold() == users_name.casefold():
            raise OwnershipError(reason="PAM scaffold resources and users must be distinct")
        resolved = inspect()
        if not create and allow_missing:
            return {"resources_uid": resolved[2] or "", "users_uid": resolved[3] or ""}
        names = ["PAM Environments", project_name, resources_name, users_name]
        for index in range(len(resolved)):
            if resolved[index]:
                continue
            if not create:
                raise CapabilityError(reason=f"PAM scaffold folder '{names[index]}' is missing")
            parent_uid = "" if index == 0 else resolved[0 if index == 1 else 1]
            leaf = names[index].replace("/", "//")
            path = f"/{parent_uid}/{leaf}" if parent_uid else f"/{leaf}"
            argv = ["mkdir", "-uf" if index < 2 else "-sf"]
            if index >= 2:
                # Honor declared default shared-folder permissions; default to least privilege.
                src_getter = getattr(self, "_get_manifest_source", None)
                manifest_src = src_getter() if callable(src_getter) else None
                sf_blocks = (
                    manifest_src.get("shared_folders")
                    if isinstance(manifest_src, Mapping)
                    else None
                )
                sf_block = (
                    sf_blocks.get("resources" if index == 2 else "users")
                    if isinstance(sf_blocks, Mapping)
                    else None
                )
                if isinstance(sf_block, Mapping):
                    for field_key, cli_flag in (
                        ("manage_users", "--manage-users"),
                        ("manage_records", "--manage-records"),
                        ("can_edit", "--can-edit"),
                        ("can_share", "--can-share"),
                    ):
                        if sf_block.get(field_key) is True:
                            argv.append(cli_flag)
            self._run_cmd([*argv, path])
            api.sync_down(params)
            owner_uids = None
            resolved = inspect()
            if not resolved[index]:
                raise CapabilityError(reason="PAM scaffold creation did not return a proven folder")
        for uid in resolved[2:]:
            LOGGER.info(
                "PAM selected folder_uid=%r type=shared_folder owner_proof=server_ownerAccountUid",
                uid,
            )
        return {"resources_uid": str(resolved[2]), "users_uid": str(resolved[3])}

    # ── GATEWAY LIFECYCLE ──────────────────────────────────────────────────────
    def pam_gateway_new(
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

    def pam_gateway_edit(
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

    def pam_gateway_remove(self, gateway: str) -> str:
        """Remove a PAM gateway by name or UID."""
        return self._run_pam_gateway_in_process(["pam", "gateway", "remove", "--gateway", gateway])
