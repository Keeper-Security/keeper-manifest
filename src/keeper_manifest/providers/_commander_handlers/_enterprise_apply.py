"""Enterprise plan apply mixin for EnterpriseHandler."""

from __future__ import annotations

import contextlib
import io
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.outcome_helpers import (
    noop_outcome,
    outcome,
    reason_conflict_outcome,
    skipped_kind_outcome,
)
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_handlers._enterprise_helpers import (
    _enterprise_user_update_plan,
    _EnterpriseApplyCtx,
    _resolve_enterprise_alias_payload,
    _resolve_external_node_uid_refs,
    _resolve_external_role_uid_refs,
    _resolve_node_ref_to_display_name,
    _resolve_user_email,
    _row_field,
    _strip_node_ref,
    _team_create_execute_kwargs,
    _team_update_execute_kwargs,
    _verify_enterprise_team_target,
)
from keeper_manifest.providers.commander_cli import (
    _ENTERPRISE_CONFIG_RESOURCE_TYPES,
    _ENTERPRISE_CONFIG_UNSUPPORTED_REASON,
)

if TYPE_CHECKING:
    from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1


def _runtime() -> Any:
    from keeper_manifest.providers._commander_handlers import enterprise

    return enterprise


def keeper_api_module() -> Any:
    return _runtime().keeper_api_module()


def enterprise_team_command_class() -> Any:
    return _runtime().enterprise_team_command_class()


def enterprise_user_command_class() -> Any:
    return _runtime().enterprise_user_command_class()


def enterprise_role_command_class() -> Any:
    return _runtime().enterprise_role_command_class()


def enterprise_node_command_class() -> Any:
    return _runtime().enterprise_node_command_class()


class _EnterpriseApplyMixin:
    """Enterprise resource family apply methods."""

    _get_keeper_params: Any
    _with_keeper_session_refresh: Any
    _with_mc_context: Any
    _apply_enterprise_plan_inner: Any
    _apply_role_enforcements: Any
    _ensure_keepercommander_version_for_apply: Any

    # Methods from EnterpriseMutationMixin
    _apply_enterprise_team_add_user: Any
    _apply_enterprise_team_remove_user: Any
    _apply_enterprise_role_add_user: Any
    _apply_enterprise_role_remove_user: Any
    _apply_enterprise_role_add_team: Any
    _apply_enterprise_role_remove_team: Any
    _apply_enterprise_role_add_node: Any
    _apply_enterprise_role_remove_node: Any
    _apply_enterprise_role_add_privileged_user: Any
    _apply_enterprise_role_remove_privileged_user: Any
    _apply_enterprise_role_enforcement_mutation: Any
    _apply_enterprise_user_mutation: Any
    _apply_enterprise_node_mutation: Any
    _apply_enterprise_alias_mutation: Any
    _apply_enterprise_delete: Any
    _execute_enterprise_checked: Any
    _apply_enterprise_role_change: Any
    _reconcile_enterprise_team_memberships: Any

    def apply_enterprise_plan(
        self,
        plan: Plan,
        manifest: EnterpriseManifestV1 | None = None,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply ``keeper-enterprise.v1`` through Commander enterprise commands.

        When ``manifest.target_mc`` is set and not ``dry_run``, wraps the entire
        inner apply in ``with_mc_context(target_mc, ...)`` so every Commander
        verb runs against the managed-company tenant via switched session params.
        Dry-run short-circuits the switch - no live Commander state is touched.
        """
        target_mc = getattr(manifest, "target_mc", None) if manifest is not None else None
        if target_mc and not dry_run:
            return self._with_mc_context(
                target_mc,
                lambda mc_params: self._apply_enterprise_plan_inner(
                    plan, manifest, mc_params, dry_run=False
                ),
            )
        return self._apply_enterprise_plan_inner(plan, manifest, None, dry_run=dry_run)

    def _apply_enterprise_team_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        if change.kind is ChangeKind.DELETE:
            return self._apply_enterprise_delete(change, ctx)
        rt = change.resource_type
        team_name = str(payload_after.get("name") or change.uid_ref or change.title or "")
        if ctx.dry_run:
            return outcome(
                change,
                "create" if change.kind is ChangeKind.CREATE else "update",
                {"dry_run": True, "team_name": team_name},
            )
        try:
            enterprise_team_command_cls = enterprise_team_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-team",
                exc=exc,
                reason=("keeper-enterprise.v1 team apply requires Commander EnterpriseTeamCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseTeamCommand"
                ),
            ) from exc

        self._ensure_keepercommander_version_for_apply()
        is_team_create = change.kind is ChangeKind.CREATE

        team_exec_kwargs = (
            _team_create_execute_kwargs(
                team_name,
                payload_after,
                manifest=ctx.manifest,
                node_map=ctx.node_uid_to_name,
            )
            if is_team_create
            else _team_update_execute_kwargs(change, team_name, payload_after)
        )

        captured_stderr = ""
        used_params_holder: list[Any] = []
        pre_team_uids_holder: list[set[str] | None] = [None]

        def _run_team_op() -> Any:
            nonlocal captured_stderr

            _params = ctx.active_params()
            used_params_holder[:] = [_params]
            if is_team_create:
                ent_before = getattr(_params, "enterprise", None)
                if isinstance(ent_before, dict) and isinstance(ent_before.get("teams"), list):
                    pre_team_uids_holder[0] = {
                        str(row.get("team_uid") or "").strip()
                        for row in ent_before["teams"]
                        if isinstance(row, dict) and str(row.get("team_uid") or "").strip()
                    }
            else:
                keeper_api_module().query_enterprise(_params)
                _verify_enterprise_team_target(
                    getattr(_params, "enterprise", None),
                    str(change.keeper_uid or "").strip(),
                    uid_ref=change.uid_ref,
                )
            _cmd = enterprise_team_command_cls()
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                res = self._execute_enterprise_checked(
                    _params, lambda: _cmd.execute(_params, **team_exec_kwargs)
                )
            captured_stderr = err_buf.getvalue()
            if is_team_create:
                api_mod = keeper_api_module()
                if hasattr(api_mod, "query_enterprise"):
                    api_mod.query_enterprise(_params)
            return res

        try:
            create_result = self._with_keeper_session_refresh(_run_team_op)
        except CapabilityError:
            raise
        except Exception as exc:
            op = "create" if is_team_create else "update"
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-team",
                exc=exc,
                reason=f"Enterprise team {op} failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc

        resolved_team_uid = str(change.keeper_uid or "").strip()
        if is_team_create:
            from keeper_manifest.providers._commander.enterprise import _verify_created_team_uid

            resolved_team_uid = _verify_created_team_uid(
                change=change,
                team_name=team_name,
                rt=rt,
                create_result=create_result,
                params_after=used_params_holder[0] if used_params_holder else None,
                captured_stderr=captured_stderr,
                pre_team_uids=pre_team_uids_holder[0],
            )
            if resolved_team_uid and change.uid_ref:
                ctx.created_team_uids[str(change.uid_ref)] = resolved_team_uid

        return outcome(
            change,
            "create" if is_team_create else "update",
            {"team_name": team_name},
            keeper_uid=resolved_team_uid,
        )

    def _apply_enterprise_user_create(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
        *,
        email: str,
        enterprise_user_command_cls: Any,
        rt: str,
    ) -> ApplyOutcome:
        role_refs = list(payload_after.get("role_uid_refs") or [])
        team_refs = list(payload_after.get("team_uid_refs") or [])
        if role_refs or team_refs:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-user",
                reason=(
                    "keeper-enterprise.v1 user CREATE cannot atomically attach "
                    "role_uid_refs / team_uid_refs (Commander invite path is single-"
                    "purpose; same constraint as keeper-scim.v1 - see "
                    "_commander_mixins/enterprise.py:473-486)"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "split into two manifest rows: one CREATE (invite) and a "
                    "subsequent UPDATE (post-acceptance) that attaches roles/teams "
                    "via `enterprise-user --add-role/--add-team`"
                ),
            )
        display_name = payload_after.get("name")
        raw_node_hint = payload_after.get("node_uid_ref")
        node_hint = (
            _resolve_node_ref_to_display_name(
                ctx.manifest,
                str(raw_node_hint or ""),
                node_map=ctx.node_uid_to_name,
            )
            if (ctx.manifest is not None or ctx.node_uid_to_name)
            else str(raw_node_hint or "")
        )
        job_title = payload_after.get("job_title")
        user_create_kwargs: dict[str, Any] = {
            "add": True,
            "invite": True,
            "email": [email],
            "force": True,
        }
        if display_name:
            user_create_kwargs["displayname"] = str(display_name)
        if node_hint:
            user_create_kwargs["node"] = str(node_hint)
        if job_title:
            user_create_kwargs["jobtitle"] = str(job_title)

        def _run_user_create(
            _user_create_kwargs: Any = user_create_kwargs,
            enterprise_user_command_cls: Any = enterprise_user_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            _cmd = enterprise_user_command_cls()
            return self._execute_enterprise_checked(
                _params, lambda: _cmd.execute(_params, **_user_create_kwargs)
            )

        try:
            self._with_keeper_session_refresh(_run_user_create)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-user",
                exc=exc,
                reason=(f"Enterprise user invite failed: {type(exc).__name__}: {exc}"),
                uid_ref=change.uid_ref or "",
                next_action=(
                    "verify Commander enterprise admin permissions, target node, "
                    "and that the email is not already provisioned, then retry"
                ),
            ) from exc
        return outcome(change, "create", {"email": email, "commander": "enterprise-user"})

    def _apply_enterprise_user_alias_mutations(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        *,
        email: str,
        delete_user_aliases: list[str],
        add_user_aliases: list[str],
        enterprise_user_command_cls: Any,
        rt: str,
    ) -> None:
        for alias_email in delete_user_aliases:

            def _run_user_alias_delete(
                _alias: str = alias_email,
                _email: str = email,
                enterprise_user_command_cls: Any = enterprise_user_command_cls,
            ) -> Any:
                _params = ctx.active_params()
                return enterprise_user_command_cls().execute(
                    _params, email=[_email], delete_alias=_alias, force=True
                )

            try:
                self._with_keeper_session_refresh(_run_user_alias_delete)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-user",
                    exc=exc,
                    reason=(f"Enterprise user alias delete failed: {type(exc).__name__}: {exc}"),
                    uid_ref=change.uid_ref or "",
                    next_action=("verify the alias exists on the user and retry"),
                ) from exc
        for alias_email in add_user_aliases:

            def _run_user_alias_add(
                _alias: str = alias_email,
                _email: str = email,
                enterprise_user_command_cls: Any = enterprise_user_command_cls,
            ) -> Any:
                _params = ctx.active_params()
                return enterprise_user_command_cls().execute(
                    _params, email=[_email], add_alias=_alias, force=True
                )

            try:
                self._with_keeper_session_refresh(_run_user_alias_add)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-user",
                    exc=exc,
                    reason=(f"Enterprise user alias add failed: {type(exc).__name__}: {exc}"),
                    uid_ref=change.uid_ref or "",
                    next_action=(
                        "verify Commander enterprise admin permissions and alias "
                        "domain reservation, then retry"
                    ),
                ) from exc

    def _apply_enterprise_user_update(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
        payload_before: dict[str, Any],
        *,
        email: str,
        enterprise_user_command_cls: Any,
        rt: str,
    ) -> ApplyOutcome:
        user_update_kwargs, add_user_aliases, delete_user_aliases = _enterprise_user_update_plan(
            change, ctx.manifest, payload_after, payload_before, email=email
        )

        def _run_user_update(
            _user_update_kwargs: Any = user_update_kwargs,
            enterprise_user_command_cls: Any = enterprise_user_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            _cmd = enterprise_user_command_cls()
            return self._execute_enterprise_checked(
                _params, lambda: _cmd.execute(_params, **_user_update_kwargs)
            )

        try:
            self._with_keeper_session_refresh(_run_user_update)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-user",
                exc=exc,
                reason=f"Enterprise user update failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action=(
                    "verify Commander enterprise admin permissions, target user "
                    "acceptance state, and role/team identifiers, then retry"
                ),
            ) from exc
        self._apply_enterprise_user_alias_mutations(
            change,
            ctx,
            email=email,
            delete_user_aliases=delete_user_aliases,
            add_user_aliases=add_user_aliases,
            enterprise_user_command_cls=enterprise_user_command_cls,
            rt=rt,
        )
        return outcome(change, "update", {"email": email, "commander": "enterprise-user"})

    def _apply_enterprise_user_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        if change.kind is ChangeKind.DELETE:
            return self._apply_enterprise_delete(change, ctx)
        rt = change.resource_type
        payload_before = dict(change.before) if change.before else {}
        # ``change.title`` carries the user's full email for enterprise_user changes
        # (``_title_for`` puts the email there). ``_field_delta`` only emits CHANGED
        # fields, so ``email`` is absent from both ``before`` and ``after`` when it
        # did not change (e.g. role-only UPDATE). Falling through to ``change.uid_ref``
        # would give Commander the bare uid_ref slug instead of the real email.
        email = str(
            payload_after.get("email")
            or payload_before.get("email")
            or change.title
            or change.uid_ref
            or ""
        )
        if ctx.dry_run:
            return outcome(
                change,
                "create" if change.kind is ChangeKind.CREATE else "update",
                {"dry_run": True, "email": email},
            )
        try:
            enterprise_user_command_cls = enterprise_user_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-user",
                exc=exc,
                reason=("keeper-enterprise.v1 user apply requires Commander EnterpriseUserCommand"),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseUserCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()

        if change.kind is ChangeKind.CREATE:
            return self._apply_enterprise_user_create(
                change,
                ctx,
                payload_after,
                email=email,
                enterprise_user_command_cls=enterprise_user_command_cls,
                rt=rt,
            )
        return self._apply_enterprise_user_update(
            change,
            ctx,
            payload_after,
            payload_before,
            email=email,
            enterprise_user_command_cls=enterprise_user_command_cls,
            rt=rt,
        )

    def _apply_enterprise_node_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        if change.kind is ChangeKind.DELETE:
            return self._apply_enterprise_delete(change, ctx)
        rt = change.resource_type
        node_key = _strip_node_ref(str(change.uid_ref)) if change.uid_ref else ""
        explicit_name = str(payload_after.get("name") or "").strip()
        if explicit_name:
            node_name = explicit_name
            if node_key:
                ctx.node_uid_to_name[node_key] = explicit_name
        else:
            existing_name = ctx.node_uid_to_name.get(node_key, "") if node_key else ""
            node_name = (
                existing_name
                or str((change.before or {}).get("name") or "").strip()
                or str(change.title or "").strip()
                or str(change.uid_ref or "")
            )
        is_external_node = (
            bool(payload_after.get("external")) or (change.uid_ref or "") in ctx.external_node_uids
        )
        if is_external_node:
            # Option 3 (Phase D-post): external nodes are tenant-pre-existing - apply
            # never calls EnterpriseNodeCommand for them, even if a CREATE row sneaks in.
            return outcome(
                change,
                "adopt",
                {"dry_run": ctx.dry_run, "external": True, "resource_type": rt},
            )
        parent_ref = _resolve_node_ref_to_display_name(
            ctx.manifest,
            str(payload_after.get("parent_uid_ref") or ""),
            node_map=ctx.node_uid_to_name,
        )
        if ctx.dry_run:
            return outcome(
                change,
                "create" if change.kind is ChangeKind.CREATE else "update",
                {"dry_run": True, "node_name": node_name},
            )
        try:
            enterprise_node_command_cls = enterprise_node_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-node",
                exc=exc,
                reason=(
                    "keeper-enterprise.v1 node create requires Commander EnterpriseNodeCommand"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "keepercommander.commands.enterprise.EnterpriseNodeCommand"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        node_kwargs: dict[str, Any] = (
            {"node": [node_name], "add": True, "force": True}
            if change.kind is ChangeKind.CREATE
            else {
                "node": [
                    str(change.keeper_uid or (change.before or {}).get("name") or change.title)
                ],
                "force": True,
            }
        )
        if "name" in payload_after:
            node_kwargs["displayname"] = str(payload_after["name"])
        if parent_ref:
            node_kwargs["parent"] = parent_ref
        if "isolated" in payload_after:
            old = (change.before or {}).get("isolated")
            if old is None and change.kind is not ChangeKind.CREATE:
                raise CapabilityError(
                    reason="node isolation update requires verified prior isolation state",
                    uid_ref=change.uid_ref,
                )
            if bool(payload_after["isolated"]) != bool(old):
                node_kwargs["toggle_isolated"] = True
        if "invite_email" in payload_after:
            raise CapabilityError(
                reason="node invite_email is an address but Commander expects a template file; unsupported mapping",
                uid_ref=change.uid_ref,
            )

        def _run_node_op(
            _node_kwargs: Any = node_kwargs,
            enterprise_node_command_cls: Any = enterprise_node_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            _cmd = enterprise_node_command_cls()
            res = self._execute_enterprise_checked(
                _params, lambda: _cmd.execute(_params, **_node_kwargs)
            )
            if isinstance(getattr(_params, "enterprise", None), dict):
                try:
                    keeper_api_module().query_enterprise(_params)
                except PermissionError:
                    raise
                except (
                    CapabilityError,
                    AttributeError,
                    TypeError,
                    ValueError,
                    OSError,
                ):
                    pass
            return res

        try:
            self._with_keeper_session_refresh(_run_node_op)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-node",
                exc=exc,
                reason=f"Enterprise node create failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action="verify Commander enterprise admin permissions, then retry",
            ) from exc
        return outcome(
            change,
            "create" if change.kind is ChangeKind.CREATE else "update",
            {"node_name": node_name},
        )

    def _apply_enterprise_alias_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        payload_after: dict[str, Any],
    ) -> ApplyOutcome:
        rt = change.resource_type
        payload_before, payload_alias, alias_email, user_ref, action = (
            _resolve_enterprise_alias_payload(change, payload_after)
        )
        user_email = _resolve_user_email(ctx.manifest, user_ref)
        if ctx.dry_run:
            return outcome(
                change,
                action,
                {
                    "dry_run": True,
                    "email": alias_email,
                    "user_email": user_email,
                    "resource_type": rt,
                },
            )
        if not alias_email or not user_email:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-user",
                reason=(
                    "keeper-enterprise.v1 alias apply requires email and a resolvable user_uid_ref"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "declare aliases[].email and aliases[].user_uid_ref pointing at a "
                    "users[] row with email"
                ),
            )
        try:
            enterprise_user_command_cls = enterprise_user_command_class()
        except CapabilityError as exc:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                command="enterprise-user",
                exc=exc,
                reason=(
                    "keeper-enterprise.v1 alias apply requires Commander EnterpriseUserCommand"
                ),
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "upgrade keepercommander to a version that provides "
                    "EnterpriseUserCommand --add-alias/--delete-alias"
                ),
            ) from exc
        self._ensure_keepercommander_version_for_apply()
        alias_kwargs: dict[str, Any] = {"email": [user_email], "force": True}
        if change.kind is ChangeKind.DELETE:
            alias_kwargs["delete_alias"] = alias_email
        elif (
            change.kind is ChangeKind.UPDATE
            and payload_before.get("email")
            and str(payload_before.get("email")) != alias_email
        ):

            def _run_alias_delete(
                _old: str = str(payload_before.get("email")),
                _user: str = user_email,
                enterprise_user_command_cls: Any = enterprise_user_command_cls,
            ) -> Any:
                _params = ctx.active_params()
                return enterprise_user_command_cls().execute(
                    _params, email=[_user], delete_alias=_old, force=True
                )

            try:
                self._with_keeper_session_refresh(_run_alias_delete)
            except CapabilityError:
                raise
            except Exception as exc:
                raise CapabilityError.from_command(
                    family=rt,
                    command="enterprise-user",
                    exc=exc,
                    reason=(
                        f"Enterprise alias delete-before-rename failed: {type(exc).__name__}: {exc}"
                    ),
                    uid_ref=change.uid_ref or "",
                    next_action=("verify the prior alias exists on the user and retry"),
                ) from exc
            alias_kwargs["add_alias"] = alias_email
        else:
            alias_kwargs["add_alias"] = alias_email

        def _run_alias_op(
            alias_kwargs: Any = alias_kwargs,
            enterprise_user_command_cls: Any = enterprise_user_command_cls,
        ) -> Any:
            _params = ctx.active_params()
            return enterprise_user_command_cls().execute(_params, **alias_kwargs)

        try:
            self._with_keeper_session_refresh(_run_alias_op)
        except CapabilityError:
            raise
        except Exception as exc:
            raise CapabilityError.from_command(
                family=rt,
                command="enterprise-user",
                exc=exc,
                reason=f"Enterprise alias apply failed: {type(exc).__name__}: {exc}",
                uid_ref=change.uid_ref or "",
                next_action=(
                    "verify Commander enterprise admin permissions and that the "
                    "target user exists, then retry"
                ),
            ) from exc
        return outcome(
            change,
            action,
            {
                "email": alias_email,
                "user_email": user_email,
                "commander": "enterprise-user",
            },
        )

    def _apply_enterprise_enforcement_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
    ) -> ApplyOutcome:
        rt = change.resource_type
        if ctx.dry_run:
            return noop_outcome(change, {"dry_run": True, "resource_type": rt})
        raise CapabilityError.from_command(
            family="keeper-enterprise.v1",
            reason="keeper-enterprise.v1 enterprise_enforcement apply is not wired to Commander yet",
            uid_ref=change.uid_ref or "",
            resource_type=rt,
            next_action=(
                "manage enforcements via Keeper Admin Console until declarative hooks land"
            ),
        )

    def _apply_enterprise_fallback_change(
        self,
        change: Change,
        ctx: _EnterpriseApplyCtx,
        rt: str,
    ) -> ApplyOutcome:
        if rt in _ENTERPRISE_CONFIG_RESOURCE_TYPES:
            raise CapabilityError.from_command(
                family="keeper-enterprise.v1",
                reason=_ENTERPRISE_CONFIG_UNSUPPORTED_REASON,
                uid_ref=change.uid_ref or "",
                resource_type=rt,
                next_action=(
                    "keep enterprise-config policy rows classified upstream-gap until "
                    "Commander ships a policy writer such as `enterprise-info edit/set`"
                ),
            )
        return noop_outcome(change, {"dry_run": ctx.dry_run, "skipped": rt})

    def _enterprise_apply_handlers(
        self,
        ctx: _EnterpriseApplyCtx,
    ) -> dict[str, Callable[..., ApplyOutcome]]:
        return {
            "enterprise_team": lambda c, p: self._apply_enterprise_team_change(c, ctx, p),
            "enterprise_user": lambda c, p: self._apply_enterprise_user_change(c, ctx, p),
            "enterprise_role": lambda c, p: self._apply_enterprise_role_change(c, ctx, p),
            "enterprise_node": lambda c, p: self._apply_enterprise_node_change(c, ctx, p),
            "enterprise_alias": lambda c, p: self._apply_enterprise_alias_change(c, ctx, p),
            "enterprise_enforcement": lambda c, p: self._apply_enterprise_enforcement_change(
                c, ctx
            ),
        }

    def apply_enterprise_plan_inner(
        self,
        plan: Plan,
        manifest: Any,
        mc_params: Any,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Inner body of :meth:`apply_enterprise_plan` - see that method's docstring.

        ``mc_params`` is the MC-scoped ``KeeperParams`` produced by Commander's
        ``SwitchToMcCommand`` (see ``_with_mc_context``). When ``None`` the
        provider falls back to ``get_keeper_params()`` (MSP-direct apply).

        ``manifest`` is consulted for the ``external: true`` adoption marker on
        role / node rows (Option 3, Phase D-post). Rows flagged external are
        short-circuited to a NOOP-shaped outcome - apply never invokes
        ``EnterpriseRoleCommand`` / ``EnterpriseNodeCommand`` for them - and
        their display ``name`` is forwarded to ``EnterpriseUserCommand
        --add-role/--remove-role`` instead of the stripped uid_ref slug.
        """
        if plan.conflicts:
            raise CapabilityError(
                reason="enterprise plan has unresolved conflicts",
                next_action="resolve conflicts before applying",
            )
        if plan.deletes and plan.allow_delete is not True:
            raise CapabilityError(
                reason="enterprise deletion requires explicit allow-delete",
                next_action="replan with allow-delete",
            )
        external_role_uids = _resolve_external_role_uid_refs(manifest)
        external_node_uids = _resolve_external_node_uid_refs(manifest)
        node_uid_to_name: dict[str, str] = {}
        if manifest is not None:
            nodes_iter = (
                getattr(manifest, "nodes", None)
                if hasattr(manifest, "nodes")
                else (manifest.get("nodes") if isinstance(manifest, dict) else None)
            )
            for node in nodes_iter or []:
                n_uid = _row_field(node, "uid_ref")
                n_name = _row_field(node, "name")
                if n_uid and n_name:
                    node_uid_to_name[_strip_node_ref(str(n_uid))] = str(n_name)
        for chg in plan.changes:
            if chg.resource_type == "enterprise_node" and chg.uid_ref:
                chg_name = (
                    (chg.after or {}).get("name") or (chg.before or {}).get("name") or chg.title
                )
                if chg_name:
                    node_uid_to_name[_strip_node_ref(str(chg.uid_ref))] = str(chg_name)

        def active_params() -> Any:
            return mc_params if mc_params is not None else self._get_keeper_params()

        ctx = _EnterpriseApplyCtx(
            manifest=manifest,
            active_params=active_params,
            dry_run=dry_run,
            external_role_uids=external_role_uids,
            external_node_uids=external_node_uids,
            node_uid_to_name=node_uid_to_name,
        )
        handlers = self._enterprise_apply_handlers(ctx)
        outcomes: list[ApplyOutcome] = []
        _delete_rank = {
            "enterprise_alias": 0,
            "enterprise_enforcement": 1,
            "enterprise_team": 2,
            "enterprise_role": 3,
            "enterprise_user": 4,
            "enterprise_node": 5,
        }
        ordered_changes = list(plan.ordered())
        non_deletes = [c for c in ordered_changes if c.kind is not ChangeKind.DELETE]
        deletes = [c for c in ordered_changes if c.kind is ChangeKind.DELETE]
        if len(deletes) > 1:
            # Compute node depth so child nodes delete before parent nodes,
            # and all dependent objects (teams/roles/users) delete before nodes.
            node_depth: dict[str, int] = {}
            try:
                ent_snapshot = getattr(active_params(), "enterprise", None)
                if isinstance(ent_snapshot, dict):
                    parent_by_id = {
                        str(n.get("node_id")): str(n.get("parent_id") or "")
                        for n in (ent_snapshot.get("nodes") or [])
                        if isinstance(n, dict) and n.get("node_id") is not None
                    }
                    for nid in parent_by_id:
                        depth = 0
                        cur = parent_by_id.get(nid, "")
                        seen: set[str] = {nid}
                        while cur and cur not in seen:
                            seen.add(cur)
                            depth += 1
                            cur = parent_by_id.get(cur, "")
                        node_depth[nid] = depth
            except Exception:  # noqa: BLE001
                node_depth = {}
            deletes.sort(
                key=lambda c: (
                    _delete_rank.get(c.resource_type, 3),
                    -node_depth.get(str(c.keeper_uid or ""), 0),
                    c.uid_ref or c.title,
                )
            )
        for change in non_deletes + deletes:
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(reason_conflict_outcome(change))
                continue

            if change.kind in (ChangeKind.NOOP, ChangeKind.SKIP):
                outcomes.append(skipped_kind_outcome(change, dry_run))
                continue

            rt = change.resource_type
            payload_after = dict(change.after) if change.after else {}
            handler = handlers.get(rt)
            if handler is not None:
                outcomes.append(handler(change, payload_after))
                continue
            outcomes.append(self._apply_enterprise_fallback_change(change, ctx, rt))

        # Resolve membership IDs only after all creates in this plan have
        # completed and enterprise discovery has refreshed their real IDs.
        for change in plan.ordered():
            if change.resource_type == "enterprise_team" and change.kind in (
                ChangeKind.CREATE,
                ChangeKind.UPDATE,
            ):

                def reconcile_team(current_change: Change = change) -> None:
                    self._reconcile_enterprise_team_memberships(current_change, ctx)

                self._with_keeper_session_refresh(reconcile_team)

        if not dry_run:
            self._sync_enterprise_ownership_sidecar(plan, ctx, outcomes)

        return outcomes

    def _sync_enterprise_ownership_sidecar(
        self,
        plan: Plan,
        ctx: _EnterpriseApplyCtx,
        outcomes: list[ApplyOutcome],
    ) -> None:
        from keeper_manifest.providers._commander.enterprise import (
            _sync_enterprise_ownership_sidecar_index,
        )

        _sync_enterprise_ownership_sidecar_index(
            plan, ctx, outcomes, strip_node_ref=_strip_node_ref
        )
