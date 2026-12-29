"""Enterprise/MSP state algorithms and methods for ``MockProvider``."""

from __future__ import annotations

# mypy: disable-error-code="attr-defined"
import uuid
from copy import deepcopy
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1
from keeper_manifest.core.domains.msp.models_msp import managed_company_marker
from keeper_manifest.core.interfaces import ApplyOutcome
from keeper_manifest.core.metadata import encode_marker, utc_timestamp
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers import mock_apply_capabilities

MANAGED_COMPANY_RESOURCE = "managed_company"
ENTERPRISE_BLOCKS = ("nodes", "users", "roles", "teams", "enforcements", "aliases")
ENTERPRISE_BLOCK_BY_RESOURCE = {
    "enterprise_node": "nodes",
    "enterprise_user": "users",
    "enterprise_role": "roles",
    "enterprise_team": "teams",
    "enterprise_enforcement": "enforcements",
    "enterprise_alias": "aliases",
}
ENTERPRISE_RESOURCE_BY_BLOCK = {
    block: resource for resource, block in ENTERPRISE_BLOCK_BY_RESOURCE.items()
}
KSM_BLOCKS = ("apps", "tokens", "clients", "record_shares", "config_outputs")
KSM_BLOCK_BY_RESOURCE = {
    "ksm_app": "apps",
    "ksm_token": "tokens",  # nosec B105
    "ksm_client": "clients",
    "ksm_record_share": "record_shares",
    "ksm_config_output": "config_outputs",
}
KSM_RESOURCE_BY_BLOCK = {block: resource for resource, block in KSM_BLOCK_BY_RESOURCE.items()}


class MockEnterpriseMspMixin:
    """MSP, enterprise, bootstrap, and governance mock provider methods."""

    def discover_managed_companies(self) -> list[dict[str, Any]]:
        """Return raw MSP managed-company rows sorted by case-insensitive name."""
        return sorted(
            (deepcopy(row) for row in self._managed_companies.values()),
            key=lambda row: str(row["name"]).casefold(),
        )

    def seed_managed_companies(self, rows: list[dict[str, Any]]) -> None:
        """Replace mock MSP state, assigning deterministic mock enterprise ids."""
        self._managed_companies = {}
        self._managed_company_markers = {}
        for row in rows:
            payload = deepcopy(row)
            name = str(payload["name"])
            if payload.get("mc_enterprise_id") is None:
                payload["mc_enterprise_id"] = _stable_mc_id(name)
            marker = _managed_company_marker_from_payload(
                payload,
                manifest_name=self._manifest_name or "msp-environment",
            )
            if marker is not None:
                payload["marker"] = marker
                payload["manager"] = marker["manager"]
                self._managed_company_markers[str(payload["mc_enterprise_id"])] = marker
            self._managed_companies[_mc_key(name)] = payload

    def discover_enterprise(self) -> dict[str, list[dict[str, Any]]]:
        """Return raw keeper-enterprise.v1 mock rows sorted by uid_ref."""
        return {
            block: sorted(
                (deepcopy(row) for row in self._enterprise_state[block].values()),
                key=lambda row: str(row.get("uid_ref") or ""),
            )
            for block in _ENTERPRISE_BLOCKS
        }

    def discover_enterprise_for_target_mc(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> dict[str, list[dict[str, Any]]]:
        """Mock: ignore ``target_mc`` framing and return the seeded enterprise tree.

        The mock provider has no MC-switching semantics - it returns the
        single in-memory enterprise state seed regardless of ``target_mc``.
        Matches the contract of
        :meth:`keeper_manifest.providers._commander_mixins.pam_core._PamCoreMixin.discover_enterprise_for_target_mc`.
        """
        del target_mc, dry_run
        return self.discover_enterprise()

    def discover_target_admin_bootstrap_users(
        self,
        target_mc: str | int | None,
        *,
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Mock helper for ``msp-target-admin-bootstrap.v1`` plan-time discover.

        Mirrors the live mixin contract (see
        :class:`keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap._MspTargetAdminBootstrapMixin`)
        so the CLI plan dispatch can drive offline simulations against
        the mock provider. Returns the seeded enterprise tree's
        ``users[]`` block.
        """
        tree = self.discover_enterprise_for_target_mc(target_mc, dry_run=dry_run)
        users = tree.get("users") or []
        return [dict(u) for u in users]

    def apply_msp_target_admin_bootstrap_plan(
        self,
        plan: Any,
        manifest: Any,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Mock apply - never calls Commander, never returns a password."""
        return mock_apply_capabilities.apply_msp_target_admin_bootstrap_plan(
            plan,
            manifest,
            dry_run=dry_run,
        )

    def seed_enterprise_state(self, rows: dict[str, list[dict[str, Any]]]) -> None:
        """Replace mock enterprise state, assigning deterministic mock ids."""
        state: dict[str, dict[str, dict[str, Any]]] = {block: {} for block in _ENTERPRISE_BLOCKS}
        self._enterprise_state = state
        self._enterprise_markers = {}
        manifest_name = self._manifest_name or "keeper-enterprise"
        for block in _ENTERPRISE_BLOCKS:
            for row in rows.get(block) or []:
                payload = deepcopy(row)
                keeper_uid = str(
                    payload.get("keeper_uid")
                    or _stable_uid(
                        f"enterprise:{manifest_name}:{_ENTERPRISE_RESOURCE_BY_BLOCK[block]}:"
                        f"{_enterprise_uid_ref_for_payload(payload)}"
                    )
                )
                payload["keeper_uid"] = keeper_uid
                marker = _enterprise_marker_from_payload(
                    payload,
                    block=block,
                    manifest_name=manifest_name,
                )
                if marker is not None:
                    payload["marker"] = marker
                    if marker.get("manager") is not None:
                        payload["manager"] = marker["manager"]
                    self._enterprise_markers[keeper_uid] = marker
                self._enterprise_state[block][_enterprise_key_for_payload(payload)] = payload

    def adopt_enterprise_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Write ownership markers for keeper-enterprise.v1 import rows."""
        offenders = sorted(
            str(change.uid_ref or change.title or "<unknown>")
            for change in plan.changes
            if change.resource_type not in _ENTERPRISE_BLOCK_BY_RESOURCE
        )
        if offenders:
            joined = ", ".join(offenders)
            raise ValueError(
                "enterprise mock adoption only accepts enterprise rows; "
                f"offending uid_refs: {joined}; "
                "next_action: build an enterprise-only adoption plan"
            )

        outcomes: list[ApplyOutcome] = []
        for change in _all_plan_changes(plan):
            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue
            if change.kind is ChangeKind.NOOP:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"reason": change.reason or "no drift"},
                    )
                )
                continue
            if change.kind is not ChangeKind.UPDATE:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=change.keeper_uid or "",
                        action="noop",
                        details={"reason": change.reason or "non-adoption-row"},
                    )
                )
                continue

            block = _ENTERPRISE_BLOCK_BY_RESOURCE[change.resource_type]
            keeper_uid = change.keeper_uid or ""
            existing_key = _enterprise_key_by_keeper_uid(self._enterprise_state[block], keeper_uid)
            if existing_key is None:
                candidate_key = _enterprise_key_for_change(change)
                if candidate_key is not None and candidate_key in self._enterprise_state[block]:
                    existing_key = candidate_key
                    keeper_uid = str(self._enterprise_state[block][existing_key]["keeper_uid"])
            if existing_key is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="update",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue

            marker = encode_marker(
                uid_ref=change.uid_ref or change.title,
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
            )
            if not dry_run:
                payload = {**deepcopy(self._enterprise_state[block][existing_key]), **change.after}
                payload["keeper_uid"] = keeper_uid
                payload["marker"] = marker
                payload["manager"] = marker["manager"]
                self._enterprise_state[block].pop(existing_key, None)
                self._enterprise_state[block][_enterprise_key_for_payload(payload)] = payload
                self._enterprise_markers[keeper_uid] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="update",
                    details={"dry_run": dry_run, "marker_written": not dry_run},
                )
            )
        return outcomes

    def apply_enterprise_plan(
        self,
        plan: Plan,
        manifest: EnterpriseManifestV1,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Simulate ``keeper-enterprise.v1`` apply against in-memory enterprise rows."""
        del manifest  # manifest owns ordering via ``plan``; kept for provider API parity
        return _apply_enterprise_plan_to_state(
            self._enterprise_state,
            self._enterprise_markers,
            plan,
            dry_run=dry_run,
        )

    def enterprise_markers(self) -> dict[str, dict[str, Any]]:
        """Return decoded enterprise ownership markers for assertions."""
        return deepcopy(self._enterprise_markers)

    def managed_company_markers(self) -> dict[str, dict[str, str]]:
        """Return mock MSP ownership markers keyed by managed-company id."""
        return deepcopy(self._managed_company_markers)

    def adopt_managed_companies(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Write ownership markers for existing mock MSP managed companies."""
        offenders = sorted(
            str(change.uid_ref or change.title or "<unknown>")
            for change in plan.changes
            if change.resource_type != _MANAGED_COMPANY_RESOURCE
        )
        if offenders:
            joined = ", ".join(offenders)
            raise ValueError(
                "MSP mock adoption only accepts managed_company rows; "
                f"offending uid_refs: {joined}; "
                "next_action: build an MSP-only adoption plan"
            )

        outcomes: list[ApplyOutcome] = []
        for change in _msp_plan_changes(plan):
            name = _msp_change_name(change)
            key = _mc_key(name)

            if change.kind is ChangeKind.UPDATE:
                existing = self._managed_companies.get(key)
                if existing is None:
                    outcomes.append(
                        ApplyOutcome(
                            uid_ref=name,
                            keeper_uid=change.keeper_uid or "",
                            action="update",
                            details={"dry_run": dry_run, "skipped": "record_missing"},
                        )
                    )
                    continue

                marker, payload = _managed_company_marker_payload(
                    existing={**existing, **deepcopy(change.after)},
                    name=name,
                    manifest_name=plan.manifest_name,
                    uid_ref=change.uid_ref or name,
                )
                if not dry_run:
                    self._managed_companies[key] = payload
                    self._managed_company_markers[str(payload["mc_enterprise_id"])] = marker
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=str(payload["mc_enterprise_id"]),
                        action="update",
                        details={"dry_run": dry_run, "marker_written": not dry_run},
                    )
                )
                continue

            if change.kind is ChangeKind.CONFLICT:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=change.keeper_uid or "",
                        action="conflict",
                        details={"reason": change.reason or "blocked"},
                    )
                )
                continue

            details: dict[str, Any] = {"dry_run": dry_run}
            if change.reason is not None:
                details["reason"] = change.reason
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details=details,
                )
            )
        return outcomes

    def apply_msp_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply an MSP managed-company plan against raw row-dict mock state.

        MSP rows live in ``self._managed_companies`` as raw dicts.  Ownership
        markers are stored alongside those rows, not in vault custom fields.
        """
        return _apply_msp_plan_to_state(
            self._managed_companies,
            self._managed_company_markers,
            plan,
            dry_run=dry_run,
        )

    def apply_governance_transfer_plan(
        self,
        plan: Plan,
        *,
        dry_run: bool = False,
    ) -> list[ApplyOutcome]:
        """Apply governance transfer rows to an in-memory audit ledger."""
        return mock_apply_capabilities.apply_governance_transfer_plan(
            self._governance_transfers,
            plan,
            dry_run=dry_run,
        )

    def governance_transfers(self) -> dict[str, dict[str, Any]]:
        """Return mock governance-transfer audit rows for assertions."""
        return deepcopy(self._governance_transfers)


def apply_enterprise_plan_to_state(
    enterprise_state: dict[str, dict[str, dict[str, Any]]],
    enterprise_markers: dict[str, dict[str, Any]],
    plan: Plan,
    *,
    dry_run: bool,
) -> list[ApplyOutcome]:
    """Apply enterprise plan rows to mock in-memory enterprise state."""
    outcomes: list[ApplyOutcome] = []
    for change in all_plan_changes(plan):
        if change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason or "blocked"},
                )
            )
            continue

        block = ENTERPRISE_BLOCK_BY_RESOURCE.get(change.resource_type)
        if block is None:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details={"reason": change.reason or "non-enterprise-plan-row"},
                )
            )
            continue

        if change.kind is ChangeKind.CREATE:
            keeper_uid = stable_mock_uid(
                f"enterprise:{plan.manifest_name}:{change.resource_type}:"
                f"{change.uid_ref or change.title}"
            )
            payload = deepcopy(dict(change.after))
            payload["keeper_uid"] = keeper_uid
            marker = encode_marker(
                uid_ref=change.uid_ref or change.title,
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
            )
            payload["marker"] = marker
            payload["manager"] = marker["manager"]
            if not dry_run:
                enterprise_state[block][enterprise_key_for_payload(payload)] = payload
                enterprise_markers[keeper_uid] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="create",
                    details={"dry_run": dry_run, "marker_written": not dry_run},
                )
            )
            continue

        if change.kind is ChangeKind.UPDATE:
            keeper_uid = change.keeper_uid or ""
            existing_key = enterprise_key_by_keeper_uid(enterprise_state[block], keeper_uid)
            if existing_key is None:
                candidate_key = enterprise_key_for_change(change)
                if candidate_key is not None and candidate_key in enterprise_state[block]:
                    existing_key = candidate_key
                    keeper_uid = str(enterprise_state[block][existing_key]["keeper_uid"])
            if existing_key is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="update",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue

            marker = encode_marker(
                uid_ref=change.uid_ref or change.title,
                manifest=plan.manifest_name,
                resource_type=change.resource_type,
            )
            marker = {
                **marker,
                "manifest": plan.manifest_name,
                "resource_type": change.resource_type,
                "last_applied_at": utc_timestamp(),
            }
            if not dry_run:
                payload = {
                    **deepcopy(enterprise_state[block][existing_key]),
                    **deepcopy(dict(change.after)),
                }
                payload["keeper_uid"] = keeper_uid
                payload["marker"] = marker
                payload["manager"] = marker["manager"]
                enterprise_state[block].pop(existing_key, None)
                enterprise_state[block][enterprise_key_for_payload(payload)] = payload
                enterprise_markers[keeper_uid] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="update",
                    details={"dry_run": dry_run, "marker_written": not dry_run},
                )
            )
            continue

        if change.kind is ChangeKind.DELETE:
            keeper_uid = change.keeper_uid or ""
            existing_key = enterprise_key_by_keeper_uid(enterprise_state[block], keeper_uid)
            if existing_key is None:
                candidate_key = enterprise_key_for_change(change)
                if candidate_key is not None and candidate_key in enterprise_state[block]:
                    existing_key = candidate_key
                    keeper_uid = str(enterprise_state[block][existing_key]["keeper_uid"])
            if existing_key is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=change.uid_ref or "",
                        keeper_uid=keeper_uid,
                        action="delete",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue
            if not dry_run:
                enterprise_state[block].pop(existing_key, None)
                enterprise_markers.pop(keeper_uid, None)
            outcomes.append(
                ApplyOutcome(
                    uid_ref=change.uid_ref or "",
                    keeper_uid=keeper_uid,
                    action="delete",
                    details={"dry_run": dry_run},
                )
            )
            continue

        details: dict[str, Any] = {"dry_run": dry_run}
        if change.reason is not None:
            details["reason"] = change.reason
        outcomes.append(
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action="noop",
                details=details,
            )
        )
    return outcomes


def apply_msp_plan_to_state(
    managed_companies: dict[str, dict[str, Any]],
    managed_company_markers: dict[str, dict[str, str]],
    plan: Plan,
    *,
    dry_run: bool,
) -> list[ApplyOutcome]:
    """Apply MSP managed-company rows to mock in-memory MSP state."""
    offenders = sorted(
        str(change.uid_ref or change.title or "<unknown>")
        for change in plan.changes
        if change.resource_type != MANAGED_COMPANY_RESOURCE
    )
    if offenders:
        joined = ", ".join(offenders)
        raise ValueError(
            "MSP mock apply only accepts managed_company rows; "
            f"offending uid_refs: {joined}; "
            "next_action: build an MSP-only plan or run 'keeper-manifest apply' on a separate PAM/vault manifest"
        )

    outcomes: list[ApplyOutcome] = []
    for change in msp_plan_changes(plan):
        name = msp_change_name(change)
        key = mc_key(name)

        if change.kind is ChangeKind.CREATE:
            create_mc_id = stable_mock_mc_id(name)
            marker, payload = managed_company_marker_payload(
                existing=deepcopy(change.after),
                name=name,
                manifest_name=plan.manifest_name,
                uid_ref=change.uid_ref or name,
            )
            payload["mc_enterprise_id"] = create_mc_id
            if not dry_run:
                managed_companies[key] = payload
                managed_company_markers[str(create_mc_id)] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=str(create_mc_id),
                    action="create",
                    details={
                        "dry_run": dry_run,
                        "mc_enterprise_id": create_mc_id,
                        "marker_written": not dry_run,
                    },
                )
            )

        elif change.kind is ChangeKind.UPDATE:
            existing = managed_companies.get(key)
            if existing is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=change.keeper_uid or "",
                        action="update",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue

            update_mc_id = managed_company_id(existing, name)
            marker, payload = managed_company_marker_payload(
                existing={**existing, **deepcopy(change.after)},
                name=name,
                manifest_name=plan.manifest_name,
                uid_ref=change.uid_ref or name,
            )
            payload["mc_enterprise_id"] = update_mc_id
            if not dry_run:
                managed_companies.pop(key, None)
                managed_companies[mc_key(payload["name"])] = payload
                managed_company_markers[str(update_mc_id)] = marker
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=str(update_mc_id),
                    action="update",
                    details={
                        "dry_run": dry_run,
                        "mc_enterprise_id": update_mc_id,
                        "marker_written": not dry_run,
                    },
                )
            )

        elif change.kind is ChangeKind.DELETE:
            existing = managed_companies.get(key)
            if existing is None:
                outcomes.append(
                    ApplyOutcome(
                        uid_ref=name,
                        keeper_uid=change.keeper_uid or "",
                        action="delete",
                        details={"dry_run": dry_run, "skipped": "record_missing"},
                    )
                )
                continue

            delete_mc_id = managed_company_id(existing, name)
            if not dry_run:
                managed_companies.pop(key, None)
                managed_company_markers.pop(str(delete_mc_id), None)
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=str(delete_mc_id),
                    action="delete",
                    details={"dry_run": dry_run, "mc_enterprise_id": delete_mc_id},
                )
            )

        elif change.kind is ChangeKind.CONFLICT:
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=change.keeper_uid or "",
                    action="conflict",
                    details={"reason": change.reason},
                )
            )

        else:
            details: dict[str, Any] = {"dry_run": dry_run}
            if change.reason is not None:
                details["reason"] = change.reason
            outcomes.append(
                ApplyOutcome(
                    uid_ref=name,
                    keeper_uid=change.keeper_uid or "",
                    action="noop",
                    details=details,
                )
            )
    return outcomes


def stable_mock_uid(seed: str) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"keeper-declarative://{seed}").hex[:22]


def stable_mock_mc_id(name: str) -> int:
    """Return deterministic mock enterprise id, not a real Commander id."""
    return int(uuid.uuid5(uuid.NAMESPACE_URL, f"managed-company:{name.casefold()}").int) % (10**9)


def mc_key(name: Any) -> str:
    return str(name).casefold()


def managed_company_id(row: dict[str, Any], name: str) -> Any:
    value = row.get("mc_enterprise_id")
    return stable_mock_mc_id(name) if value is None else value


def managed_company_marker_from_payload(
    payload: dict[str, Any],
    *,
    manifest_name: str,
) -> dict[str, str] | None:
    marker = payload.get("marker")
    if isinstance(marker, dict):
        return {
            "manager": str(marker["manager"]),
            "uid_ref": str(marker["uid_ref"]),
            "manifest": str(marker["manifest"]),
            "resource_type": "managed_company",
        }
    manager = payload.get("manager")
    if manager is None or not str(manager).strip():
        return None
    name = str(payload.get("name") or "").strip()
    return managed_company_marker(
        manager=str(manager).strip(),
        uid_ref=name,
        manifest=str(payload.get("manifest") or manifest_name),
    )


def managed_company_marker_payload(
    *,
    existing: dict[str, Any],
    name: str,
    manifest_name: str,
    uid_ref: str,
) -> tuple[dict[str, str], dict[str, Any]]:
    payload = deepcopy(existing)
    payload.setdefault("name", name)
    manager = str(payload.get("manager") or manifest_name).strip()
    marker = managed_company_marker(
        manager=manager,
        uid_ref=str(uid_ref),
        manifest=str(payload.get("manifest") or manifest_name),
    )
    payload["marker"] = marker
    payload["manager"] = marker["manager"]
    return marker, payload


def enterprise_marker_from_payload(
    payload: dict[str, Any],
    *,
    block: str,
    manifest_name: str,
) -> dict[str, Any] | None:
    marker = payload.get("marker")
    if isinstance(marker, dict):
        return deepcopy(marker)
    manager = payload.get("manager")
    if manager is None or not str(manager).strip():
        return None
    return {
        "manager": str(manager).strip(),
        "uid_ref": enterprise_uid_ref_for_payload(payload),
        "manifest": str(payload.get("manifest") or manifest_name),
        "resource_type": ENTERPRISE_RESOURCE_BY_BLOCK[block],
    }


def enterprise_key_by_keeper_uid(
    rows: dict[str, dict[str, Any]],
    keeper_uid: str,
) -> str | None:
    for key, row in rows.items():
        if row.get("keeper_uid") == keeper_uid:
            return key
    return None


def enterprise_key_for_change(change: Change) -> str | None:
    for payload in (change.after, change.before):
        value = payload.get("uid_ref")
        if value is not None:
            return str(value)
    if change.uid_ref:
        return change.uid_ref
    return None


def enterprise_key_for_payload(payload: dict[str, Any]) -> str:
    return str(payload["uid_ref"])


def enterprise_uid_ref_for_payload(payload: dict[str, Any]) -> str:
    return str(payload["uid_ref"])


def msp_change_name(change: Change) -> str:
    for payload in (change.after, change.before):
        value = payload.get("name")
        if value is not None:
            return str(value)
    return str(change.uid_ref or change.title)


def msp_plan_changes(plan: Plan) -> list[Change]:
    return all_plan_changes(plan)


def all_plan_changes(plan: Plan) -> list[Change]:
    ordered = plan.ordered()
    seen = {id(change) for change in ordered}
    return ordered + [change for change in plan.changes if id(change) not in seen]


def ksm_key_by_keeper_uid(rows: dict[str, dict[str, Any]], keeper_uid: str) -> str | None:
    for key, row in rows.items():
        if row.get("keeper_uid") == keeper_uid:
            return key
    return None


def ksm_key_for_payload(block: str, payload: dict[str, Any]) -> str:
    if block in ("apps", "tokens", "clients"):
        return f"{block}:{payload['uid_ref']}"
    if block == "record_shares":
        return f"{block}:{payload['app_uid_ref']}|{payload['record_uid_ref']}"
    if block == "config_outputs":
        return f"{block}:{payload['app_uid_ref']}|{payload['output_path']}"
    raise KeyError(block)


def ksm_uid_ref_for_payload(block: str, payload: dict[str, Any]) -> str:
    if block in ("apps", "tokens", "clients"):
        return str(payload["uid_ref"])
    if block == "record_shares":
        return f"share:{payload['app_uid_ref']}:{payload['record_uid_ref']}"
    if block == "config_outputs":
        return f"config:{payload['app_uid_ref']}:{payload['output_path']}"
    raise KeyError(block)


_MANAGED_COMPANY_RESOURCE = MANAGED_COMPANY_RESOURCE
_ENTERPRISE_BLOCKS = ENTERPRISE_BLOCKS
_ENTERPRISE_BLOCK_BY_RESOURCE = ENTERPRISE_BLOCK_BY_RESOURCE
_ENTERPRISE_RESOURCE_BY_BLOCK = ENTERPRISE_RESOURCE_BY_BLOCK
_all_plan_changes = all_plan_changes
_apply_enterprise_plan_to_state = apply_enterprise_plan_to_state
_apply_msp_plan_to_state = apply_msp_plan_to_state
_enterprise_key_by_keeper_uid = enterprise_key_by_keeper_uid
_enterprise_key_for_change = enterprise_key_for_change
_enterprise_key_for_payload = enterprise_key_for_payload
_enterprise_marker_from_payload = enterprise_marker_from_payload
_enterprise_uid_ref_for_payload = enterprise_uid_ref_for_payload
_managed_company_marker_from_payload = managed_company_marker_from_payload
_managed_company_marker_payload = managed_company_marker_payload
_mc_key = mc_key
_msp_change_name = msp_change_name
_msp_plan_changes = msp_plan_changes
_stable_mc_id = stable_mock_mc_id
_stable_uid = stable_mock_uid


__all__ = [
    "ENTERPRISE_BLOCKS",
    "ENTERPRISE_BLOCK_BY_RESOURCE",
    "ENTERPRISE_RESOURCE_BY_BLOCK",
    "KSM_BLOCKS",
    "KSM_BLOCK_BY_RESOURCE",
    "KSM_RESOURCE_BY_BLOCK",
    "MANAGED_COMPANY_RESOURCE",
    "MockEnterpriseMspMixin",
    "all_plan_changes",
    "apply_enterprise_plan_to_state",
    "apply_msp_plan_to_state",
    "enterprise_key_by_keeper_uid",
    "enterprise_key_for_change",
    "enterprise_key_for_payload",
    "enterprise_marker_from_payload",
    "enterprise_uid_ref_for_payload",
    "ksm_key_by_keeper_uid",
    "ksm_key_for_payload",
    "ksm_uid_ref_for_payload",
    "managed_company_id",
    "managed_company_marker_from_payload",
    "managed_company_marker_payload",
    "mc_key",
    "msp_change_name",
    "msp_plan_changes",
    "stable_mock_mc_id",
    "stable_mock_uid",
]
