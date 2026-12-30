"""T8 coverage for low-hit core/provider edge paths."""

from __future__ import annotations

import json
import sys
import types
from types import SimpleNamespace
from typing import Any

import pytest

import keeper_manifest.providers._commander_mixins.workflow_epm as workflow_epm
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.integrations_identity_diff import compute_identity_diff
from keeper_manifest.core.metadata import encode_marker
from keeper_manifest.core.models_integrations_identity import IDENTITY_FAMILY, IdentityManifestV1
from keeper_manifest.core.models_policy import AUDIT_POLICY, PASSWORD_POLICY
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers._commander_mixins.enterprise import _EnterpriseMixin
from keeper_manifest.providers._commander_mixins.workflow_epm import _WorkflowEpmMixin


class _RawPlan(Plan):
    """Expose branch rows that ``Plan.ordered`` would otherwise filter."""

    def ordered(self) -> list[Change]:
        return list(self.changes)


class _EnterpriseProvider(_EnterpriseMixin):
    def _get_keeper_params(self) -> object:
        return object()

    def _with_keeper_session_refresh(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)


class _WorkflowProvider(_WorkflowEpmMixin):
    def __init__(self) -> None:
        self._manifest_source: dict[str, Any] = {}
        self.role_enforcement_calls: list[tuple[str, list[str]]] = []

    def _get_keeper_params(self) -> object:
        from keeper_manifest.providers._commander import enterprise as ent_mod

        params = SimpleNamespace(
            enterprise={
                "enterprise_id": 999,
                "roles": [{"role_id": 7, "data": {"displayname": "Admins"}}],
            },
            record_cache={},
            record_owner_cache={},
        )
        title = ent_mod._enterprise_sidecar_title(params, "policy")
        params.record_cache["SC_1"] = {
            "data_unencrypted": json.dumps(
                {
                    "type": "general",
                    "title": title,
                    "notes": json.dumps(
                        {
                            "kind": "km_sidecar_index",
                            "family": "keeper-enterprise.v1",
                            "enterprise_id": "999",
                            "manifest": "policy",
                            "managed": {
                                "nodes": {},
                                "roles": {
                                    "7": {
                                        "uid_ref": "Admins",
                                        "keeper_uid": "7",
                                        "name": "Admins",
                                        "marker": encode_marker(
                                            uid_ref="Admins",
                                            manifest="policy",
                                            resource_type="enterprise_role",
                                            last_applied_at="",
                                        ),
                                    }
                                },
                                "teams": {},
                                "users": {},
                            },
                        }
                    ),
                }
            )
        }
        params.record_owner_cache["SC_1"] = SimpleNamespace(owner=True, account="self")
        return params

    def _with_keeper_session_refresh(self, fn: Any, *args: Any, **kwargs: Any) -> Any:
        return fn(*args, **kwargs)

    def _apply_role_enforcements(self, role: str, flags: list[str]) -> None:
        self.role_enforcement_calls.append((role, flags))


def test_identity_diff_normalises_readback_conflicts_and_delete_paths() -> None:
    manifest = IdentityManifestV1.model_validate(
        {
            "schema": IDENTITY_FAMILY,
            "domains": [{"name": "acme.example.com", "verified": True, "primary": True}],
            "scim": [
                {
                    "uid_ref": "scim.okta",
                    "name": "Okta",
                    "provider": "okta",
                    "node_id": "123",
                    "prefix": "OKTA-",
                    "unique_groups": True,
                }
            ],
            "api_keys": [
                {
                    "uid_ref": "api.siem",
                    "name": "SIEM API",
                    "roles": [{"name": "SIEM", "action": "read_write"}],
                    "expires": "30d",
                }
            ],
            "sso_providers": [
                {
                    "uid_ref": "sso.main",
                    "name": "Main SSO",
                    "type": "saml",
                    "entity_id": "keeper-sso",
                    "metadata_url": "https://idp.example.test/metadata",
                }
            ],
            "outbound_email": {
                "from_address": "noreply@acme.example.com",
                "reply_to": "soc@acme.example.com",
            },
        }
    )
    live = {
        "domains": [
            {"name": "acme.example.com", "verified": True, "primary": True},
            {"name": "ACME.EXAMPLE.COM", "verified": True, "primary": True},
        ],
        "scim_endpoints": {
            "okta": {
                "scim_id": "SCIM123",
                "uid_ref": "scim.okta",
                "name": "Okta",
                "node_id": 123,
                "prefix": "OKTA-",
                "unique_groups": True,
                "status": "active",
                "last_synced": "2026-05-17T00:00:00Z",
            }
        },
        "api_keys": {
            "siem": {
                "token_id": "TOK123",
                "uid_ref": "api.siem",
                "name": "SIEM API",
                "integration": [{"apiIntegrationTypeName": "SIEM", "actionType": 2}],
                "expiration_date": "2026-06-16",
            }
        },
        "automators": [{"uid_ref": "auto.old", "name": "Old Automator", "node_id": "123"}],
        "outbound_email": {
            "from_address": "noreply@acme.example.com",
            "reply_to": "soc@acme.example.com",
        },
    }

    changes = compute_identity_diff(manifest, live, manifest_name="identity")
    by_uid = {change.uid_ref: change for change in changes}

    assert by_uid["acme.example.com"].kind is ChangeKind.CONFLICT
    assert by_uid["acme.example.com"].before == {"key": "domains:acme.example.com", "count": 2}
    assert by_uid["scim.okta"].kind is ChangeKind.NOOP
    assert by_uid["scim.okta"].keeper_uid == "SCIM123"
    assert by_uid["api.siem"].kind is ChangeKind.UPDATE
    assert by_uid["api.siem"].before == {"expires": "never"}
    assert by_uid["api.siem"].after == {"expires": "30d"}
    assert by_uid["sso.main"].kind is ChangeKind.CREATE
    assert by_uid["outbound_email"].kind is ChangeKind.NOOP
    assert by_uid["auto.old"].kind is ChangeKind.SKIP
    assert "unmanaged" in (by_uid["auto.old"].reason or "").lower()

    delete_changes = compute_identity_diff(
        IdentityManifestV1.model_validate({"schema": IDENTITY_FAMILY}),
        {
            "automators": [
                {
                    "uid_ref": "auto.old",
                    "name": "Old Automator",
                    "node_id": "123",
                    "marker": encode_marker(
                        uid_ref="auto.old",
                        manifest="keeper-integrations-identity",
                        resource_type="identity_automator",
                    ),
                }
            ]
        },
        allow_delete=True,
    )
    assert [(change.kind, change.uid_ref) for change in delete_changes] == [
        (ChangeKind.DELETE, "auto.old")
    ]


def test_enterprise_scim_plan_covers_dry_run_and_pre_import_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _EnterpriseProvider()
    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", None)
    dry_plan = _RawPlan(
        "scim",
        [
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="scim.conflict",
                resource_type="scim_push",
                title="Conflict",
                reason="duplicate endpoint",
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="scim.push",
                resource_type="scim_push",
                title="Push",
                after={"node_id": "100", "source": "record", "push_type": "groups"},
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="node.engineering",
                resource_type="scim_node",
                title="Engineering",
                after={"name": "Engineering"},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="custom.row",
                resource_type="scim_custom",
                title="Custom",
                after={},
            ),
        ],
        [],
    )

    outcomes = provider.apply_scim_plan(dry_plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == [
        "conflict",
        "update",
        "update",
        "create",
    ]
    assert outcomes[1].details == {
        "dry_run": True,
        "push_type": "groups",
        "source": "record",
    }
    assert outcomes[2].details == {"dry_run": True, "node_name": "Engineering"}

    with pytest.raises(CapabilityError, match="node_id required"):
        provider.apply_scim_plan(
            _RawPlan(
                "scim",
                [Change(ChangeKind.CREATE, "scim.missing", "scim_push", "Missing", after={})],
                [],
            )
        )
    with pytest.raises(CapabilityError, match="source=google requires creds_record_uid"):
        provider.apply_scim_plan(
            _RawPlan(
                "scim",
                [
                    Change(
                        ChangeKind.CREATE,
                        "scim.google",
                        "scim_push",
                        "Google",
                        after={"node_id": "100", "source": "google"},
                    )
                ],
                [],
            )
        )
    with pytest.raises(CapabilityError, match="node update is not wired"):
        provider.apply_scim_plan(
            _RawPlan(
                "scim",
                [
                    Change(
                        ChangeKind.UPDATE,
                        "node.engineering",
                        "scim_node",
                        "Engineering",
                        after={"name": "Engineering"},
                    )
                ],
                [],
            )
        )
    with pytest.raises(CapabilityError, match="team apply requires Commander"):
        provider.apply_scim_plan(
            _RawPlan(
                "scim",
                [
                    Change(
                        ChangeKind.CREATE,
                        "team.security",
                        "scim_team",
                        "Security",
                        after={"name": "Security"},
                    )
                ],
                [],
            )
        )


def test_enterprise_plan_dry_run_adopt_and_gap_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _EnterpriseProvider()
    manifest = types.SimpleNamespace(
        roles=[{"uid_ref": "role.external", "name": "Keeper Administrator", "external": True}],
        nodes=[{"uid_ref": "node.external", "name": "Tenant Root", "external": True}],
    )
    plan = _RawPlan(
        "enterprise",
        [
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="enterprise.conflict",
                resource_type="enterprise_team",
                title="Conflict",
                reason="duplicate team",
            ),
            Change(
                kind=ChangeKind.SKIP,
                uid_ref="team.skip",
                resource_type="enterprise_team",
                title="Skip",
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="team.security",
                resource_type="enterprise_team",
                title="Security",
                after={"name": "Security"},
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="user.alex",
                resource_type="enterprise_user",
                title="alex@example.com",
                after={"role_uid_refs": ["keeper-enterprise:roles:role.external"]},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="role.external",
                resource_type="enterprise_role",
                title="Keeper Administrator",
                after={"external": True},
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="role.internal",
                resource_type="enterprise_role",
                title="Platform",
                after={"visible_below": True},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="node.external",
                resource_type="enterprise_node",
                title="Tenant Root",
                after={"external": True},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="node.child",
                resource_type="enterprise_node",
                title="Child",
                after={"name": "Child"},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="enforcement.alias",
                resource_type="enterprise_alias",
                title="Alias",
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="custom.row",
                resource_type="enterprise_custom",
                title="Custom",
            ),
        ],
        [],
    )

    with pytest.raises(CapabilityError, match="unresolved conflicts"):
        provider.apply_enterprise_plan(plan, manifest, dry_run=True)

    # Preview the independent rows only after the blocking conflict is removed.
    plan.changes = plan.changes[1:]
    outcomes = provider.apply_enterprise_plan(plan, manifest, dry_run=True)

    assert [outcome.action for outcome in outcomes] == [
        "noop",
        "create",
        "update",
        "adopt",
        "update",
        "adopt",
        "create",
        "create",
        "noop",
    ]
    assert outcomes[1].details == {"dry_run": True, "team_name": "Security"}
    assert outcomes[2].details == {"dry_run": True, "email": "alex@example.com"}
    assert outcomes[3].details == {
        "dry_run": True,
        "external": True,
        "resource_type": "enterprise_role",
    }
    assert outcomes[4].details == {"dry_run": True, "role_name": "Platform"}
    assert outcomes[5].details == {
        "dry_run": True,
        "external": True,
        "resource_type": "enterprise_node",
    }
    assert outcomes[6].details == {"dry_run": True, "node_name": "Child"}
    assert outcomes[7].details == {
        "dry_run": True,
        "email": "Alias",
        "user_email": "",
        "resource_type": "enterprise_alias",
    }
    assert outcomes[8].details == {"dry_run": True, "skipped": "enterprise_custom"}

    with pytest.raises(CapabilityError, match="enterprise-config policy rows"):
        provider.apply_enterprise_plan(
            _RawPlan(
                "enterprise",
                [
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref="config.password",
                        resource_type="enterprise_config",
                        title="Config",
                    )
                ],
                [],
            ),
            manifest,
        )

    with pytest.raises(CapabilityError, match="user CREATE cannot atomically attach"):
        provider.apply_enterprise_plan(
            _RawPlan(
                "enterprise",
                [
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref="user.new",
                        resource_type="enterprise_user",
                        title="new@example.com",
                        after={
                            "email": "new@example.com",
                            "role_uid_refs": ["keeper-enterprise:roles:role.external"],
                        },
                    )
                ],
                [],
            ),
            manifest,
        )

    monkeypatch.setitem(sys.modules, "keepercommander.commands.enterprise", None)
    with pytest.raises(CapabilityError, match="team apply requires Commander"):
        provider.apply_enterprise_plan(
            _RawPlan(
                "enterprise",
                [
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref="team.security",
                        resource_type="enterprise_team",
                        title="Security",
                        after={"name": "Security"},
                    )
                ],
                [],
            ),
            manifest,
        )


def test_workflow_connection_profile_dry_run_and_validation_edges() -> None:
    provider = _WorkflowProvider()
    plan = _RawPlan(
        "connection-profile",
        [
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="cp.conflict",
                resource_type="pam_connection_profile",
                title="Conflict",
                reason="duplicate profile",
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="keeper-vault:records:REC_UID",
                resource_type="pam_connection_profile",
                title="SSH",
                after={
                    "protocol": "ssh",
                    "ssh": {"port": 2222},
                    "connections_enabled": False,
                    "typescript_recording": False,
                    "key_events": True,
                },
            ),
            Change(
                kind=ChangeKind.DELETE,
                uid_ref="cp.delete",
                keeper_uid="REC_DELETE",
                resource_type="pam_connection_profile",
                title="Delete",
                before={"record_uid_ref": "REC_DELETE"},
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="other.row",
                resource_type="unrelated",
                title="Other",
                reason="declaration",
            ),
        ],
        [],
    )

    with pytest.raises(
        CapabilityError, match="standalone connection profile DELETE is unsupported"
    ):
        provider.apply_connection_profile_m_plan(plan, dry_run=True)

    # Native profiles edit existing PAM records; no standalone delete is claimed.
    plan.changes = [change for change in plan.changes if change.kind is not ChangeKind.DELETE]
    outcomes = provider.apply_connection_profile_m_plan(plan, dry_run=True)

    assert [outcome.action for outcome in outcomes] == [
        "conflict",
        "would_apply",
        "noop",
    ]
    assert outcomes[1].details["kwargs"] == {
        "record": "REC_UID",
        "connections": "off",
        "typescriptrecording": "off",
        "protocol": "ssh",
        "connections_override_port": 2222,
        "key_events": "on",
    }
    assert outcomes[2].details == {
        "dry_run": True,
        "skipped": "unrelated",
        "reason": "declaration",
    }

    with pytest.raises(CapabilityError, match="missing target record UID"):
        provider.apply_connection_profile_m_plan(
            _RawPlan(
                "connection-profile",
                [
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref=None,
                        resource_type="pam_connection_profile",
                        title="No record",
                        after={},
                    )
                ],
                [],
            ),
            dry_run=True,
        )


def test_workflow_epm_discovery_import_errors_are_capability_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    provider = _WorkflowProvider()
    monkeypatch.setattr(workflow_epm, "_ensure_keepercommander_version_for_apply", lambda: None)
    monkeypatch.setitem(
        sys.modules,
        "keepercommander.commands.pedm.pedm_admin",
        types.ModuleType("keepercommander.commands.pedm.pedm_admin"),
    )

    assert provider.discover_workflow_gates({"schema": "workflow-gate.v1", "workflows": []}) == {}
    assert provider.discover_workflows({"schema": "keeper-workflow.v1", "workflows": []}) == {}
    with pytest.raises(CapabilityError, match="PedmPolicyListCommand is unavailable"):
        provider.discover_epm_policies({"schema": "epm-policy.v1", "policies": []})


def test_policy_plan_audit_gap_role_validation_and_enforcement_paths() -> None:
    provider = _WorkflowProvider()
    dry_plan = _RawPlan(
        "policy",
        [
            Change(
                kind=ChangeKind.CONFLICT,
                uid_ref="policy.conflict",
                resource_type=PASSWORD_POLICY,
                title="Conflict",
            ),
            Change(
                kind=ChangeKind.CREATE,
                uid_ref="audit.retention",
                resource_type=AUDIT_POLICY,
                title="Audit Retention",
                after={"role_uid_ref": "keeper-enterprise:roles:admins"},
            ),
            Change(
                kind=ChangeKind.NOOP,
                uid_ref="password.noop",
                resource_type=PASSWORD_POLICY,
                title="Noop",
            ),
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="password.min",
                resource_type=PASSWORD_POLICY,
                title="Password Minimum",
                keeper_uid="admins",
                after={
                    "role_uid_ref": "keeper-enterprise:roles:admins",
                    "min_length": 16,
                    "allow_alternate_passwords": False,
                },
            ),
        ],
        [],
    )

    dry_outcomes = provider.apply_policy_plan(dry_plan, dry_run=True)

    assert [outcome.action for outcome in dry_outcomes] == [
        "conflict",
        "conflict",
        "noop",
        "update",
    ]
    assert dry_outcomes[1].details["dry_run"] is True
    assert "upstream-gap" in dry_outcomes[1].details["reason"]
    assert dry_outcomes[3].details == {
        "dry_run": True,
        "role": "admins",
        "enforcements": [
            "master_password_minimum_length:16",
            "allow_alternate_passwords:false",
        ],
    }

    with pytest.raises(CapabilityError, match="requires role_uid_ref"):
        provider.apply_policy_plan(
            _RawPlan(
                "policy",
                [
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref="password.missing-role",
                        resource_type=PASSWORD_POLICY,
                        title="Missing Role",
                        after={"min_length": 20},
                    )
                ],
                [],
            )
        )

    live_outcomes = provider.apply_policy_plan(
        _RawPlan(
            "policy",
            [
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="password.empty",
                    resource_type=PASSWORD_POLICY,
                    title="Empty",
                    after={"role_name": "Admins"},
                ),
                Change(
                    kind=ChangeKind.CREATE,
                    uid_ref="password.apply",
                    resource_type=PASSWORD_POLICY,
                    title="Apply",
                    after={"role_name": "Admins", "min_digits": 2},
                ),
            ],
            [],
        )
    )

    assert [outcome.action for outcome in live_outcomes] == ["noop", "create"]
    assert live_outcomes[0].details == {"dry_run": False, "role": "Admins", "skipped": "empty"}
    assert provider.role_enforcement_calls == [("7", ["master_password_minimum_digits:2"])]
