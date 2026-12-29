"""Typed models for ``keeper-enterprise.v1`` manifests.

This module ships an offline foundation only: schema validation, typed load, graph, and
field-level diff. Commander online validate / apply remain future slices.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, TypeAlias

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)

from keeper_manifest.core.errors import SchemaError

ENTERPRISE_FAMILY: Literal["keeper-enterprise.v1"] = "keeper-enterprise.v1"
ENTERPRISE_CONFIG_RESOURCE_TYPES = {
    "enterprise_config",
    "enterprise_policy",
    "enterprise_security_policy",
    "enterprise_password_rules",
    "enterprise_2fa_policy",
    "enterprise_sharing_policy",
}

UidRef: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=1, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
NodeRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-enterprise:nodes:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
UserRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-enterprise:users:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
RoleRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-enterprise:roles:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
TeamRef: TypeAlias = Annotated[
    str,
    StringConstraints(pattern=r"^keeper-enterprise:teams:[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"),
]
NonEmptyString: TypeAlias = Annotated[str, StringConstraints(min_length=1)]
EmailString: TypeAlias = Annotated[
    str,
    StringConstraints(min_length=3, pattern=r"^[!-?A-~]+@[!-?A-~]+$"),
]


def _reject_file_prefix_in_value(value: Any, *, field_label: str) -> None:
    if isinstance(value, str) and value.lstrip("\ufeff \t\r\n").upper().startswith("$FILE="):
        raise ValueError(f"{field_label} must not use '$FILE=' local file expansion prefix")
    if isinstance(value, (list, tuple)):
        for item in value:
            _reject_file_prefix_in_value(item, field_label=field_label)
    elif isinstance(value, dict):
        for k, v in value.items():
            _reject_enforcement_key(str(k), field_label=field_label)
            _reject_file_prefix_in_value(v, field_label=f"{field_label}.{k}")


def _reject_enforcement_key(key: str, *, field_label: str) -> None:
    text = str(key or "").lstrip("\ufeff \t\r\n").strip()
    if ":" in text:
        raise ValueError(f"{field_label} key {key!r} must not contain ':'")
    if text.upper().startswith("$FILE="):
        raise ValueError(f"{field_label} key {key!r} must not use '$FILE=' prefix")


class _EnterpriseModel(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", str_strip_whitespace=True)


class Node(_EnterpriseModel):
    """One enterprise node."""

    uid_ref: UidRef
    name: NonEmptyString
    parent_uid_ref: NodeRef | None = None
    isolated: bool | None = None
    invite_email: NonEmptyString | None = None
    external: bool = Field(
        default=False,
        description=(
            "When true the node already exists in the target tenant; the manifest "
            "only NAMES it for reference. Diff emits NOOP (never CREATE) and apply "
            "skips EnterpriseNodeCommand. The closed-world graph still requires "
            "the row to be declared so internal rows can resolve refs to it; "
            "outbound parent_uid_ref need not resolve to a declared internal node."
        ),
    )


class EnterpriseUser(_EnterpriseModel):
    """One enterprise user row."""

    uid_ref: UidRef
    email: EmailString
    name: NonEmptyString | None = None
    node_uid_ref: NodeRef | None = None
    status: Literal["active", "invited", "disabled", "locked"] = "active"
    job_title: NonEmptyString | None = None
    role_uid_refs: list[RoleRef] = Field(default_factory=lambda: list())
    team_uid_refs: list[TeamRef] = Field(default_factory=lambda: list())
    aliases: list[NonEmptyString] = Field(default_factory=lambda: list())
    hide_shared_folders: bool | None = None
    expire_master_password: bool | None = None
    disable_2fa: bool | None = None
    lock_status: Literal["locked", "unlocked"] | None = None
    pending_approval: bool | None = None


class Role(_EnterpriseModel):
    """One enterprise role row plus user assignments owned by that role."""

    uid_ref: UidRef
    name: NonEmptyString
    node_uid_ref: NodeRef
    user_uid_refs: list[UserRef] = Field(default_factory=lambda: list())
    team_uid_refs: list[TeamRef] = Field(default_factory=lambda: list())
    managed_node_uid_refs: list[NodeRef] = Field(default_factory=lambda: list())
    privileges: list[NonEmptyString] = Field(default_factory=lambda: list())
    enforcements: dict[str, Any] = Field(default_factory=lambda: dict())
    cascade_node_management: bool | None = None
    visible_below: bool | None = None
    new_user_inherit: bool | None = None
    manage_nodes: bool | None = None

    @model_validator(mode="after")
    def _reject_file_enforcements(self) -> Role:
        for key, value in self.enforcements.items():
            _reject_enforcement_key(str(key), field_label="enforcements")
            _reject_file_prefix_in_value(value, field_label=f"enforcements.{key}")
        return self

    external: bool = Field(
        default=False,
        description=(
            "When true the role already exists in the target tenant (e.g. the "
            "auto-created 'Keeper Administrator' role). Diff emits NOOP (never "
            "CREATE) and apply skips EnterpriseRoleCommand. The closed-world graph "
            "still requires the row to be declared so user.role_uid_refs can "
            "resolve; outbound node_uid_ref need not resolve to a declared "
            "internal node. EnterpriseUserCommand --add-role receives this row's "
            "display name verbatim, NOT the stripped uid_ref slug."
        ),
    )


class Team(_EnterpriseModel):
    """One enterprise team row plus direct users and role links."""

    uid_ref: UidRef
    name: NonEmptyString
    node_uid_ref: NodeRef
    user_uid_refs: list[UserRef] = Field(default_factory=lambda: list())
    role_uid_refs: list[RoleRef] = Field(default_factory=lambda: list())
    hide_shared_folders: bool | None = None
    approve: bool | None = None
    restrict_edit: bool | None = None
    restrict_share: bool | None = None
    restrict_view: bool | None = None


class Enforcement(_EnterpriseModel):
    """One role enforcement setting."""

    uid_ref: UidRef
    role_uid_ref: RoleRef
    key: NonEmptyString
    value: Any

    @model_validator(mode="after")
    def _reject_value_self_reference(self) -> Enforcement:
        """Reject an enforcement whose value points back to its own role.

        Some enforcement keys (e.g. ``require_account_share``) take a role UID
        ref as their value. If that UID ref is identical to ``role_uid_ref`` the
        enforcement would create a self-loop in the dependency graph - unresolvable
        when the enterprise apply write-side is wired (Bug-47 pattern from
        legacy migration ``LIVE_BUGS.md``). Guard here so validate / plan surface the
        problem before any mutation attempt.
        """
        if isinstance(self.value, str) and self.value == self.role_uid_ref:
            raise ValueError(
                f"enforcement value must not be a self-reference to its own role "
                f"({self.role_uid_ref!r}); this would create a circular dependency "
                "in the enterprise apply graph"
            )
        _reject_enforcement_key(self.key, field_label="enforcement.key")
        _reject_file_prefix_in_value(self.value, field_label=f"enforcement.{self.key}")
        return self


class Alias(_EnterpriseModel):
    """One secondary email alias for an enterprise user."""

    uid_ref: UidRef
    user_uid_ref: UserRef
    email: EmailString


class RoleAssignment(_EnterpriseModel):
    """One direct user-to-role assignment row."""

    uid_ref: UidRef | None = None
    user_uid_ref: UserRef
    role_uid_ref: RoleRef
    is_admin: bool | None = None


class EnterpriseManifestV1(_EnterpriseModel):
    """Top-level ``keeper-enterprise.v1`` manifest."""

    enterprise_schema: Literal["keeper-enterprise.v1"] = Field(
        default=ENTERPRISE_FAMILY,
        alias="schema",
    )
    name: NonEmptyString | None = Field(
        default=None,
        description=(
            "Optional logical manifest name used to scope enterprise ownership "
            "sidecars (defaults to the manifest filename stem when omitted)."
        ),
    )
    target_mc: str | int | None = Field(
        default=None,
        description=(
            "Optional MSP managed-company scope. When set, the entire manifest "
            "is applied inside the named MC's session context via Commander "
            "switch-to-mc. Caller must be logged in as MSP admin. Accepts MC "
            "name (case-insensitive) or numeric mc_enterprise_id."
        ),
    )
    nodes: list[Node] = Field(default_factory=lambda: list())
    users: list[EnterpriseUser] = Field(default_factory=lambda: list())
    roles: list[Role] = Field(default_factory=lambda: list())
    teams: list[Team] = Field(default_factory=lambda: list())
    enforcements: list[Enforcement] = Field(default_factory=lambda: list())
    aliases: list[Alias] = Field(default_factory=lambda: list())
    role_assignments: list[RoleAssignment] = Field(default_factory=lambda: list())
    enterprise_pushes: list[Any] = Field(default_factory=list, max_length=0)

    @model_validator(mode="after")
    def _uid_refs_are_unique(self) -> EnterpriseManifestV1:
        seen: dict[str, str] = {}
        dup: list[str] = []
        for uid_ref, kind in self.iter_uid_refs():
            if uid_ref in seen:
                dup.append(uid_ref)
            seen[uid_ref] = kind
        if dup:
            raise ValueError(f"duplicate uid_ref values: {sorted(set(dup))}")
        return self

    def iter_uid_refs(self) -> list[tuple[str, str]]:
        """Return ``(uid_ref, kind)`` for every enterprise object."""
        refs: list[tuple[str, str]] = []
        refs.extend((row.uid_ref, "enterprise_node") for row in self.nodes)
        refs.extend((row.uid_ref, "enterprise_user") for row in self.users)
        refs.extend((row.uid_ref, "enterprise_role") for row in self.roles)
        refs.extend((row.uid_ref, "enterprise_team") for row in self.teams)
        refs.extend((row.uid_ref, "enterprise_enforcement") for row in self.enforcements)
        refs.extend((row.uid_ref, "enterprise_alias") for row in self.aliases)
        refs.extend(
            (row.uid_ref, "enterprise_role_assignment")
            for row in self.role_assignments
            if row.uid_ref is not None
        )
        return refs


def load_enterprise_manifest(document: dict[str, Any]) -> EnterpriseManifestV1:
    """Validate with JSON Schema + semantic rules, then parse as ``EnterpriseManifestV1``."""
    from keeper_manifest.core.schema import validate_manifest

    family = validate_manifest(document)
    if family != ENTERPRISE_FAMILY:
        raise SchemaError(
            reason=f"expected {ENTERPRISE_FAMILY!r}, got {family!r}",
            next_action="set schema: keeper-enterprise.v1 on the manifest",
        )
    try:
        return EnterpriseManifestV1.model_validate(document)
    except ValidationError as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-enterprise.v1 typed rules",
        ) from exc
    except (ValueError, TypeError) as exc:
        raise SchemaError(
            reason=str(exc),
            next_action="fix fields to match keeper-enterprise.v1 typed rules",
        ) from exc


__all__ = [
    "ENTERPRISE_CONFIG_RESOURCE_TYPES",
    "ENTERPRISE_FAMILY",
    "Alias",
    "Enforcement",
    "EnterpriseManifestV1",
    "EnterpriseUser",
    "Node",
    "Role",
    "RoleAssignment",
    "Team",
    "TeamRef",
    "load_enterprise_manifest",
]
