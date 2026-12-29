"""Dependency graph for ``keeper-enterprise.v1`` manifests.

Convention matches :mod:`keeper_manifest.core.graph`: a directed edge ``A -> B`` means
``A`` depends on ``B``. Node children therefore depend on parents; teams can
depend on roles and users; roles can depend on users.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

import networkx as nx

from keeper_manifest.core.domains.enterprise.models_enterprise import EnterpriseManifestV1
from keeper_manifest.core.errors import RefError
from keeper_manifest.core.graph import execution_order

_REF_RE = re.compile(
    r"^keeper-enterprise:(?P<block>nodes|users|roles|teams):(?P<uid_ref>[A-Za-z0-9][A-Za-z0-9_.:-]{0,127})$"
)

_EXPECTED_BLOCK_BY_KIND = {
    "enterprise_node": "nodes",
    "enterprise_user": "users",
    "enterprise_role": "roles",
    "enterprise_team": "teams",
    "enterprise_enforcement": "enforcements",
    "enterprise_alias": "aliases",
}


def build_enterprise_graph(manifest: EnterpriseManifestV1) -> nx.DiGraph:
    """Return a directed graph over enterprise ``uid_ref`` nodes.

    Raises :class:`RefError` for duplicate ``uid_ref`` values, malformed refs,
    unresolved local refs, or dependency cycles.
    """
    graph: nx.DiGraph = nx.DiGraph()
    owners: dict[str, str] = {}
    dup: list[str] = []
    for uid_ref, kind in manifest.iter_uid_refs():
        if uid_ref in owners:
            dup.append(uid_ref)
        owners[uid_ref] = kind
        graph.add_node(uid_ref, kind=kind)

    if dup:
        raise RefError(
            reason=f"duplicate uid_ref values: {sorted(set(dup))}",
            next_action="rename duplicates so every uid_ref is unique",
        )

    for node in manifest.nodes:
        # External nodes are tenant-pre-existing; their parent may live outside
        # the manifest's closed world. Inbound refs to this node are still
        # validated below because the row IS declared.
        if getattr(node, "external", False):
            continue
        _add_ref_edge(
            graph,
            owners,
            owner=node.uid_ref,
            ref=node.parent_uid_ref,
            expected_block="nodes",
        )

    role_declared_users: dict[str, set[str]] = {}
    for role in manifest.roles:
        if getattr(role, "external", False):
            continue
        declared_u: set[str] = set()
        for uref in role.user_uid_refs:
            try:
                declared_u.add(_local_uid_ref(uref, owner=role.uid_ref, expected_block="users"))
            except RefError:
                pass
        role_declared_users[role.uid_ref] = declared_u

    team_declared_users: dict[str, set[str]] = {}
    for team in manifest.teams:
        declared_u = set()
        for uref in team.user_uid_refs:
            try:
                declared_u.add(_local_uid_ref(uref, owner=team.uid_ref, expected_block="users"))
            except RefError:
                pass
        team_declared_users[team.uid_ref] = declared_u

    for user in manifest.users:
        _add_ref_edge(
            graph,
            owners,
            owner=user.uid_ref,
            ref=user.node_uid_ref,
            expected_block="nodes",
        )
        _assert_many_refs_exist(
            owners,
            owner=user.uid_ref,
            refs=user.role_uid_refs,
            expected_block="roles",
        )
        for rref in user.role_uid_refs:
            r_slug = _local_uid_ref(rref, owner=user.uid_ref, expected_block="roles")
            if user.uid_ref not in role_declared_users.get(r_slug, set()):
                graph.add_edge(user.uid_ref, r_slug)
        _assert_many_refs_exist(
            owners,
            owner=user.uid_ref,
            refs=user.team_uid_refs,
            expected_block="teams",
        )
        for tref in user.team_uid_refs:
            t_slug = _local_uid_ref(tref, owner=user.uid_ref, expected_block="teams")
            if user.uid_ref not in team_declared_users.get(t_slug, set()):
                graph.add_edge(user.uid_ref, t_slug)

    for role in manifest.roles:
        # External roles are tenant-pre-existing; their node, user, team, and
        # managed-node refs may live outside the manifest's closed world. Apply
        # never mutates the row, so the refs are documentation-only here. Inbound
        # refs (e.g. user.role_uid_refs -> this row) are still validated below
        # because the row IS declared.
        if getattr(role, "external", False):
            continue
        _add_ref_edge(
            graph,
            owners,
            owner=role.uid_ref,
            ref=role.node_uid_ref,
            expected_block="nodes",
        )
        _add_many_ref_edges(
            graph,
            owners,
            owner=role.uid_ref,
            refs=role.user_uid_refs,
            expected_block="users",
        )
        _assert_many_refs_exist(
            owners,
            owner=role.uid_ref,
            refs=role.team_uid_refs,
            expected_block="teams",
        )
        _add_many_ref_edges(
            graph,
            owners,
            owner=role.uid_ref,
            refs=role.managed_node_uid_refs,
            expected_block="nodes",
        )

    for team in manifest.teams:
        _add_ref_edge(
            graph,
            owners,
            owner=team.uid_ref,
            ref=team.node_uid_ref,
            expected_block="nodes",
        )
        _add_many_ref_edges(
            graph,
            owners,
            owner=team.uid_ref,
            refs=team.role_uid_refs,
            expected_block="roles",
        )
        _add_many_ref_edges(
            graph,
            owners,
            owner=team.uid_ref,
            refs=team.user_uid_refs,
            expected_block="users",
        )

    for enforcement in manifest.enforcements:
        _add_ref_edge(
            graph,
            owners,
            owner=enforcement.uid_ref,
            ref=enforcement.role_uid_ref,
            expected_block="roles",
        )

    for alias in manifest.aliases:
        _add_ref_edge(
            graph,
            owners,
            owner=alias.uid_ref,
            ref=alias.user_uid_ref,
            expected_block="users",
        )

    _assert_acyclic(graph)
    return graph


def enterprise_apply_order(manifest: EnterpriseManifestV1) -> list[str]:
    """Return enterprise ``uid_ref`` values in dependency-safe order."""
    return execution_order(build_enterprise_graph(manifest))


def _add_many_ref_edges(
    graph: nx.DiGraph,
    owners: dict[str, str],
    *,
    owner: str,
    refs: Iterable[str],
    expected_block: str,
) -> None:
    for ref in refs:
        _add_ref_edge(
            graph,
            owners,
            owner=owner,
            ref=ref,
            expected_block=expected_block,
        )


def _assert_many_refs_exist(
    owners: dict[str, str],
    *,
    owner: str,
    refs: Iterable[str],
    expected_block: str,
) -> None:
    for ref in refs:
        target = _local_uid_ref(ref, owner=owner, expected_block=expected_block)
        if target not in owners:
            raise RefError(
                reason=f"reference to unknown uid_ref '{target}' from '{owner}'",
                uid_ref=owner,
                next_action="add the target object or fix the uid_ref",
            )
        actual_block = _EXPECTED_BLOCK_BY_KIND.get(owners[target])
        if actual_block != expected_block:
            raise RefError(
                reason=(
                    f"reference {ref!r} from {owner!r} points at {actual_block!r}, "
                    f"expected {expected_block!r}"
                ),
                uid_ref=owner,
                next_action="fix the reference block or target uid_ref",
            )


def _add_ref_edge(
    graph: nx.DiGraph,
    owners: dict[str, str],
    *,
    owner: str,
    ref: str | None,
    expected_block: str,
) -> None:
    if ref is None:
        return
    target = _local_uid_ref(ref, owner=owner, expected_block=expected_block)
    if target not in owners:
        raise RefError(
            reason=f"reference to unknown uid_ref '{target}' from '{owner}'",
            uid_ref=owner,
            next_action="add the target object or fix the uid_ref",
        )
    actual_block = _EXPECTED_BLOCK_BY_KIND.get(owners[target])
    if actual_block != expected_block:
        raise RefError(
            reason=(
                f"reference {ref!r} from {owner!r} points at {actual_block!r}, "
                f"expected {expected_block!r}"
            ),
            uid_ref=owner,
            next_action="fix the reference block or target uid_ref",
        )
    graph.add_edge(owner, target)


def _local_uid_ref(ref: str, *, owner: str, expected_block: str) -> str:
    match = _REF_RE.match(ref)
    if not match:
        raise RefError(
            reason=f"malformed keeper-enterprise reference {ref!r}",
            uid_ref=owner,
            next_action=(
                f"use keeper-enterprise:{expected_block}:<uid_ref> for keeper-enterprise references"
            ),
        )
    block = match.group("block")
    if block != expected_block:
        raise RefError(
            reason=f"reference {ref!r} uses block {block!r}, expected {expected_block!r}",
            uid_ref=owner,
            next_action="fix the reference block",
        )
    return match.group("uid_ref")


def _assert_acyclic(graph: nx.DiGraph) -> None:
    try:
        cycle = nx.find_cycle(graph)
    except nx.NetworkXNoCycle:
        return
    raise RefError(
        reason=f"dependency cycle detected: {cycle}",
        next_action="break the cycle by removing a reference",
    )


__all__ = ["build_enterprise_graph", "enterprise_apply_order"]
