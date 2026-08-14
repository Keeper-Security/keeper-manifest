"""Blast-radius graph helpers for the governance engine.

Thin wrapper around the manifest structure for blast-radius analysis.
No ``compute_blast_radius`` exists in the substrate; this module
implements the analysis inline using ``keeper_manifest.core.diff``
primitives.

Read+propose only.
"""

from __future__ import annotations

from typing import Any


def blast_radius(
    record_uid: str,
    manifest_data: dict[str, Any],
    *,
    live_records: list[dict[str, Any]] | None = None,
    ksm_apps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return the blast-radius graph for a given record uid.

    Reads the manifest and returns the dependency graph showing which
    other records and principals would be affected if this record were
    rotated or revoked.

    Args:
        record_uid: The uid_ref of the record to analyse.
        manifest_data: The loaded manifest dict (output of manifest loader).
        live_records: Optional live inventory rows for Keeper-UID consumer hints.
        ksm_apps: Optional KSM app rows (record membership) for consumer hints.

    Returns:
        dict with keys: record_uid, record, downstream_records,
        principals, edges, mutation, live_consumers, recreate_note.
    """
    records: list[dict[str, Any]] = manifest_data.get("records", [])
    principals: list[dict[str, Any]] = manifest_data.get("principals", [])

    record = next(
        (r for r in records if r.get("uid_ref") == record_uid),
        None,
    )

    # Collect downstream records that reference this record
    downstream: list[dict[str, Any]] = []
    edges: list[dict[str, str]] = []
    for r in records:
        if r.get("uid_ref") == record_uid:
            continue
        deps: list[Any] = r.get("dependencies", []) or []
        for dep in deps:
            dep_ref = dep if isinstance(dep, str) else dep.get("uid_ref", "")
            if dep_ref == record_uid:
                downstream.append(r)
                edges.append(
                    {
                        "source": record_uid,
                        "target": r.get("uid_ref", "<unknown>"),
                        "kind": "dependency",
                    }
                )

    # Collect principals that have grants on this record.
    # Grants live at the top-level "grants:" array in the manifest, not inside
    # each principal dict.  Each grant has: principal_uid_ref, record_uid_ref.
    affected_principals: list[dict[str, Any]] = []
    affected_principal_uid_refs: list[str] = []
    seen_principal_refs: set[str] = set()
    top_level_grants: list[Any] = manifest_data.get("grants", []) or []
    for g in top_level_grants:
        if not isinstance(g, dict):
            continue
        g_rec_ref = g.get("record_uid_ref", "")
        if g_rec_ref == record_uid:
            g_prin_ref = g.get("principal_uid_ref", "")
            if g_prin_ref and g_prin_ref not in seen_principal_refs:
                seen_principal_refs.add(g_prin_ref)
                principal = next(
                    (p for p in principals if p.get("uid_ref") == g_prin_ref),
                    {"uid_ref": g_prin_ref},
                )
                affected_principals.append(principal)
                affected_principal_uid_refs.append(g_prin_ref)
                edges.append(
                    {
                        "source": g_prin_ref,
                        "target": record_uid,
                        "kind": "grant",
                    }
                )

    keeper_uid = ""
    if isinstance(record, dict):
        keeper_uid = str(record.get("keeper_uid") or "")
    live_consumers: dict[str, Any] = {
        "keeper_uid": keeper_uid,
        "share_or_record_refs": [],
        "ksm_apps": [],
        "consumer_count": 0,
    }
    if keeper_uid and (live_records is not None or ksm_apps is not None):
        from keeper_manifest.core.uid_continuity import live_consumers_for_keeper_uid

        live_consumers = live_consumers_for_keeper_uid(
            keeper_uid,
            live_records=live_records,
            ksm_apps=ksm_apps,
        )

    return {
        "record_uid": record_uid,
        "record": record,
        "downstream_records": downstream,
        "principals": affected_principals,
        "affected_principals": affected_principal_uid_refs,
        "edges": edges,
        "mutation": False,
        "live_consumers": live_consumers,
        "recreate_note": (
            "Manifest blast radius keys on uid_ref. Delete + reapply mints a new "
            "Keeper UID; update live_consumers and any external systems that bake "
            "the old Keeper UID."
        ),
    }
