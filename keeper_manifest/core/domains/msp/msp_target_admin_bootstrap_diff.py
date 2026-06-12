"""Desired-vs-live diff for ``msp-target-admin-bootstrap.v1``.

Identity is **email-as-secondary-key**, mirroring the Phase F semantics in
:mod:`keeper_manifest.core.enterprise_diff`: a manifest row matches a live
tenant user when ``manifest.email.strip().casefold() ==
live.email.strip().casefold()``. The match is one-way (we never DELETE
unmanaged tenant users — orphan invites stay in the tenant) and bootstrap-only
(no UPDATE — operator-driven mutations of an existing MC admin go through
``keeper-enterprise.v1``).

Returned change kinds, exhaustively:

* ``CREATE`` — manifest row has no email match in the tenant user list. The
  apply path (G2 Block 6) will call ``CreateEnterpriseUserCommand`` for it.
* ``NOOP``   — manifest row matches exactly one tenant user by email. The
  change carries the live ``keeper_uid`` so operators can correlate; the
  ``stashed_record_uid`` stays ``None`` because only apply can populate it.
* ``CONFLICT`` — manifest email matches *two or more* live users (rare
  tenant anomaly; surfaces as a hard stop for operator review).

UPDATE and DELETE are intentionally never emitted.

Password handling — defence-in-depth notes
==========================================

The temp master password is generated server-side by Commander
(``EnterpriseUsersProvision.authVerifier``) and never round-trips through
this diff engine. :func:`scrub_password_fields` is exposed as a sanity hook
the CLI can apply to every change before JSON serialisation; the function
unconditionally drops ``password`` / ``temp_password`` / ``master_password``
keys from ``before`` / ``after`` payloads. The Pydantic model rejects these
keys at load time (``extra='forbid'``) so the field-removal path should
never fire in practice — :func:`scrub_password_fields` is the "wear two
seat-belts" guard against a future refactor regressing the contract.

See ``examples/05-msp-target-admin-bootstrap/bootstrap.py`` for the design
rationale and enterprise_diff reference path.
"""

from __future__ import annotations

import copy
from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap import (
    MspTargetAdminBootstrapManifestV1,
    MspTargetAdminBootstrapRow,
)

# Resource type slug the CLI plan/apply dispatch and renderers recognise.
RESOURCE_TYPE = "msp_target_admin_bootstrap"

# Defence-in-depth — scrub these keys on every plan/apply JSON serialisation.
# The schema + model both reject them already (additionalProperties: false +
# extra='forbid'), so in normal operation no key here ever surfaces. The
# scrub is the third belt — kept here so a future refactor that loosens
# the schema (e.g. switches the model to ``extra='ignore'``) still cannot
# accidentally leak operator-injected or upstream-injected password fields
# through plan/apply JSON.
_PASSWORD_KEY_FRAGMENTS = ("password",)

__all__ = [
    "RESOURCE_TYPE",
    "compute_msp_target_admin_bootstrap_diff",
    "scrub_password_fields",
    "summarise_changes",
]


def compute_msp_target_admin_bootstrap_diff(
    manifest: MspTargetAdminBootstrapManifestV1,
    live_tenant_users: list[Mapping[str, Any]] | None = None,
    *,
    manifest_name: str | None = None,
) -> list[Change]:
    """Classify each manifest row against the live tenant user list.

    Parameters
    ----------
    manifest:
        Parsed ``msp-target-admin-bootstrap.v1`` envelope.
    live_tenant_users:
        Iterable of dict-like tenant user rows. Each dict is expected to
        carry at least ``email``; ``keeper_uid`` (or ``user_id``) is
        used to populate the NOOP row when matching. The list is the
        ``users[]`` block returned by
        :meth:`keeper_manifest.providers._commander_mixins.pam_core._PamCoreMixin.discover_enterprise_for_target_mc`.
    manifest_name:
        Optional manifest name to thread onto every change row. Used by
        Plan rendering for source attribution; defaults to the family slug.

    Returns
    -------
    list[Change]
        One Change per manifest row, in manifest-declared order. Bootstrap-only:
        only ``CREATE``/``NOOP``/``CONFLICT`` ever appear.
    """
    live_by_email = _index_live_users_by_email(live_tenant_users or [])
    name = manifest_name or "msp-target-admin-bootstrap"
    changes: list[Change] = []

    for row in manifest.admin_bootstraps:
        change = _classify_row(row, live_by_email, manifest_name=name)
        changes.append(change)
    return changes


def summarise_changes(changes: list[Change]) -> dict[str, int]:
    """Return ``{kind: count}`` over CREATE/UPDATE/DELETE/CONFLICT/NOOP.

    UPDATE and DELETE always come back ``0`` for this family — included for
    a uniform CLI summary shape across diff engines.
    """
    counts = {
        "create": 0,
        "update": 0,
        "delete": 0,
        "conflict": 0,
        "noop": 0,
    }
    for change in changes:
        key = change.kind.value
        if key in counts:
            counts[key] += 1
    return counts


def scrub_password_fields(change: Change) -> Change:
    """Return a deep-copied :class:`Change` with any password-like keys removed.

    Defence-in-depth — see module docstring. Idempotent and safe to call on
    every change row before serialising to plan/apply JSON.
    """
    cleaned = copy.deepcopy(change)
    cleaned.before = _scrub_mapping(cleaned.before)
    cleaned.after = _scrub_mapping(cleaned.after)
    return cleaned


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _classify_row(
    row: MspTargetAdminBootstrapRow,
    live_by_email: dict[str, list[Mapping[str, Any]]],
    *,
    manifest_name: str,
) -> Change:
    after = _row_after_payload(row)
    email_key = _email_key(row.email)
    matches = live_by_email.get(email_key, [])

    if len(matches) == 0:
        return Change(
            kind=ChangeKind.CREATE,
            uid_ref=row.uid_ref,
            resource_type=RESOURCE_TYPE,
            title=row.email,
            before={},
            after=after,
            manifest_name=manifest_name,
        )

    if len(matches) > 1:
        return Change(
            kind=ChangeKind.CONFLICT,
            uid_ref=row.uid_ref,
            resource_type=RESOURCE_TYPE,
            title=row.email,
            before={"duplicate_live_keeper_uids": [_live_keeper_uid(m) for m in matches]},
            after=after,
            reason=(
                f"duplicate live tenant users share email {row.email!r}; manifest "
                "row maps to multiple live identities — reconcile before re-running"
            ),
            manifest_name=manifest_name,
        )

    live = matches[0]
    return Change(
        kind=ChangeKind.NOOP,
        uid_ref=row.uid_ref,
        resource_type=RESOURCE_TYPE,
        title=row.email,
        keeper_uid=_live_keeper_uid(live),
        before=_live_before_payload(live),
        after=after,
        reason=(
            f"email match: live tenant already has user {row.email!r} "
            f"(keeper_uid={_live_keeper_uid(live)!r}); bootstrap is a no-op"
        ),
        manifest_name=manifest_name,
    )


def _row_after_payload(row: MspTargetAdminBootstrapRow) -> dict[str, Any]:
    """Project a manifest row to a diff-shaped ``after`` dict.

    ``model_dump`` with ``by_alias=True`` exposes the same field names the
    operator wrote (``email``, ``name``, ``node``, ``folder``, ``verbose``).
    ``stashed_record_uid`` stays ``None`` here — only the apply path
    populates it after a successful provision.
    """
    dumped = row.model_dump(mode="python", by_alias=True, exclude_none=False)
    # Strip private/internal Pydantic markers if any — the model is strict,
    # so this is a no-op today and a guard for future schema extensions.
    return _scrub_mapping(dumped)


def _live_before_payload(live: Mapping[str, Any]) -> dict[str, Any]:
    """Minimal ``before`` payload for diff renderers.

    Includes ``email``, ``keeper_uid``, and ``status`` (active/invited)
    when present; nothing else. The full live row may contain MC-internal
    metadata (node_uid_ref, role memberships, etc.) that is not part of
    the bootstrap contract.
    """
    out: dict[str, Any] = {}
    for key in ("email", "status"):
        if key in live and live[key] is not None:
            out[key] = live[key]
    out["keeper_uid"] = _live_keeper_uid(live)
    return _scrub_mapping(out)


def _index_live_users_by_email(
    rows: list[Mapping[str, Any]],
) -> dict[str, list[Mapping[str, Any]]]:
    """Group live tenant users by case-insensitive email key.

    Returns lists (not single rows) so :func:`_classify_row` can emit a
    CONFLICT when two live users share an email — a tenant data anomaly
    we never want to silently merge over.
    """
    by_email: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        email = row.get("email")
        if not isinstance(email, str):
            continue
        key = _email_key(email)
        if not key:
            continue
        by_email[key].append(row)
    return dict(by_email)


def _email_key(email: str) -> str:
    return email.strip().casefold()


def _live_keeper_uid(live: Mapping[str, Any]) -> str | None:
    """Resolve the live tenant ``keeper_uid`` for a user row.

    ``discover_enterprise_for_target_mc`` returns user rows shaped like
    :func:`keeper_manifest.providers._commander.enterprise._enterprise_manifest_from_commander_rows`
    output: ``keeper_uid`` is the canonical key. Some test fixtures and
    SDK callers may pass ``user_id`` instead (Commander raw shape), so
    fall back to it.
    """
    value = live.get("keeper_uid") or live.get("user_id") or live.get("id")
    return str(value) if value is not None else None


def _scrub_mapping(value: Any) -> Any:
    """Recursively drop password-like keys from a mapping or list of mappings."""
    if isinstance(value, Mapping):
        return {k: _scrub_mapping(v) for k, v in value.items() if not _is_password_key(k)}
    if isinstance(value, list):
        return [_scrub_mapping(item) for item in value]
    return value


def _is_password_key(key: Any) -> bool:
    if not isinstance(key, str):
        return False
    lowered = key.lower()
    return any(fragment in lowered for fragment in _PASSWORD_KEY_FRAGMENTS)
