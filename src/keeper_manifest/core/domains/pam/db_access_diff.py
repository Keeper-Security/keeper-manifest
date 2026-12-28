"""Desired-vs-live diff for ``db-access-policy.v1`` (offline)."""

from __future__ import annotations

from keeper_manifest.core._diff_kernel import (
    CollectionDiffSpec,
    FamilyDiffSpec,
    make_family_diff,
)
from keeper_manifest.core.domains.pam.models_db_access import DbAccessPolicyManifestV1

_SPEC = FamilyDiffSpec(
    live_keys=("rules",),
    live_unsupported_error=(
        "db-access-policy.v1 live readback requires Commander database access-policy "
        "writer/readback APIs - pass live=None"
    ),
    collections=(CollectionDiffSpec(attr="rules", resource_type="db_access_rule"),),
)

compute_db_access_diff = make_family_diff(
    _SPEC,
    DbAccessPolicyManifestV1,
    name="compute_db_access_diff",
    doc="Emit diff rows for every declared database access rule.",
    module=__name__,
)

__all__ = ["compute_db_access_diff"]
