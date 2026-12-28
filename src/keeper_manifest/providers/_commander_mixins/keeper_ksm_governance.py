"""keeper-ksm.v1 governance wrapper (live read + propose).

Typed loaders surface ``target_mc`` on KSM records; provider plan paths wrap
managed-company context consistently. These governance verbs delegate to the
core engine and return proposal-shaped dicts.

Read+propose only - wraps core governance engine, returns Proposal dict.
No mutation of tenant state; does not call any apply path.
"""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.boundaries.identity import select_unique_by_key
from keeper_manifest.providers._commander_mixins._shared import GovernanceProposalsMixin


class KeeperKsmGovernanceMixin(GovernanceProposalsMixin):
    """Live governance verbs for keeper-ksm.v1 (KSM application records).

    Mixin that adds propose_* methods to the KSM provider.  These are
    read+propose only: they delegate to keeper_manifest.governance.proposals
    and return a Proposal dict.  They never call apply or mutate state.

    manifest_data is optional; when None, falls back to self._manifest_data
    (set by the provider at construction), then to an empty dict.
    """

    def propose_rotation(
        self,
        record_uid: str,
        manifest_data: dict[str, Any] | None = None,
        reason: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Propose rotation for a KSM record. Read+propose only.

        Args:
            record_uid: The uid_ref of the KSM record to rotate.
            manifest_data: The loaded manifest dict (optional).
            reason: Human-readable reason for the rotation.

        Returns:
            Proposal dict with 'plan', 'receipt', 'applied'.
            Includes 'target_mc' when the record carries one.
        """
        from keeper_manifest.governance.proposals import propose_rotation

        md: dict[str, Any] = (
            manifest_data
            if manifest_data is not None
            else getattr(self, "_manifest_data", {}) or {}
        )
        proposal = propose_rotation(record_uid, md, reason=reason)
        # Surface target_mc from the manifest record when present.
        records: list[dict[str, Any]] = md.get("records", [])
        rec = (
            select_unique_by_key(
                records,
                lambda r: str(r.get("uid_ref") or ""),
                record_uid,
                entity_label="record",
            )
            or {}
        )
        if rec.get("target_mc") is not None:
            proposal["target_mc"] = rec["target_mc"]
        return proposal
