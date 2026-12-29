"""Tests for MSP idempotency-drift fixes (R2 patches).

Covers three drift sources surfaced by live 2026-05-14 apply against
acme MSP lab tenant (see `demo/msp-lab/design/DESIGN.md ## 3`):

1. file_plan slug-vs-display normalization (Commander returns slug;
   our `_commander_mc_dict_to_sdk_row` was mapping slug -> display name,
   causing diff to see drift on every read-back).
2. Plan-tier auto-bundled addons treated as read-only by default (a blind
   re-apply would otherwise issue destructive `remove_addon`).
3. `mc_enterprise_id` excluded from diff (read-only attribute set at
   create time; absence from manifest must not produce update).
"""

from __future__ import annotations

from keeper_manifest.providers._commander.msp import (
    _msp_file_plan_slug,
    _msp_update_command_kwargs,
)
from keeper_manifest.providers.commander_cli import _commander_mc_dict_to_sdk_row


class TestFilePlanSlugNormalization:
    """`_msp_file_plan_slug` returns canonical schema slug for any input form."""

    def test_slug_input_returns_slug_unchanged(self) -> None:
        assert _msp_file_plan_slug("STORAGE_100GB") == "STORAGE_100GB"
        assert _msp_file_plan_slug("STORAGE_1TB") == "STORAGE_1TB"
        assert _msp_file_plan_slug("STORAGE_10TB") == "STORAGE_10TB"

    def test_display_name_input_returns_slug(self) -> None:
        """Commander sometimes returns the display form; normalize it."""
        assert _msp_file_plan_slug("100GB") == "STORAGE_100GB"
        assert _msp_file_plan_slug("1TB") == "STORAGE_1TB"
        assert _msp_file_plan_slug("10TB") == "STORAGE_10TB"

    def test_id_input_returns_slug(self) -> None:
        """Commander sometimes returns the numeric id; normalize it."""
        assert _msp_file_plan_slug(4) == "STORAGE_100GB"
        assert _msp_file_plan_slug(7) == "STORAGE_1TB"
        assert _msp_file_plan_slug(8) == "STORAGE_10TB"
        assert _msp_file_plan_slug("4") == "STORAGE_100GB"
        assert _msp_file_plan_slug("7") == "STORAGE_1TB"

    def test_none_or_empty_returns_none(self) -> None:
        assert _msp_file_plan_slug(None) is None
        assert _msp_file_plan_slug("") is None

    def test_unknown_value_returns_input_unchanged(self) -> None:
        """Forward-compat: unknown file plan types pass through as-is."""
        assert _msp_file_plan_slug("STORAGE_FUTURE_42PB") == "STORAGE_FUTURE_42PB"


class TestCommanderRowReadBackEmitsSlug:
    """`_commander_mc_dict_to_sdk_row` MUST emit slug form so diff matches manifest."""

    def test_row_with_slug_file_plan_emits_slug(self) -> None:
        row = {
            "mc_enterprise_name": "Acme Corp",
            "mc_enterprise_id": 42,
            "number_of_seats": 5,
            "product_id": 1,
            "file_plan_type": "STORAGE_100GB",
            "add_ons": [],
        }
        out = _commander_mc_dict_to_sdk_row(row)
        assert out["file_plan"] == "STORAGE_100GB", (
            "read-back must emit canonical slug; manifests declare slugs"
        )

    def test_row_with_1TB_file_plan_emits_slug(self) -> None:
        """Live 2026-05-14 MSP tenant returned 1TB for plan-tier-defaulted MCs."""
        row = {
            "mc_enterprise_name": "acme-corp",
            "mc_enterprise_id": 329108,
            "number_of_seats": 25,
            "product_id": 11,
            "file_plan_type": "STORAGE_1TB",
            "add_ons": [],
        }
        out = _commander_mc_dict_to_sdk_row(row)
        assert out["file_plan"] == "STORAGE_1TB"

    def test_row_with_display_file_plan_normalizes_to_slug(self) -> None:
        """Defence-in-depth: even if Commander returns display, we emit slug."""
        row = {
            "mc_enterprise_name": "Display Co",
            "mc_enterprise_id": 1,
            "number_of_seats": 5,
            "product_id": 1,
            "file_plan_type": "1TB",
            "add_ons": [],
        }
        out = _commander_mc_dict_to_sdk_row(row)
        assert out["file_plan"] == "STORAGE_1TB"


class TestAddonsAreAppendOnlyByDefault:
    """Default behaviour: `remove_addon` is NOT issued unless explicitly opted in.

    Rationale: Commander auto-bundles addons per plan tier (e.g.
    enterprise_audit_and_reporting on enterprisePlus). Manifests that don't
    declare these auto-bundled addons should not strip them out of the tenant.
    """

    def _make_change(
        self,
        *,
        before_addons: list[dict],
        after_addons: list[dict],
        allow_addon_removal: bool = False,
    ):
        """Build a UPDATE Change with the given before/after addons."""
        from keeper_manifest.core.diff import Change, ChangeKind

        return Change(
            kind=ChangeKind.UPDATE,
            resource_type="managed_company",
            uid_ref="acme-test",
            title="acme-test",
            keeper_uid="329999",
            before={
                "name": "acme-test",
                "plan": "businessPlus",
                "seats": 10,
                "file_plan": "STORAGE_1TB",
                "addons": before_addons,
                "mc_enterprise_id": 329999,
            },
            after={
                "name": "acme-test",
                "plan": "businessPlus",
                "seats": 10,
                "addons": after_addons,
                "allow_addon_removal": allow_addon_removal,
            },
            reason=None,
        )

    def test_extra_tenant_addon_not_removed_by_default(self) -> None:
        """Tenant has BW + audit_reporting (auto-bundled); manifest only declares BW.

        Expected: NO `remove_addon` in kwargs because allow_addon_removal default is False.
        """
        change = self._make_change(
            before_addons=[
                {"name": "enterprise_audit_and_reporting", "seats": 0},
                {"name": "enterprise_breach_watch", "seats": 0},
            ],
            after_addons=[
                {"name": "enterprise_breach_watch", "seats": 0},
            ],
        )
        kwargs = _msp_update_command_kwargs(change)
        assert "remove_addon" not in kwargs, (
            "default behaviour must NOT remove tenant addons that are absent from manifest"
        )

    def test_extra_tenant_addon_removed_when_opted_in(self) -> None:
        """When manifest sets allow_addon_removal: true, remove_addon is issued."""
        change = self._make_change(
            before_addons=[
                {"name": "enterprise_audit_and_reporting", "seats": 0},
                {"name": "enterprise_breach_watch", "seats": 0},
            ],
            after_addons=[
                {"name": "enterprise_breach_watch", "seats": 0},
            ],
            allow_addon_removal=True,
        )
        kwargs = _msp_update_command_kwargs(change)
        assert kwargs.get("remove_addon") == ["enterprise_audit_and_reporting"]

    def test_new_manifest_addon_still_added_by_default(self) -> None:
        """append-only must NOT block legitimate adds."""
        change = self._make_change(
            before_addons=[
                {"name": "enterprise_breach_watch", "seats": 0},
            ],
            after_addons=[
                {"name": "enterprise_breach_watch", "seats": 0},
                {"name": "secrets_manager", "seats": 0},
            ],
        )
        kwargs = _msp_update_command_kwargs(change)
        assert kwargs.get("add_addon") == ["secrets_manager"]
        assert "remove_addon" not in kwargs

    def test_seat_count_change_still_re_issued_by_default(self) -> None:
        """Increasing seat count on an addon should still trigger add_addon."""
        change = self._make_change(
            before_addons=[
                {"name": "privileged_access_manager", "seats": 5},
            ],
            after_addons=[
                {"name": "privileged_access_manager", "seats": 10},
            ],
        )
        kwargs = _msp_update_command_kwargs(change)
        assert kwargs.get("add_addon") == ["privileged_access_manager:10"]


class TestMcEnterpriseIdReadOnly:
    """`mc_enterprise_id` is set by Commander at create time; absence from manifest
    must not produce drift on subsequent plans."""

    def test_mc_enterprise_id_absence_in_after_is_not_drift(self) -> None:
        """When manifest doesn't declare mc_enterprise_id but tenant has one,
        the update kwargs MUST NOT include any field referencing it (no drift)."""
        from keeper_manifest.core.diff import Change, ChangeKind

        change = Change(
            kind=ChangeKind.UPDATE,
            resource_type="managed_company",
            uid_ref="acme-test",
            title="acme-test",
            keeper_uid="329999",
            before={
                "name": "acme-test",
                "plan": "businessPlus",
                "seats": 10,
                "file_plan": "STORAGE_1TB",
                "addons": [],
                "mc_enterprise_id": 329999,  # set by Commander
            },
            after={
                "name": "acme-test",
                "plan": "businessPlus",
                "seats": 10,
                "file_plan": "STORAGE_1TB",
                "addons": [],
                # no mc_enterprise_id - manifest doesn't declare it
            },
            reason=None,
        )
        kwargs = _msp_update_command_kwargs(change)
        # the `mc` kwarg uses the existing keeper_uid/mc_enterprise_id for targeting,
        # but `kwargs` MUST NOT contain a "mc_enterprise_id" field as something to set
        assert "mc_enterprise_id" not in kwargs


class TestManagedCompanyDocumentationFields:
    """Manifest-only notes/description fields must not cause tenant drift."""

    def test_notes_and_description_validate_without_diffing_live(self) -> None:
        from keeper_manifest.core.diff import ChangeKind
        from keeper_manifest.core.msp_diff import compute_msp_diff
        from keeper_manifest.core.msp_models import load_msp_manifest

        manifest = load_msp_manifest(
            {
                "schema": "msp-environment.v1",
                "name": "msp-demo",
                "managed_companies": [
                    {
                        "name": "Acme Wealth",
                        "notes": "SOC 2 cohort",
                        "description": "RIA customer demo tenant",
                        "plan": "enterprisePlus",
                        "seats": 25,
                        "file_plan": "STORAGE_1TB",
                        "addons": [],
                    }
                ],
            }
        )
        live = [
            {
                "name": "Acme Wealth",
                "plan": "enterprisePlus",
                "seats": 25,
                "file_plan": "STORAGE_1TB",
                "addons": [],
                "manager": "msp-demo",
            }
        ]

        changes = compute_msp_diff(manifest, live)

        assert [change.kind for change in changes] == [ChangeKind.NOOP]


class TestDiffEngineExcludesReadOnly:
    """Round-trip: a plan with `file_plan=STORAGE_1TB` matching read-back tenant
    state should produce zero changes (true idempotency)."""

    def test_round_trip_idempotency(self) -> None:
        """Read a tenant MC row, build a manifest with the same fields, expect noop."""
        tenant_row = {
            "mc_enterprise_name": "acme-corp",
            "mc_enterprise_id": 329108,
            "number_of_seats": 25,
            "product_id": 11,  # enterprisePlus
            "file_plan_type": "STORAGE_1TB",
            "add_ons": [
                {"name": "enterprise_audit_and_reporting", "seats": 0},
                {"name": "enterprise_breach_watch", "seats": 0},
                {"name": "secrets_manager", "seats": 0},
                {"name": "compliance_report", "seats": 0},
            ],
        }
        row = _commander_mc_dict_to_sdk_row(tenant_row)

        # if manifest declares the same set verbatim, diff should produce no update kwargs
        from keeper_manifest.core.diff import Change, ChangeKind

        change = Change(
            kind=ChangeKind.UPDATE,
            resource_type="managed_company",
            uid_ref="acme-corp",
            title="acme-corp",
            keeper_uid="329108",
            before=row,
            after={
                "name": row["name"],
                "plan": row["plan"],
                "seats": row["seats"],
                "file_plan": row["file_plan"],
                "addons": row["addons"],
            },
            reason=None,
        )
        kwargs = _msp_update_command_kwargs(change)
        # mc kwarg is always present (it identifies the target);
        # but no add_addon / remove_addon / file_plan-set should fire
        assert "add_addon" not in kwargs
        assert "remove_addon" not in kwargs
