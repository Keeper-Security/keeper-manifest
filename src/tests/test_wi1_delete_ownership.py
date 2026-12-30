"""Regression tests for WI-1 (Python): ownership-verified ChangeKind.DELETE."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from click.testing import CliRunner

from keeper_manifest.cli import main as cli
from keeper_manifest.core.automator_diff import compute_automator_diff
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.domains.automation.models_automator import AutomatorManifestV1
from keeper_manifest.core.domains.enterprise.models_enterprise import load_enterprise_manifest
from keeper_manifest.core.domains.enterprise.models_enterprise_api_key import (
    EnterpriseApiKeyManifestV1,
)
from keeper_manifest.core.domains.integrations.models_integrations_events import (
    load_events_manifest,
)
from keeper_manifest.core.domains.integrations.models_integrations_identity import (
    load_identity_manifest,
)
from keeper_manifest.core.domains.integrations.models_siem import load_siem_manifest
from keeper_manifest.core.domains.ksm.models_ksm import load_ksm_manifest
from keeper_manifest.core.domains.pam.models_epm import (
    load_epm_manifest,
    load_epm_policy_manifest,
)
from keeper_manifest.core.domains.pam.models_pam_extended import load_pam_extended_manifest
from keeper_manifest.core.enterprise_api_key_diff import compute_enterprise_api_key_diff
from keeper_manifest.core.enterprise_diff import compute_enterprise_diff
from keeper_manifest.core.epm_diff import compute_epm_diff, compute_epm_policy_diff
from keeper_manifest.core.errors import OwnershipError
from keeper_manifest.core.integrations_events_diff import compute_events_diff
from keeper_manifest.core.integrations_identity_diff import compute_identity_diff
from keeper_manifest.core.interfaces import LiveRecord
from keeper_manifest.core.ksm_diff import compute_ksm_diff
from keeper_manifest.core.metadata import (
    MANAGER_NAME,
    MARKER_FIELD_LABEL,
    MARKER_VERSION,
    encode_marker,
)
from keeper_manifest.core.models_keeper_manifest_spec import (
    compute_keeper_manifest_spec_diff,
    load_keeper_manifest_spec,
)
from keeper_manifest.core.models_policy import compute_policy_diff, load_policy_manifest
from keeper_manifest.core.msp_diff import compute_msp_diff
from keeper_manifest.core.msp_models import load_msp_manifest
from keeper_manifest.core.pam_extended_diff import compute_pam_extended_diff
from keeper_manifest.core.planner import build_plan
from keeper_manifest.core.sharing_diff import compute_sharing_diff
from keeper_manifest.core.sharing_models import load_sharing_manifest
from keeper_manifest.core.siem_diff import compute_siem_diff
from keeper_manifest.core.vault_diff import compute_vault_diff
from keeper_manifest.core.vault_models import load_vault_manifest
from keeper_manifest.providers._commander_handlers.ksm import KsmHandler
from keeper_manifest.providers.mock_ksm import KsmMockProvider

ALL_CASES: tuple[tuple[str, str], ...] = (
    ("keeper-ksm.v1", "default"),
    ("keeper-vault.v1", "records"),
    ("keeper-vault.v1", "record_types"),
    ("keeper-vault.v1", "attachments"),
    ("keeper-vault.v1", "keeper_fill"),
    ("keeper-manifest-spec.v1", "default"),
    ("keeper-vault-sharing.v1", "default"),
    ("keeper-enterprise.v1", "default"),
    ("keeper-enterprise-api-key.v1", "default"),
    ("keeper-epm.v1", "default"),
    ("epm-policy.v1", "default"),
    ("keeper-pam-extended.v1", "default"),
    ("keeper-siem.v1", "default"),
    ("keeper-automator.v1", "default"),
    ("keeper-integrations-events.v1", "default"),
    ("keeper-integrations-identity.v1", "default"),
    ("keeper-policy.v1", "default"),
    ("msp-environment.v1", "default"),
)

NON_OWNED_STATES: tuple[str, ...] = (
    "unmarked",
    "foreign_manifest",
    "foreign_manager",
    "blank_manifest",
    "case_mismatched_manifest",
)


def _build_marker(
    state: str,
    uid_ref: str,
    manifest_name: str,
    resource_type: str,
) -> dict[str, Any] | None:
    if state == "unmarked":
        return None
    if state == "foreign_manifest":
        return encode_marker(
            uid_ref=uid_ref,
            manifest="foreign-manifest",
            resource_type=resource_type,
        )
    if state == "foreign_manager":
        return {
            "manager": "other-declarative-tool",
            "version": MARKER_VERSION,
            "uid_ref": uid_ref,
            "manifest": manifest_name,
            "resource_type": resource_type,
        }
    if state == "blank_manifest":
        mk = encode_marker(uid_ref=uid_ref, manifest=manifest_name, resource_type=resource_type)
        mk["manifest"] = ""
        return mk
    if state == "case_mismatched_manifest":
        return encode_marker(
            uid_ref=uid_ref,
            manifest=manifest_name.upper(),
            resource_type=resource_type,
        )
    if state == "matching":
        return encode_marker(uid_ref=uid_ref, manifest=manifest_name, resource_type=resource_type)
    raise ValueError(f"unknown state: {state!r}")


def _run_family_case(family: str, subkind: str, state: str) -> list[Change]:
    if family == "keeper-ksm.v1":
        mname = "target-ksm"
        mf = load_ksm_manifest(
            yaml.safe_load(
                "schema: keeper-ksm.v1\napps:\n  - uid_ref: app_keep\n    name: Keep App\n"
            )
        )
        mk = _build_marker(state, "app_orphan", mname, "ksm_app")
        orphan: dict[str, Any] = {
            "uid_ref": "app_orphan",
            "name": "Orphan App",
            "keeper_uid": "KSM_ORPH",
        }
        if mk is not None:
            orphan["marker"] = mk
        live = {
            "apps": [
                {"uid_ref": "app_keep", "name": "Keep App", "keeper_uid": "KSM_KEEP"},
                orphan,
            ]
        }
        return compute_ksm_diff(mf, live, manifest_name=mname, allow_delete=True)

    if family == "keeper-vault.v1":
        mname = "target-vault"
        mf_v = load_vault_manifest(
            yaml.safe_load(
                "schema: keeper-vault.v1\nrecords:\n"
                "  - uid_ref: rec_keep\n    type: login\n    title: Keep Login\n"
            )
        )
        keep_lr = LiveRecord(
            keeper_uid="UID_KEEP",
            title="Keep Login",
            resource_type="login",
            payload={"fields": [], "custom": []},
            marker=encode_marker(uid_ref="rec_keep", manifest=mname, resource_type="login"),
        )
        if subkind == "records":
            mk = _build_marker(state, "rec_orphan", mname, "login")
            orph_lr = LiveRecord(
                keeper_uid="UID_ORPHAN",
                title="Orphan Login",
                resource_type="login",
                payload={"fields": [], "custom": []},
                marker=mk,
            )
            return compute_vault_diff(
                mf_v, [keep_lr, orph_lr], manifest_name=mname, allow_delete=True
            )
        if subkind == "record_types":
            mk = _build_marker(state, "rt_orphan", mname, "record_type")
            rt_row: dict[str, Any] = {
                "record_type_id": 102,
                "uid_ref": "rt_orphan",
                "content": {"$id": "customOrphanType", "fields": [{"$ref": "login"}]},
            }
            if mk is not None:
                rt_row["marker"] = mk
            return compute_vault_diff(
                mf_v,
                [keep_lr],
                manifest_name=mname,
                allow_delete=True,
                live_record_type_defs=[rt_row],
            )
        if subkind == "attachments":
            mk = _build_marker(state, "att_orphan", mname, "vault_attachment")
            att_row: dict[str, Any] = {
                "file_uid": "F_ORPHAN",
                "uid_ref": "att_orphan",
                "record_uid_ref": "rec_keep",
                "source_path": "files/old.pem",
                "name": "old.pem",
            }
            if mk is not None:
                att_row["marker"] = mk
            return compute_vault_diff(
                mf_v,
                [keep_lr],
                manifest_name=mname,
                allow_delete=True,
                live_attachments=[att_row],
            )
        mk = _build_marker(state, "keeper_fill", mname, "keeper_fill")
        kf_live: dict[str, Any] = {
            "uid": "KF_UID_1",
            "settings": [{"record_uid_ref": "rec_keep", "auto_fill": "on"}],
        }
        if mk is not None:
            kf_live["marker"] = mk
        return compute_vault_diff(
            mf_v,
            [keep_lr],
            manifest_name=mname,
            allow_delete=True,
            live_keeper_fill=kf_live,
        )

    return _run_remaining_family_case(family, state)


def _run_remaining_family_case(family: str, state: str) -> list[Change]:
    if family == "keeper-manifest-spec.v1":
        mname = "target-spec"
        mf_s = load_keeper_manifest_spec(
            yaml.safe_load(
                "schema: keeper-manifest-spec.v1\nname: target-spec\nspecs:\n"
                "  - uid_ref: spec_keep\n    title: Keep Spec\n"
                '    manifest_yaml: "schema: keeper-vault.v1\\nrecords: []\\n"\n'
            )
        )
        mk = _build_marker(state, "spec_orphan", mname, "keeper_manifest_spec")
        orph: dict[str, Any] = {
            "uid_ref": "spec_orphan",
            "title": "Orphan Spec",
            "record_type": "generalNote",
            "manifest_yaml": "schema: keeper-vault.v1\nrecords: []\n",
            "keeper_uid": "SPEC_ORPHAN",
        }
        if mk is not None:
            orph["marker"] = mk
        live_s = {
            "specs": [
                {
                    "uid_ref": "spec_keep",
                    "title": "Keep Spec",
                    "record_type": "generalNote",
                    "manifest_yaml": "schema: keeper-vault.v1\nrecords: []\n",
                    "keeper_uid": "SPEC_KEEP",
                    "marker": encode_marker(
                        uid_ref="spec_keep",
                        manifest=mname,
                        resource_type="keeper_manifest_spec",
                    ),
                },
                orph,
            ]
        }
        return compute_keeper_manifest_spec_diff(
            mf_s, live_s, manifest_name=mname, allow_delete=True
        )

    if family == "keeper-vault-sharing.v1":
        from keeper_manifest.providers._commander_handlers.sharing import SharingHandler
        from tests.sharing_native_fixtures import add_owned_folder, native_params

        mname = "target-sharing"
        mf_sh = load_sharing_manifest(
            yaml.safe_load(
                "schema: keeper-vault-sharing.v1\nfolders:\n"
                "  - uid_ref: folder_keep\n    path: /KeepFolder\n"
            )
        )
        mk = _build_marker(state, "folder_orphan", mname, "sharing_folder")
        orph_sh: dict[str, Any] = {
            "folder_uid": "FLD_ORPH",
            "uid_ref": "folder_orphan",
            "path": "/OrphanFolder",
        }
        if mk is not None:
            orph_sh["marker"] = mk
        live_f = [
            {
                "folder_uid": "FLD_KEEP",
                "uid_ref": "folder_keep",
                "path": "/KeepFolder",
                "marker": encode_marker(
                    uid_ref="folder_keep", manifest=mname, resource_type="sharing_folder"
                ),
            },
            orph_sh,
        ]
        # Simulate native personal ancestry, independently of each marker.
        # No classic shared-folder ownership is inferred by this fixture.
        params = native_params()
        for row in live_f:
            uid = str(row["folder_uid"])
            add_owned_folder(params, uid, row["path"])
            row["payload"] = {
                "_native_owner_verified": SharingHandler._sharing_native_folder_owned(
                    params, uid, "sharing_folder", {}
                )
            }
        return compute_sharing_diff(mf_sh, live_f, manifest_name=mname, allow_delete=True)

    if family == "keeper-enterprise.v1":
        mname = "target-enterprise"
        mf_ent = load_enterprise_manifest(
            yaml.safe_load(
                "schema: keeper-enterprise.v1\nnodes:\n  - uid_ref: root_node\n    name: Root\n"
            )
        )
        mk = _build_marker(state, "orphan_node", mname, "enterprise_node")
        orph_ent: dict[str, Any] = {
            "uid_ref": "orphan_node",
            "name": "Orphan Dept",
            "keeper_uid": "1001",
        }
        live_ent: dict[str, Any] = {
            "nodes": [{"uid_ref": "root_node", "name": "Root", "keeper_uid": "1000"}, orph_ent]
        }
        if mk is not None:
            orph_ent["marker"] = mk
            live_ent["_markers"] = {"nodes:orphan_node": mk}
        return compute_enterprise_diff(mf_ent, live_ent, manifest_name=mname, allow_delete=True)

    if family == "keeper-enterprise-api-key.v1":
        mname = "target-apikey"
        mf_ak = EnterpriseApiKeyManifestV1.model_validate(
            yaml.safe_load(
                "schema: keeper-enterprise-api-key.v1\napi_keys:\n"
                "  - uid_ref: key_keep\n    name: Keep SIEM Key\n"
                "    roles:\n      - name: SIEM\n        action: read\n"
            )
        )
        mk = _build_marker(state, "key_orphan", mname, "enterprise_api_key")
        orph_ak: dict[str, Any] = {
            "uid_ref": "key_orphan",
            "name": "Orphan Key",
            "token_id": "11",
            "roles": [{"name": "SIEM", "action": "read"}],
            "expires": "never",
        }
        if mk is not None:
            orph_ak["marker"] = mk
        live_ak = {
            "api_keys": [
                {
                    "uid_ref": "key_keep",
                    "name": "Keep SIEM Key",
                    "token_id": "10",
                    "roles": [{"name": "SIEM", "action": "read"}],
                    "expires": "never",
                },
                orph_ak,
            ]
        }
        return compute_enterprise_api_key_diff(
            mf_ak, live_ak, manifest_name=mname, allow_delete=True
        )

    if family == "keeper-epm.v1":
        mname = "keeper-epm.v1"
        mf_epm = load_epm_manifest(
            yaml.safe_load(
                "schema: keeper-epm.v1\nwatchlists:\n"
                "  - uid_ref: wl_keep\n    name: Keep Watchlist\n"
                "    policy_type: allowlist\n    entries:\n      - /usr/bin/true\n"
            )
        )
        mk = _build_marker(state, "wl_orphan", mname, "epm_watchlist")
        orph_epm: dict[str, Any] = {
            "uid_ref": "wl_orphan",
            "name": "Orphan Watchlist",
            "policy_type": "blocklist",
            "entries": ["/usr/bin/nc"],
            "keeper_uid": "EPM_WL_ORPHAN",
        }
        if mk is not None:
            orph_epm["marker"] = mk
        live_epm = {
            "watchlists": [
                {
                    "uid_ref": "wl_keep",
                    "name": "Keep Watchlist",
                    "policy_type": "allowlist",
                    "entries": ["/usr/bin/true"],
                },
                orph_epm,
            ]
        }
        return compute_epm_diff(mf_epm, live_epm, manifest_name=mname, allow_delete=True)

    if family == "epm-policy.v1":
        mname = "target-epm-pol"
        mf_ep = load_epm_policy_manifest(
            yaml.safe_load(
                "schema: epm-policy.v1\nname: target-epm-pol\npolicies:\n"
                "  - uid_ref: pol_keep\n    name: Keep Sudo Policy\n"
                "    policy_type: elevation\n    control:\n      - audit\n"
            )
        )
        mk = _build_marker(state, "pol_orphan", mname, "epm_policy_rule")
        orph_ep: dict[str, Any] = {
            "name": "Orphan Policy",
            "policy_type": "elevation",
            "control": ["deny"],
        }
        if mk is not None:
            orph_ep["marker"] = mk
        live_ep = {
            "Keep Sudo Policy": {"policy_type": "elevation", "control": ["audit"]},
            "pol_orphan": orph_ep,
        }
        return compute_epm_policy_diff(mf_ep, live_ep, manifest_name=mname, allow_delete=True)

    return _run_tail_family_case(family, state)


def _run_tail_family_case(family: str, state: str) -> list[Change]:
    if family == "keeper-pam-extended.v1":
        mname = "keeper-pam-extended.v1"
        mf_pe = load_pam_extended_manifest(
            yaml.safe_load(
                "schema: keeper-pam-extended.v1\nrotation_schedules:\n"
                '  - uid_ref: sched_keep\n    name: Keep Schedule\n    cron_expr: "0 0 * * *"\n'
            )
        )
        mk = _build_marker(state, "sched_orphan", mname, "pam_rotation_schedule")
        orph_pe: dict[str, Any] = {
            "uid_ref": "sched_orphan",
            "name": "Orphan Schedule",
            "cron_expr": "0 12 * * *",
            "keeper_uid": "SCHED_2",
        }
        if mk is not None:
            orph_pe["marker"] = mk
        live_pe = {
            "rotation_schedules": [
                {"uid_ref": "sched_keep", "name": "Keep Schedule", "cron_expr": "0 0 * * *"},
                orph_pe,
            ]
        }
        return compute_pam_extended_diff(mf_pe, live_pe, manifest_name=mname, allow_delete=True)

    if family == "keeper-siem.v1":
        mname = "target-siem"
        mf_siem = load_siem_manifest(
            yaml.safe_load(
                "schema: keeper-siem.v1\nname: target-siem\nsinks:\n"
                "  - uid_ref: sink_keep\n    name: Keep Sink\n"
                "    native_alert_id: 41\n"
                "    type: webhook\n    endpoint: https://siem.example.com/events\n"
            )
        )
        mk = _build_marker(state, "sink_orphan", mname, "siem_sink")
        orph_siem: dict[str, Any] = {
            "uid_ref": "sink_orphan",
            "name": "Orphan Sink",
            "type": "webhook",
            "endpoint": "https://old-siem.example.com/events",
            "keeper_uid": "42",
        }
        if mk is not None:
            orph_siem["marker"] = mk
        live_siem = {
            "sinks": [
                {
                    "uid_ref": "sink_keep",
                    "keeper_uid": "41",
                    "name": "Keep Sink",
                    "type": "webhook",
                    "endpoint": "https://siem.example.com/events",
                },
                orph_siem,
            ]
        }
        return compute_siem_diff(mf_siem, live_siem, manifest_name=mname, allow_delete=True)

    if family == "keeper-automator.v1":
        mname = "target-automator"
        mf_auto = AutomatorManifestV1.model_validate(
            yaml.safe_load(
                "schema: keeper-automator.v1\nautomators:\n"
                "  - uid_ref: auto_keep\n    automator_id: 1\n    name: Keep Automator\n"
                "    node_id: 100\n    url: https://automator.example.com/scim\n"
                "    skills:\n      - team\n"
            )
        )
        mk = _build_marker(state, "auto_orphan", mname, "automator")
        orph_auto: dict[str, Any] = {
            "uid_ref": "auto_orphan",
            "name": "Orphan Automator",
            "node_id": 200,
            "url": "https://old-auto.example.com/scim",
            "enabled": True,
            "skills": ["device"],
            "automator_id": "2",
        }
        if mk is not None:
            orph_auto["marker"] = mk
        live_auto = {
            "automators": [
                {
                    "uid_ref": "auto_keep",
                    "name": "Keep Automator",
                    "node_id": 100,
                    "url": "https://automator.example.com/scim",
                    "enabled": True,
                    "skills": ["team"],
                    "automator_id": "1",
                },
                orph_auto,
            ]
        }
        return compute_automator_diff(mf_auto, live_auto, manifest_name=mname, allow_delete=True)

    if family == "keeper-integrations-events.v1":
        mname = "target-events"
        mf_ev = load_events_manifest(
            yaml.safe_load(
                "schema: keeper-integrations-events.v1\nname: target-events\nevent_routes:\n"
                "  - uid_ref: route_keep\n    name: Keep Route\n"
                "    event_types:\n      - login\n    webhook_url: https://events.example.com/hook\n"
            )
        )
        mk = _build_marker(state, "route_orphan", mname, "events_event_route")
        orph_ev: dict[str, Any] = {
            "uid_ref": "route_orphan",
            "name": "Orphan Route",
            "event_types": ["share"],
            "webhook_url": "https://old-events.example.com/hook",
            "alert_id": "AL_2",
        }
        if mk is not None:
            orph_ev["marker"] = mk
        live_ev = {
            "event_routes": [
                {
                    "uid_ref": "route_keep",
                    "name": "Keep Route",
                    "event_types": ["login"],
                    "webhook_url": "https://events.example.com/hook",
                },
                orph_ev,
            ]
        }
        return compute_events_diff(mf_ev, live_ev, manifest_name=mname, allow_delete=True)

    if family == "keeper-integrations-identity.v1":
        mname = "keeper-integrations-identity.v1"
        mf_id = load_identity_manifest(
            yaml.safe_load(
                "schema: keeper-integrations-identity.v1\ndomains:\n"
                "  - name: keep.example.com\n    verified: true\n"
            )
        )
        mk = _build_marker(state, "orphan.example.com", mname, "identity_domain")
        orph_id: dict[str, Any] = {
            "name": "orphan.example.com",
            "verified": True,
            "primary": False,
            "aliases": [],
            "id": "DOM_2",
        }
        if mk is not None:
            orph_id["marker"] = mk
        live_id = {
            "domains": [
                {"name": "keep.example.com", "verified": True, "primary": False, "aliases": []},
                orph_id,
            ]
        }
        return compute_identity_diff(mf_id, live_id, manifest_name=mname, allow_delete=True)

    if family == "keeper-policy.v1":
        mname = "target-policy"
        mf_pol = load_policy_manifest(
            yaml.safe_load(
                "schema: keeper-policy.v1\nname: target-policy\npassword_policies:\n"
                "  - uid_ref: pw_keep\n    name: Keep Password Policy\n"
                "    role_uid_ref: keeper-enterprise:roles:admin_role\n    min_length: 16\n"
            )
        )
        mk = _build_marker(state, "pw_orphan", mname, "password_policy")
        orph_pol: dict[str, Any] = {
            "uid_ref": "pw_orphan",
            "name": "Orphan Password Policy",
            "role_uid_ref": "keeper-enterprise:roles:legacy_role",
            "policy_type": "password-policy",
            "min_length": 12,
            "keeper_uid": "ROLE_2",
        }
        if mk is not None:
            orph_pol["marker"] = mk
        live_pol = {
            "password_policies": [
                {
                    "uid_ref": "pw_keep",
                    "name": "Keep Password Policy",
                    "role_uid_ref": "keeper-enterprise:roles:admin_role",
                    "policy_type": "password-policy",
                    "min_length": 16,
                    "keeper_uid": "ROLE_1",
                },
                orph_pol,
            ]
        }
        return compute_policy_diff(mf_pol, live_pol, manifest_name=mname, allow_delete=True)

    if family == "msp-environment.v1":
        mname = "target-msp"
        mf_msp = load_msp_manifest(
            yaml.safe_load(
                "schema: msp-environment.v1\nname: target-msp\nmanaged_companies:\n"
                "  - name: Keep Client MC\n    plan: enterprise\n    seats: 10\n"
            )
        )
        mk = _build_marker(state, "Orphan Client MC", mname, "managed_company")
        orph_msp: dict[str, Any] = {
            "name": "Orphan Client MC",
            "mc_enterprise_id": 9901,
            "plan": "enterprise",
            "seats": 25,
        }
        if mk is not None:
            orph_msp["marker"] = mk
            orph_msp["manager"] = mk["manager"] if state == "foreign_manager" else mk["manifest"]
        live_msp = [
            {
                "name": "Keep Client MC",
                "mc_enterprise_id": 9900,
                "plan": "enterprise",
                "seats": 10,
                "manager": mname,
            },
            orph_msp,
        ]
        return compute_msp_diff(mf_msp, live_msp, allow_delete=True)

    raise ValueError(f"unsupported family: {family!r}")


@pytest.mark.parametrize(("family", "subkind"), ALL_CASES)
@pytest.mark.parametrize("state", NON_OWNED_STATES)
def test_wi1_non_owned_orphan_never_deletes(family: str, subkind: str, state: str) -> None:
    changes = _run_family_case(family, subkind, state)
    deletes = [c for c in changes if c.kind is ChangeKind.DELETE]
    assert deletes == [], f"{family}/{subkind}/{state} emitted unexpected DELETE: {deletes}"

    silent_vault_subkinds = {"records", "record_types", "attachments"}
    if not (family == "keeper-vault.v1" and subkind in silent_vault_subkinds):
        skips = [c for c in changes if c.kind is ChangeKind.SKIP]
        assert len(skips) >= 1, f"{family}/{subkind}/{state} expected SKIP, got {changes}"
        assert any(
            "unmanaged" in (c.reason or "").lower()
            or "no keeper-manifest ownership marker" in (c.reason or "").lower()
            for c in skips
        ), f"{family}/{subkind}/{state} skip reasons lacked unmanaged marker explanation: {skips}"


@pytest.mark.parametrize(("family", "subkind"), ALL_CASES)
def test_wi1_matching_marker_orphan_deletes(family: str, subkind: str) -> None:
    changes = _run_family_case(family, subkind, "matching")
    deletes = [c for c in changes if c.kind is ChangeKind.DELETE]
    if family == "keeper-siem.v1":
        # A snapshot marker cannot stand in for a native durable owner marker.
        assert deletes == []
        assert any(
            c.kind is ChangeKind.SKIP and "no durable ownership marker" in (c.reason or "")
            for c in changes
        )
        return
    assert len(deletes) == 1, (
        f"{family}/{subkind} expected 1 DELETE on matching marker, got {changes}"
    )


def test_wi1_unsupported_future_marker_version_fails_closed() -> None:
    future_marker = {
        "manager": MANAGER_NAME,
        "version": "99",
        "uid_ref": "app_orphan",
        "manifest": "m1",
        "resource_type": "ksm_app",
    }
    mf_ksm = load_ksm_manifest(
        yaml.safe_load("schema: keeper-ksm.v1\napps:\n  - uid_ref: app_keep\n    name: Keep\n")
    )
    with pytest.raises(OwnershipError):
        compute_ksm_diff(
            mf_ksm,
            {
                "apps": [
                    {
                        "uid_ref": "app_orphan",
                        "name": "Orphan",
                        "keeper_uid": "U1",
                        "marker": future_marker,
                    }
                ]
            },
            manifest_name="m1",
            allow_delete=True,
        )

    mf_spec = load_keeper_manifest_spec(
        yaml.safe_load(
            "schema: keeper-manifest-spec.v1\nname: m1\nspecs:\n"
            "  - uid_ref: s1\n    title: S1\n    manifest_yaml: 'schema: keeper-vault.v1\\nrecords: []\\n'\n"
        )
    )
    spec_future = dict(future_marker, uid_ref="s_orphan", resource_type="keeper_manifest_spec")
    with pytest.raises(OwnershipError):
        compute_keeper_manifest_spec_diff(
            mf_spec,
            {
                "specs": [
                    {
                        "uid_ref": "s_orphan",
                        "title": "Orphan",
                        "manifest_yaml": "schema: keeper-vault.v1\nrecords: []\n",
                        "keeper_uid": "SPEC_U1",
                        "marker": spec_future,
                    }
                ]
            },
            manifest_name="m1",
            allow_delete=True,
        )


def test_wi1_ksm_mock_and_commander_discovery_propagate_markers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    full_mf = load_ksm_manifest(
        yaml.safe_load(
            "schema: keeper-ksm.v1\napps:\n"
            "  - uid_ref: a1\n    name: App One\n"
            "  - uid_ref: a2\n    name: App Two\n"
        )
    )
    prov = KsmMockProvider(manifest_name="m1")
    initial_plan = build_plan(
        "m1",
        compute_ksm_diff(full_mf, prov.discover_ksm_state(), manifest_name="m1"),
        ["a1", "a2"],
    )
    prov.apply_ksm_plan(initial_plan, manifest=full_mf)
    live = prov.discover_ksm_state()
    assert len(live["apps"]) == 2
    assert all(row.get("marker", {}).get("manifest") == "m1" for row in live["apps"])

    # Re-plan against identical manifest must stay NOOP (marker stripped from payload delta)
    noop_changes = compute_ksm_diff(full_mf, live, manifest_name="m1", allow_delete=True)
    assert [c.kind for c in noop_changes] == [ChangeKind.NOOP, ChangeKind.NOOP]

    slim_mf = load_ksm_manifest(
        yaml.safe_load("schema: keeper-ksm.v1\napps:\n  - uid_ref: a1\n    name: App One\n")
    )
    same_mf_changes = compute_ksm_diff(slim_mf, live, manifest_name="m1", allow_delete=True)
    assert sum(1 for c in same_mf_changes if c.kind is ChangeKind.DELETE) == 1

    foreign_mf_changes = compute_ksm_diff(slim_mf, live, manifest_name="m2", allow_delete=True)
    assert sum(1 for c in foreign_mf_changes if c.kind is ChangeKind.DELETE) == 0
    skips = [c for c in foreign_mf_changes if c.kind is ChangeKind.SKIP]
    assert len(skips) == 1
    assert "unmanaged" in (skips[0].reason or "").lower()

    # Live KsmHandler.discover_ksm_state attaches marker only when present
    mk_a1 = encode_marker(uid_ref="a1", manifest="m1", resource_type="ksm_app")
    handler = KsmHandler.__new__(KsmHandler)
    handler._get_manifest_source = lambda: {}
    handler._get_manifest_name = lambda: "m1"
    handler._get_keeper_params = lambda: SimpleNamespace(
        record_owner_cache={
            "UID_A1": SimpleNamespace(owner=True),
            "UID_UNMARKED": SimpleNamespace(owner=True),
        },
        record_cache={},
    )
    handler._vault_record_ref_for_uid = lambda uid: f"keeper-vault:records:{uid}"
    handler._app_rows = lambda: [
        {"app_uid": "UID_A1", "app_title": "App One"},
        {"app_uid": "UID_UNMARKED", "app_title": "Legacy App"},
    ]
    handler._app_share_rows = lambda *_a, **_k: []

    def _fake_marker(uid: str) -> dict[str, Any] | None:
        return dict(mk_a1) if uid == "UID_A1" else None

    def _fake_detail(uid: str) -> dict[str, Any]:
        if uid != "UID_A1":
            return {}
        return {
            "app_uid": uid,
            "client_devices": [
                {
                    "device_name": "cli-1",
                    "short_id": "CID_1",
                    "client_id": "CLIENT_1",
                    "ip_lock_enabled": False,
                }
            ],
            "shares": [{"share_type": "SHARE_TYPE_RECORD", "uid": f"SH_{uid}", "editable": False}],
        }

    def _fake_client_list(**_k: Any) -> list[dict[str, Any]]:
        return []

    monkeypatch.setattr(handler, "ksm_app_marker", _fake_marker)
    monkeypatch.setattr(handler, "ksm_app_detail", _fake_detail)
    monkeypatch.setattr(handler, "_ksm_client_rows_from_client_list", _fake_client_list)
    discovered = handler.discover_ksm_state()
    by_uid = {row["keeper_uid"]: row for row in discovered["apps"]}
    assert by_uid["UID_A1"]["marker"]["manifest"] == "m1"
    assert "marker" not in by_uid["UID_UNMARKED"]
    assert discovered["record_shares"][0]["marker"]["manifest"] == "m1"
    assert discovered["clients"][0]["marker"]["manifest"] == "m1"


def test_wi1_cli_manifest_spec_matching_deletes_and_foreign_desired_ref_is_refused(
    tmp_path: Path,
) -> None:
    target_yaml = (
        "schema: keeper-manifest-spec.v1\n"
        "name: target-spec\n"
        "specs:\n"
        "  - uid_ref: spec_keep\n"
        "    title: Keep Spec\n"
        '    manifest_yaml: "schema: keeper-vault.v1\\nrecords: []\\n"\n'
    )
    seed_matching = (
        "schema: keeper-manifest-spec.v1\n"
        "name: target-spec\n"
        "specs:\n"
        "  - uid_ref: spec_keep\n"
        "    title: Keep Spec\n"
        '    manifest_yaml: "schema: keeper-vault.v1\\nrecords: []\\n"\n'
        "  - uid_ref: spec_orphan\n"
        "    title: Orphan Spec\n"
        '    manifest_yaml: "schema: keeper-vault.v1\\nrecords: []\\n"\n'
    )
    seed_foreign = seed_matching.replace("name: target-spec", "name: foreign-spec")

    target_file = tmp_path / "target.yaml"
    seed_match_file = tmp_path / "seed_match.yaml"
    seed_foreign_file = tmp_path / "seed_foreign.yaml"
    target_file.write_text(target_yaml, encoding="utf-8")
    seed_match_file.write_text(seed_matching, encoding="utf-8")
    seed_foreign_file.write_text(seed_foreign, encoding="utf-8")

    runner = CliRunner()
    res_match = runner.invoke(
        cli,
        [
            "plan",
            str(target_file),
            "--provider",
            "mock",
            "--state-from",
            str(seed_match_file),
            "--allow-delete",
            "--json",
        ],
    )
    assert res_match.exit_code == 2, res_match.output
    doc_match = json.loads(res_match.stdout)
    assert doc_match["summary"]["delete"] == 1

    res_foreign = runner.invoke(
        cli,
        [
            "plan",
            str(target_file),
            "--provider",
            "mock",
            "--state-from",
            str(seed_foreign_file),
            "--allow-delete",
            "--json",
        ],
    )
    # The seed's retained desired ref is also foreign-owned. This must refuse
    # the plan, not adopt/update it while merely skipping the orphan.
    assert res_foreign.exit_code != 0
    assert isinstance(res_foreign.exception, OwnershipError)
    assert res_foreign.exception.uid_ref == "spec_keep"
    assert "ownership marker" in res_foreign.exception.reason


def test_wi1_unsupported_marker_version_raises_ownership_error() -> None:
    manifest = load_vault_manifest({"schema": "keeper-vault.v1", "records": []})
    live_records: list[LiveRecord] = []

    live_attachments = [
        {
            "record_uid_ref": "r1",
            "name": "file.txt",
            "keeper_uid": "UID1",
            "size": 100,
            "marker": {
                "manager": MANAGER_NAME,
                "version": "99",
                "uid_ref": "r1/file.txt",
                "manifest": "target-vault",
                "resource_type": "attachment",
            },
        }
    ]
    with pytest.raises(OwnershipError, match="marker version 99 not supported"):
        compute_vault_diff(
            manifest,
            live_records,
            manifest_name="target-vault",
            allow_delete=True,
            live_attachments=live_attachments,
        )

    live_record_type_defs = [
        {
            "uid_ref": "t1",
            "$id": "t1",
            "title": "Type 1",
            "marker": {
                "manager": MANAGER_NAME,
                "version": "99",
                "uid_ref": "t1",
                "manifest": "target-vault",
                "resource_type": "record_type",
            },
        }
    ]
    with pytest.raises(OwnershipError, match="marker version 99 not supported"):
        compute_vault_diff(
            manifest,
            live_records,
            manifest_name="target-vault",
            allow_delete=True,
            live_record_type_defs=live_record_type_defs,
        )


@pytest.mark.parametrize(
    ("case_id", "live_override", "expected_kind"),
    [
        ("uid_ref_only", {"marker": {"uid_ref": "x"}}, ChangeKind.SKIP),
        (
            "custom_uid_ref_only",
            {"custom": {"uid_ref": "x"}},
            ChangeKind.SKIP,
        ),
        (
            "missing_manager",
            {"marker": {"version": MARKER_VERSION, "uid_ref": "x", "manifest": "demo-manifest"}},
            ChangeKind.SKIP,
        ),
        (
            "empty_manager",
            {
                "marker": {
                    "manager": "",
                    "version": MARKER_VERSION,
                    "uid_ref": "x",
                    "manifest": "demo-manifest",
                }
            },
            ChangeKind.SKIP,
        ),
        (
            "zero_manager",
            {
                "marker": {
                    "manager": 0,
                    "version": MARKER_VERSION,
                    "uid_ref": "x",
                    "manifest": "demo-manifest",
                }
            },
            ChangeKind.SKIP,
        ),
        (
            "false_manager",
            {
                "marker": {
                    "manager": False,
                    "version": MARKER_VERSION,
                    "uid_ref": "x",
                    "manifest": "demo-manifest",
                }
            },
            ChangeKind.SKIP,
        ),
        (
            "missing_manifest",
            {
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "uid_ref": "x",
                }
            },
            ChangeKind.CONFLICT,
        ),
        (
            "null_manifest_inline",
            {
                "marker": {
                    "manager": MANAGER_NAME,
                    "version": MARKER_VERSION,
                    "uid_ref": "x",
                    "manifest": None,
                }
            },
            ChangeKind.CONFLICT,
        ),
        (
            "null_manifest_custom_json",
            {
                "custom": [
                    {
                        "label": MARKER_FIELD_LABEL,
                        "value": [
                            json.dumps(
                                {
                                    "manager": MANAGER_NAME,
                                    "version": MARKER_VERSION,
                                    "uid_ref": "keeper_fill:tenant",
                                    "manifest": None,
                                }
                            )
                        ],
                    }
                ]
            },
            ChangeKind.CONFLICT,
        ),
    ],
)
def test_wi1_keeper_fill_desired_defined_rejects_malformed_and_null_markers(
    case_id: str,
    live_override: dict[str, Any],
    expected_kind: ChangeKind,
) -> None:
    manifest = load_vault_manifest(
        {
            "schema": "keeper-vault.v1",
            "records": [{"uid_ref": "r_keep", "type": "login", "title": "Keep"}],
            "keeper_fill": {"settings": [{"record_uid_ref": "r_keep", "auto_fill": "on"}]},
        }
    )
    keep_lr = LiveRecord(
        keeper_uid="UID_KEEP",
        title="Keep",
        resource_type="login",
        payload={"type": "login", "title": "Keep", "fields": [], "custom": []},
        marker=encode_marker(
            uid_ref="r_keep",
            manifest="demo-manifest",
            resource_type="login",
        ),
    )
    live_keeper_fill: dict[str, Any] = {
        "keeper_uid": "KF_UID_1",
        "settings": [
            {"record_uid_ref": "r_keep", "auto_fill": "on"},
            {"record_uid_ref": "r_victim", "auto_fill": "on"},
        ],
        **live_override,
    }
    changes = compute_vault_diff(
        manifest,
        [keep_lr],
        manifest_name="demo-manifest",
        allow_delete=True,
        live_keeper_fill=live_keeper_fill,
    )
    deletes = [c for c in changes if c.kind is ChangeKind.DELETE]
    assert deletes == [], f"{case_id} leaked unauthorized DELETE: {deletes}"
    kf_changes = [c for c in changes if c.resource_type in {"keeper_fill", "keeper_fill_setting"}]
    assert [c.kind for c in kf_changes] == [expected_kind], f"{case_id}: {kf_changes}"
    if expected_kind is ChangeKind.SKIP:
        assert kf_changes[0].reason == "unmanaged keeper_fill"
