"""
Shim completeness test for P2 #16 domain file moves.

Asserts that:
  (a) Every old flat module path (keeper_manifest.core.models_X / *_diff)
      is still importable after physical moves to domains/<d>/.
  (b) Every name in the moved module's __all__ (plus any known private names
      consumed by other modules/tests) is re-exported from the old shim path.
  (c) Every keeper_manifest.core.domains.<d> package imports in isolation
      (catches broken __init__.py aggregators).

Files left intentionally flat (unclaimed by any domain):
  mcp_diff, models_apply_envelope, models_k8s_eso, models_terraform
"""

from __future__ import annotations

import importlib
import sys
from types import ModuleType

import pytest

# ---------------------------------------------------------------------------
# Domain → moved module stems
# ---------------------------------------------------------------------------
DOMAIN_STEMS: dict[str, list[str]] = {
    "ai": [
        "agent_kit_diff",
        "agent_memory_policy_diff",
        "agentic_skill_policy_diff",
        "ai_act_diff",
        "ai_agent_diff",
        "ai_policy_diff",
        "ai_token_diff",
        "models_agent_kit",
        "models_agent_memory_policy",
        "models_agentic_skill_policy",
        "models_ai_act",
        "models_ai_agent",
        "models_ai_policy",
        "models_ai_token",
        "models_nhi",
        "nhi_diff",
    ],
    "automation": ["automator_diff", "models_automator"],
    "compliance": [
        "cmmc_diff",
        "compliance_diff",
        "cspm_diff",
        "dora_diff",
        "evidence_stream_diff",
        "models_cmmc",
        "models_compliance",
        "models_cspm",
        "models_dora",
        "models_evidence_stream",
        "models_pqc",
        "models_trust_chain",
        "pqc_diff",
        "trust_chain_diff",
    ],
    "enterprise": [
        "device_approval_diff",
        "enterprise_api_key_diff",
        "enterprise_diff",
        "models_device_approval",
        "models_enterprise",
        "models_enterprise_api_key",
        "models_scim",
        "scim_diff",
    ],
    "integrations": [
        "email_diff",
        "integrations_events_diff",
        "integrations_identity_diff",
        "itsm_gate_diff",
        "mcp_allowlist_diff",
        "models_email",
        "models_integrations_events",
        "models_integrations_identity",
        "models_itsm_gate",
        "models_mcp",
        "models_mcp_allowlist",
        "models_siem",
        "models_slack_gate",
        "siem_diff",
        "slack_gate_diff",
    ],
    "jit": ["cloud_jit_diff", "jit_access_diff", "models_cloud_jit", "models_jit"],
    "ksm": ["ksm_diff", "models_ksm"],
    "msp": [
        "models_msp",
        "models_msp_target_admin_bootstrap",
        "msp_diff",
        "msp_target_admin_bootstrap_diff",
    ],
    "pam": [
        "connection_profile_diff",
        "db_access_diff",
        "epm_diff",
        "gateway_ha_diff",
        "models_connection_profile",
        "models_db_access",
        "models_epm",
        "models_gateway_ha",
        "models_pam_extended",
        "models_pipeline_env",
        "models_privileged_access",
        "models_rotation",
        "models_saas_rotation",
        "models_secret_scanner",
        "models_secrets_sync",
        "models_tunnel",
        "pam_extended_diff",
        "pipeline_env_diff",
        "privileged_access_diff",
        "saas_rotation_diff",
        "secret_scanner_diff",
        "secrets_sync_diff",
        "tunnel_diff",
    ],
    "policy": ["models_policy"],
    "spec": ["models_keeper_manifest_spec"],
    "spiffe": ["models_spiffe", "spiffe_diff"],
    "vault": [
        "keeper_drive_diff",
        "models_keeper_drive",
        "models_vault_sharing",
        "sharing_diff",
        "vault_diff",
    ],
    "workflow": ["models_workflow", "models_workflow_gate", "workflow_diff", "workflow_gate_diff"],
}

# Private names that are explicitly consumed by non-owner modules/tests.
# These must appear in the shim even though import * skips underscore names.
PRIVATE_NAMES: dict[str, list[str]] = {
    "automator_diff": ["_normalise_row"],
    "jit_access_diff": ["_ROTATION_ON_RELEASE_CONFLICT_REASON"],
    "sharing_diff": [
        "MARKER_FIELD_LABEL",  # public but not in __all__; needed by tests
        "_RECORD_SHARE_RESOURCE",
        "_SHARED_FOLDER_RESOURCE",
        "_SHARE_FOLDER_RESOURCE",
        "_SHARING_FOLDER_RESOURCE",
        "_compute_folders_changes",
        "_folder_marker",
        "_managed_by_manifest",
        "_marker_value",
        "_share_folder_key",
    ],
    "vault_diff": [
        "_KEEPER_FILL_RESOURCE_TYPE",
        "_KEEPER_FILL_SETTING_RESOURCE_TYPE",
        "_KEEPER_FILL_UID_REF",
        "_attachment_field",
        "_attachment_keeper_uid",
        "_attachment_key",
        "_attachment_name",
        "_attachment_payload",
        "_attachment_title",
        "_attachment_uid_ref",
        "_defined_keeper_fill",
        "_index_keeper_fill_settings",
        "_keeper_fill_marker",
        "_keeper_fill_setting_key",
        "_marker_value",
        "_record_type_live_uid",
    ],
    "workflow_gate_diff": ["_workflow_gate_steps"],
    # SharingManifestV1 is in models_vault_sharing's namespace but not in __all__;
    # import * won't re-export it, so it needs an explicit shim entry.
    "models_vault_sharing": ["SharingManifestV1"],
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _import_fresh(dotted: str) -> ModuleType:
    """Import a module, bypassing any cached version."""
    if dotted in sys.modules:
        del sys.modules[dotted]
    return importlib.import_module(dotted)


def _all_stems() -> list[tuple[str, str]]:
    """Return [(domain, stem), ...] for all moved modules."""
    return [(domain, stem) for domain, stems in DOMAIN_STEMS.items() for stem in stems]


# ---------------------------------------------------------------------------
# (a) Old shim paths are still importable
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("domain,stem", _all_stems(), ids=lambda x: x)
def test_old_flat_path_importable(domain: str, stem: str) -> None:
    """The shim at keeper_manifest.core.<stem> must import without error."""
    flat_mod = _import_fresh(f"keeper_manifest.core.{stem}")
    assert isinstance(flat_mod, ModuleType), f"Expected module, got {type(flat_mod)}"


# ---------------------------------------------------------------------------
# (b) All __all__ names (and known privates) are re-exported from the shim
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("domain,stem", _all_stems(), ids=lambda x: x)
def test_shim_reexports_all_names(domain: str, stem: str) -> None:
    """
    Every public name in the moved module's __all__ must be accessible via
    the old flat shim path.  If no __all__ is defined we skip (star-import
    already covers it).
    """
    canonical = importlib.import_module(f"keeper_manifest.core.domains.{domain}.{stem}")
    if not hasattr(canonical, "__all__"):
        pytest.skip(f"{stem} defines no __all__; star-import coverage is sufficient")

    shim = importlib.import_module(f"keeper_manifest.core.{stem}")
    missing = [name for name in canonical.__all__ if not hasattr(shim, name)]
    assert not missing, f"Shim keeper_manifest.core.{stem} is missing names from __all__: {missing}"


@pytest.mark.parametrize(
    "stem,private_names", list(PRIVATE_NAMES.items()), ids=lambda x: x if isinstance(x, str) else ""
)
def test_shim_reexports_private_names(stem: str, private_names: list[str]) -> None:
    """Private names consumed by tests/handlers must be importable from the shim."""
    shim = importlib.import_module(f"keeper_manifest.core.{stem}")
    missing = [name for name in private_names if not hasattr(shim, name)]
    assert not missing, f"Shim keeper_manifest.core.{stem} is missing private names: {missing}"


# ---------------------------------------------------------------------------
# (c) Each domain package imports in isolation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("domain", list(DOMAIN_STEMS.keys()))
def test_domain_package_imports_in_isolation(domain: str) -> None:
    """keeper_manifest.core.domains.<d> must be importable without errors."""
    pkg = _import_fresh(f"keeper_manifest.core.domains.{domain}")
    assert isinstance(pkg, ModuleType)


def test_km29_core_exports_prepared_plan_and_verification_types() -> None:
    import keeper_manifest.core as core
    from keeper_manifest.core.interfaces import VerificationState, VerifiedOutcome
    from keeper_manifest.core.planner import PreparedPlan, PreparedStep

    expected = {
        "PreparedStep": PreparedStep,
        "PreparedPlan": PreparedPlan,
        "VerificationState": VerificationState,
        "VerifiedOutcome": VerifiedOutcome,
    }
    assert set(expected) <= set(core.__all__)
    for name, value in expected.items():
        assert getattr(core, name) is value
        assert core.__all__.count(name) == 1
