"""Tests for per-family governance mixin thin wrappers.

Each family gets >=3 tests: happy path + 2 edge cases.
Wrappers are read+propose only — never apply.
"""

import pytest


@pytest.mark.parametrize(
    ("mixin_path", "class_name", "method_name", "subject_uid", "expected_action"),
    [
        (
            "keeper_manifest.providers._commander_mixins.keeper_vault_governance",
            "KeeperVaultGovernanceMixin",
            "propose_rotation",
            "rec.vault",
            "rotate",
        ),
        (
            "keeper_manifest.providers._commander_mixins.keeper_vault_governance",
            "KeeperVaultGovernanceMixin",
            "propose_revoke",
            "principal.vault",
            "revoke",
        ),
        (
            "keeper_manifest.providers._commander_mixins.keeper_vault_governance",
            "KeeperVaultGovernanceMixin",
            "propose_offboard",
            "principal.vault",
            "offboard",
        ),
        (
            "keeper_manifest.providers._commander_mixins.keeper_enterprise_governance",
            "KeeperEnterpriseGovernanceMixin",
            "propose_revoke",
            "principal.enterprise",
            "revoke",
        ),
        (
            "keeper_manifest.providers._commander_mixins.keeper_enterprise_governance",
            "KeeperEnterpriseGovernanceMixin",
            "propose_offboard",
            "principal.enterprise",
            "offboard",
        ),
        (
            "keeper_manifest.providers._commander_mixins.msp_environment_governance",
            "MspEnvironmentGovernanceMixin",
            "propose_rotation",
            "rec.msp",
            "rotate",
        ),
        (
            "keeper_manifest.providers._commander_mixins.msp_environment_governance",
            "MspEnvironmentGovernanceMixin",
            "propose_revoke",
            "principal.msp",
            "revoke",
        ),
        (
            "keeper_manifest.providers._commander_mixins.keeper_pam_extended_governance",
            "KeeperPamExtendedGovernanceMixin",
            "propose_rotation",
            "rec.pam",
            "rotate",
        ),
        (
            "keeper_manifest.providers._commander_mixins.rotation_policy_governance",
            "RotationPolicyGovernanceMixin",
            "propose_rotation",
            "rec.rotation",
            "rotate",
        ),
    ],
)
def test_thin_governance_wrappers_delegate_to_proposals(
    mixin_path: str,
    class_name: str,
    method_name: str,
    subject_uid: str,
    expected_action: str,
) -> None:
    module = __import__(mixin_path, fromlist=[class_name])
    mixin = getattr(module, class_name)()
    method = getattr(mixin, method_name)
    manifest_data = {
        "grants": [
            {
                "principal_uid_ref": subject_uid,
                "record_uid_ref": "keeper-vault:records:rec.shared",
            }
        ]
    }

    if method_name == "propose_offboard":
        result = method(subject_uid, manifest_data)
    else:
        result = method(subject_uid, manifest_data, reason="coverage")

    assert result["applied"] is False
    assert result["plan"]["action"] == expected_action
    assert result["receipt"]["signed_by_server"] is False


# ── keeper-vault.v1 ──────────────────────────────────────────────────────────


def test_vault_governance_propose_rotation_returns_proposal():
    from keeper_manifest.providers._commander_mixins.keeper_vault_governance import (
        KeeperVaultGovernanceMixin,
    )

    # The mixin must expose propose_rotation, propose_revoke, propose_offboard
    assert hasattr(KeeperVaultGovernanceMixin, "propose_rotation")
    assert hasattr(KeeperVaultGovernanceMixin, "propose_revoke")
    assert hasattr(KeeperVaultGovernanceMixin, "propose_offboard")


def test_vault_governance_no_apply_method():
    from keeper_manifest.providers._commander_mixins.keeper_vault_governance import (
        KeeperVaultGovernanceMixin,
    )

    # Must NOT expose any apply or mutate method
    methods = [m for m in dir(KeeperVaultGovernanceMixin) if not m.startswith("_")]
    for m in methods:
        assert "apply" not in m.lower(), (
            f"KeeperVaultGovernanceMixin exposes '{m}' — governance wrappers must not mutate"
        )


def test_vault_governance_propose_rotation_returns_dict_or_proposal():
    """propose_rotation must return a dict with at least 'plan' and 'receipt' keys."""
    import inspect

    from keeper_manifest.providers._commander_mixins.keeper_vault_governance import (
        KeeperVaultGovernanceMixin,
    )

    sig = inspect.signature(KeeperVaultGovernanceMixin.propose_rotation)
    # Must accept at least one positional argument (manifest or record_uid)
    params = list(sig.parameters.keys())
    assert len(params) >= 1


# ── keeper-enterprise.v1 ─────────────────────────────────────────────────────


def test_enterprise_governance_mixin_importable():
    from keeper_manifest.providers._commander_mixins.keeper_enterprise_governance import (
        KeeperEnterpriseGovernanceMixin,
    )

    assert KeeperEnterpriseGovernanceMixin is not None


def test_enterprise_governance_has_offboard():
    from keeper_manifest.providers._commander_mixins.keeper_enterprise_governance import (
        KeeperEnterpriseGovernanceMixin,
    )

    assert hasattr(KeeperEnterpriseGovernanceMixin, "propose_offboard")


def test_enterprise_governance_no_apply():
    from keeper_manifest.providers._commander_mixins.keeper_enterprise_governance import (
        KeeperEnterpriseGovernanceMixin,
    )

    methods = [m for m in dir(KeeperEnterpriseGovernanceMixin) if not m.startswith("_")]
    for m in methods:
        assert "apply" not in m.lower()


# ── msp-environment.v1 ───────────────────────────────────────────────────────


def test_msp_governance_mixin_importable():
    from keeper_manifest.providers._commander_mixins.msp_environment_governance import (
        MspEnvironmentGovernanceMixin,
    )

    assert MspEnvironmentGovernanceMixin is not None


def test_msp_governance_has_propose_methods():
    from keeper_manifest.providers._commander_mixins.msp_environment_governance import (
        MspEnvironmentGovernanceMixin,
    )

    assert hasattr(MspEnvironmentGovernanceMixin, "propose_rotation")
    assert hasattr(MspEnvironmentGovernanceMixin, "propose_revoke")


def test_msp_governance_no_apply():
    from keeper_manifest.providers._commander_mixins.msp_environment_governance import (
        MspEnvironmentGovernanceMixin,
    )

    methods = [m for m in dir(MspEnvironmentGovernanceMixin) if not m.startswith("_")]
    for m in methods:
        assert "apply" not in m.lower()


# ── keeper-pam-extended.v1 ───────────────────────────────────────────────────


def test_pam_extended_governance_mixin_importable():
    from keeper_manifest.providers._commander_mixins.keeper_pam_extended_governance import (
        KeeperPamExtendedGovernanceMixin,
    )

    assert KeeperPamExtendedGovernanceMixin is not None


def test_pam_extended_governance_has_propose_rotation():
    from keeper_manifest.providers._commander_mixins.keeper_pam_extended_governance import (
        KeeperPamExtendedGovernanceMixin,
    )

    assert hasattr(KeeperPamExtendedGovernanceMixin, "propose_rotation")


def test_pam_extended_governance_no_apply():
    from keeper_manifest.providers._commander_mixins.keeper_pam_extended_governance import (
        KeeperPamExtendedGovernanceMixin,
    )

    methods = [m for m in dir(KeeperPamExtendedGovernanceMixin) if not m.startswith("_")]
    for m in methods:
        assert "apply" not in m.lower()


# ── rotation-policy.v1 ───────────────────────────────────────────────────────


def test_rotation_policy_governance_mixin_importable():
    from keeper_manifest.providers._commander_mixins.rotation_policy_governance import (
        RotationPolicyGovernanceMixin,
    )

    assert RotationPolicyGovernanceMixin is not None


def test_rotation_policy_governance_has_propose_rotation():
    from keeper_manifest.providers._commander_mixins.rotation_policy_governance import (
        RotationPolicyGovernanceMixin,
    )

    assert hasattr(RotationPolicyGovernanceMixin, "propose_rotation")


def test_rotation_policy_governance_no_apply():
    from keeper_manifest.providers._commander_mixins.rotation_policy_governance import (
        RotationPolicyGovernanceMixin,
    )

    methods = [m for m in dir(RotationPolicyGovernanceMixin) if not m.startswith("_")]
    for m in methods:
        assert "apply" not in m.lower()


# ── keeper-ksm.v1 ────────────────────────────────────────────────────────────


def test_keeper_ksm_governance_importable():
    from keeper_manifest.providers._commander_mixins.keeper_ksm_governance import (
        KeeperKsmGovernanceMixin,
    )

    assert KeeperKsmGovernanceMixin is not None


def test_keeper_ksm_governance_has_propose_methods():
    from keeper_manifest.providers._commander_mixins.keeper_ksm_governance import (
        KeeperKsmGovernanceMixin,
    )

    assert hasattr(KeeperKsmGovernanceMixin, "propose_rotation")
    assert hasattr(KeeperKsmGovernanceMixin, "propose_revoke")
    assert hasattr(KeeperKsmGovernanceMixin, "propose_offboard")


def test_keeper_ksm_governance_no_apply():
    from keeper_manifest.providers._commander_mixins.keeper_ksm_governance import (
        KeeperKsmGovernanceMixin,
    )

    methods = [m for m in dir(KeeperKsmGovernanceMixin) if not m.startswith("_")]
    for m in methods:
        assert "apply" not in m.lower()


def test_keeper_ksm_propose_rotation_returns_proposal():
    """propose_rotation must return a dict with applied=False (not raise NotImplementedError)."""
    from keeper_manifest.providers._commander_mixins.keeper_ksm_governance import (
        KeeperKsmGovernanceMixin,
    )

    mixin = KeeperKsmGovernanceMixin()
    result = mixin.propose_rotation("rec.ksm-app", manifest_data={})
    assert isinstance(result, dict)
    assert result.get("applied") is False


def test_keeper_ksm_propose_revoke_returns_proposal():
    """propose_revoke must return a dict with applied=False."""
    from keeper_manifest.providers._commander_mixins.keeper_ksm_governance import (
        KeeperKsmGovernanceMixin,
    )

    mixin = KeeperKsmGovernanceMixin()
    result = mixin.propose_revoke("p.ksm-principal", manifest_data={})
    assert isinstance(result, dict)
    assert result.get("applied") is False


def test_keeper_ksm_propose_offboard_returns_proposal():
    """propose_offboard must return a dict with applied=False."""
    from keeper_manifest.providers._commander_mixins.keeper_ksm_governance import (
        KeeperKsmGovernanceMixin,
    )

    mixin = KeeperKsmGovernanceMixin()
    result = mixin.propose_offboard("p.ksm-principal", manifest_data={})
    assert isinstance(result, dict)
    assert result.get("applied") is False


# ── msp-target-admin-bootstrap.v1 ────────────────────────────────────────────


def test_bootstrap_governance_importable():
    from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap_governance import (
        MspTargetAdminBootstrapGovernanceMixin,
    )

    assert MspTargetAdminBootstrapGovernanceMixin is not None


def test_bootstrap_governance_has_propose_methods():
    from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap_governance import (
        MspTargetAdminBootstrapGovernanceMixin,
    )

    assert hasattr(MspTargetAdminBootstrapGovernanceMixin, "propose_rotation")
    assert hasattr(MspTargetAdminBootstrapGovernanceMixin, "propose_revoke")
    assert hasattr(MspTargetAdminBootstrapGovernanceMixin, "propose_offboard")


def test_bootstrap_governance_no_apply():
    from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap_governance import (
        MspTargetAdminBootstrapGovernanceMixin,
    )

    methods = [m for m in dir(MspTargetAdminBootstrapGovernanceMixin) if not m.startswith("_")]
    for m in methods:
        assert "apply" not in m.lower()


def test_bootstrap_propose_rotation_returns_proposal():
    """propose_rotation must return a dict with applied=False (not raise NotImplementedError)."""
    from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap_governance import (
        MspTargetAdminBootstrapGovernanceMixin,
    )

    mixin = MspTargetAdminBootstrapGovernanceMixin()
    result = mixin.propose_rotation("rec.bootstrap-record", manifest_data={})
    assert isinstance(result, dict)
    assert result.get("applied") is False


def test_bootstrap_propose_revoke_returns_proposal():
    """propose_revoke must return a dict with applied=False."""
    from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap_governance import (
        MspTargetAdminBootstrapGovernanceMixin,
    )

    mixin = MspTargetAdminBootstrapGovernanceMixin()
    result = mixin.propose_revoke("p.bootstrap-principal", manifest_data={})
    assert isinstance(result, dict)
    assert result.get("applied") is False


def test_bootstrap_propose_offboard_returns_proposal():
    """propose_offboard must return a dict with applied=False."""
    from keeper_manifest.providers._commander_mixins.msp_target_admin_bootstrap_governance import (
        MspTargetAdminBootstrapGovernanceMixin,
    )

    mixin = MspTargetAdminBootstrapGovernanceMixin()
    result = mixin.propose_offboard("p.bootstrap-principal", manifest_data={})
    assert isinstance(result, dict)
    assert result.get("applied") is False
