"""Closed allowlist of remaining legacy ``execute_verified_write`` call sites.

Every ``execute_verified_write(...)`` AST call site outside
``src/keeper_manifest/providers/_gateway/executor.py`` MUST appear in
:data:`DEFERRED_LEGACY_WRITE_ROUTES`. Adding a new call site or forgetting to
remove a migrated call site fails the exact-set-equality AST guard test in
``src/tests/security/test_step3a_spikes_and_deferral_guard.py``.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

DEFERRED_LEGACY_WRITE_ROUTES: Mapping[tuple[str, str, int], str] = MappingProxyType(
    {
        # Deferred non-Keeper / post-RPC / SCIM candidates (explicit legacy_verified dispositions)
        (
            "src/keeper_manifest/providers/_commander/pam_fast_batch.py",
            "_flush_records_add",
            1,
        ): "legacy_verified:deferred_post_rpc_batch_verify",
        (
            "src/keeper_manifest/providers/_commander_handlers/enterprise.py",
            "EnterpriseHandler._run_verified_scim_create",
            1,
        ): "legacy_verified:deferred_scim_create_readback_id",
        (
            "src/keeper_manifest/providers/k8s_eso_provider.py",
            "K8sEsoProvider.apply",
            1,
        ): "legacy_verified:deferred_non_keeper_kubectl_store",
        (
            "src/keeper_manifest/providers/k8s_eso_provider.py",
            "K8sEsoProvider.apply",
            2,
        ): "legacy_verified:deferred_non_keeper_kubectl_externalsecret",
    }
)

__all__ = ["DEFERRED_LEGACY_WRITE_ROUTES"]
