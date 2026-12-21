from __future__ import annotations

from keeper_manifest.core.diff import ChangeKind
from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1
from keeper_manifest.core.schema import load_schema_for_family
from keeper_manifest.providers.k8s_eso_provider import K8sEsoProvider, k8s_eso_apply_order


def _k8s_eso_manifest() -> K8sEsoManifestV1:
    return K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-store",
                    "ks_uid": "KSM_CONFIG_UID",
                    "namespace": "prod",
                    "allowed_namespaces": ["prod"],
                }
            ],
            "external_secrets": [
                {
                    "name": "database-secret",
                    "store_ref": "keeper-store",
                    "target_k8s_secret": "database-secret",
                    "data": [
                        {
                            "keeper_uid_ref": "keeper-vault:records:DB_UID",
                            "remote_key": "password",
                            "property": "password",
                        }
                    ],
                }
            ],
        }
    )


def test_k8s_eso_schema_loads() -> None:
    blob = load_schema_for_family("keeper-k8s-eso.v1")

    assert blob["title"]
    assert blob["properties"]["schema"]["const"] == "keeper-k8s-eso.v1"
    assert blob["x-keeper-live-proof"]["status"] in (
        "partial",
        "wired",
        "partial-live",
        "live-proven",
    )


def test_k8s_eso_diff_produces_plan() -> None:
    plan = K8sEsoProvider.offline_plan(_k8s_eso_manifest())

    assert [change.kind for change in plan.changes] == [ChangeKind.CREATE, ChangeKind.CREATE]
    assert [change.resource_type for change in plan.changes] == [
        "ClusterSecretStore",
        "ExternalSecret",
    ]
    assert plan.changes[1].after["metadata"]["namespace"] == "prod"


def test_k8s_eso_cli_shim_apply_order_is_store_first() -> None:
    # CLI shim path: keeper_manifest.cli.main routes keeper-k8s-eso.v1 to K8sEsoProvider.
    order = k8s_eso_apply_order(_k8s_eso_manifest())

    assert order == [
        "ClusterSecretStore:keeper-store",
        "ExternalSecret:prod/database-secret",
    ]


def test_k8s_eso_allowed_namespaces_emits_conditions() -> None:
    manifest = K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-store",
                    "ks_uid": "KSM_CONFIG_UID",
                    "namespace": "security",
                    "allowed_namespaces": ["payments", "billing"],
                }
            ],
            "external_secrets": [],
        }
    )
    plan = K8sEsoProvider.offline_plan(manifest)
    assert plan.changes[0].after["spec"]["conditions"] == [{"namespaces": ["payments", "billing"]}]


def test_k8s_eso_read_live_fails_closed_on_timeout_and_nonzero(monkeypatch) -> None:
    import subprocess

    import pytest

    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers import k8s_eso_provider

    provider = K8sEsoProvider()

    def _timeout(*_a, **_kw):
        raise subprocess.TimeoutExpired(cmd=["kubectl"], timeout=120)

    monkeypatch.setattr(k8s_eso_provider.subprocess, "run", _timeout)
    with pytest.raises(CapabilityError, match="timed out"):
        provider._read_live_cluster_secret_stores()
    with pytest.raises(CapabilityError, match="timed out"):
        provider._read_live_external_secrets("prod")

    monkeypatch.setattr(
        k8s_eso_provider.subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(cmd, 1, stdout="", stderr="forbidden"),
    )
    with pytest.raises(CapabilityError, match="exit code 1"):
        provider._read_live_cluster_secret_stores()
    with pytest.raises(CapabilityError, match="exit code 1"):
        provider._read_live_external_secrets("prod")
