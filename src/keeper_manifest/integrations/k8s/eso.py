"""Kubernetes External Secrets Operator YAML generators."""

from __future__ import annotations

from typing import Any

from keeper_manifest.core.models_k8s_eso import KEEPER_UID_RE, EsoStore, ExternalSecret

ESO_API_VERSION = "external-secrets.io/v1"
KSM_CONFIG_KEY = "ksm_config"


def generate_cluster_secret_store(store: EsoStore) -> dict[str, Any]:
    """Generate an ESO ``ClusterSecretStore`` using the Keeper KSM provider.

    Fails closed if neither a non-empty ``allowed_namespaces`` allowlist nor
    explicit ``allow_cluster_wide=True`` is configured (even if callers bypass
    Pydantic validation via ``model_construct``).
    """
    allow_cluster_wide = store.allow_cluster_wide is True
    allowed = store.allowed_namespaces
    if allow_cluster_wide:
        if allowed is not None:
            raise ValueError(
                f"ClusterSecretStore {store.name!r} cannot set both allowed_namespaces "
                "and allow_cluster_wide=True"
            )
    else:
        if not allowed or any(not isinstance(ns, str) or not ns.strip() for ns in allowed):
            raise ValueError(
                f"ClusterSecretStore {store.name!r} must specify a non-empty allowed_namespaces "
                "list or explicitly set allow_cluster_wide=True"
            )
        allowed = [ns.strip() for ns in allowed]

    spec: dict[str, Any] = {
        "provider": {
            "keepersecurity": {
                "authRef": {
                    "name": store.ks_uid,
                    "key": KSM_CONFIG_KEY,
                    "namespace": store.namespace,
                },
            },
        },
    }
    if not allow_cluster_wide and allowed is not None:
        spec["conditions"] = [{"namespaces": list(allowed)}]
    return {
        "apiVersion": ESO_API_VERSION,
        "kind": "ClusterSecretStore",
        "metadata": {
            "name": store.name,
        },
        "spec": spec,
    }


def generate_external_secret(es: ExternalSecret) -> dict[str, Any]:
    """Generate an ESO ``ExternalSecret`` backed by a Keeper ``ClusterSecretStore``."""
    return {
        "apiVersion": ESO_API_VERSION,
        "kind": "ExternalSecret",
        "metadata": {
            "name": es.name,
            **({"namespace": es.namespace} if es.namespace is not None else {}),
        },
        "spec": {
            "secretStoreRef": {
                "name": es.store_ref,
                "kind": "ClusterSecretStore",
            },
            "target": {
                "name": es.target_k8s_secret,
                "creationPolicy": "Owner",
            },
            "data": [_external_secret_data(row) for row in es.data],
        },
    }


def _external_secret_data(row: Any) -> dict[str, Any]:
    uid = str(row.keeper_uid_ref or "")
    if KEEPER_UID_RE.fullmatch(uid) is None:
        raise ValueError(
            f"ExternalSecret remoteRef.key requires a canonical native Keeper record UID, got {uid!r}"
        )
    remote_ref = {"key": uid}
    if row.property is not None:
        remote_ref["property"] = row.property
    return {
        "secretKey": row.remote_key,
        "remoteRef": remote_ref,
    }
