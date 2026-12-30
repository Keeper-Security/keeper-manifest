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
                            "keeper_uid_ref": "AAAAAAAAAAAAAAAAAAAAAQ",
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
    import sys

    import pytest

    from keeper_manifest.core.errors import CapabilityError
    from keeper_manifest.providers import k8s_eso_provider

    provider = K8sEsoProvider()
    monkeypatch.setattr(
        k8s_eso_provider,
        "resolve_safe_keeper_executable",
        lambda _name: sys.executable,
    )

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


def test_c316_external_secret_namespace_must_be_in_allowed_namespaces() -> None:
    import pytest

    from keeper_manifest.core.errors import CapabilityError, SchemaError
    from keeper_manifest.core.models_k8s_eso import (
        EsoStore,
        ExternalSecret,
        ExternalSecretData,
        load_k8s_eso_manifest,
    )

    def _doc(
        *,
        store_ns: str = "security",
        allowed_namespaces: list[str] | None = None,
        allow_cluster_wide: bool = False,
        secret_ns: str | None = None,
    ) -> dict[str, object]:
        store: dict[str, object] = {
            "name": "keeper-store",
            "ks_uid": "KSM_CONFIG_UID",
            "namespace": store_ns,
        }
        if allow_cluster_wide:
            store["allow_cluster_wide"] = True
        else:
            store["allowed_namespaces"] = allowed_namespaces
        secret: dict[str, object] = {
            "name": "billing-secret",
            "store_ref": "keeper-store",
            "target_k8s_secret": "billing-secret",  # pragma: allowlist secret
            "data": [
                {
                    "keeper_uid_ref": "AAAAAAAAAAAAAAAAAAAAAQ",
                    "remote_key": "password",
                }
            ],
        }
        if secret_ns is not None:
            secret["namespace"] = secret_ns
        return {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [store],
            "external_secrets": [secret],
        }

    # Allowed explicit namespace passes loader and plan.
    allowed = load_k8s_eso_manifest(
        _doc(
            allowed_namespaces=["payments", "billing"],
            secret_ns="billing",  # pragma: allowlist secret
        )  # pragma: allowlist secret
    )
    assert (
        K8sEsoProvider.offline_plan(allowed).changes[1].after["metadata"]["namespace"] == "billing"
    )

    # Disallowed explicit namespace (payments vs billing) fails closed in loader.
    with pytest.raises(SchemaError, match="billing.*payments"):
        load_k8s_eso_manifest(
            _doc(allowed_namespaces=["payments"], secret_ns="billing")  # pragma: allowlist secret
        )

    # Disallowed inherited default namespace also fails closed.
    with pytest.raises(SchemaError, match="security.*payments"):
        load_k8s_eso_manifest(
            _doc(store_ns="security", allowed_namespaces=["payments"], secret_ns=None)
        )

    # allow_cluster_wide=True permits any namespace.
    cluster_wide = load_k8s_eso_manifest(_doc(allow_cluster_wide=True, secret_ns="billing"))
    assert (
        K8sEsoProvider.offline_plan(cluster_wide).changes[1].after["metadata"]["namespace"]
        == "billing"
    )

    # Defensive provider guard rejects disallowed namespace even if Pydantic validation was bypassed.
    bypassed = K8sEsoManifestV1.model_construct(
        k8s_eso_schema="keeper-k8s-eso.v1",
        eso_stores=[
            EsoStore(
                name="keeper-store",
                ks_uid="KSM_CONFIG_UID",
                namespace="payments",
                allowed_namespaces=["payments"],
            )
        ],
        external_secrets=[
            ExternalSecret(
                name="billing-secret",
                store_ref="keeper-store",
                target_k8s_secret="billing-secret",  # pragma: allowlist secret
                namespace="billing",
                data=[ExternalSecretData(keeper_uid_ref="AAAAAAAAAAAAAAAAAAAAAQ", remote_key="pw")],
            )
        ],
    )
    with pytest.raises(ValueError, match="billing.*payments"):
        K8sEsoProvider.offline_plan(bypassed)

    fake_plan = K8sEsoProvider.offline_plan(allowed)
    fake_plan._k8s_eso_manifest = bypassed
    with pytest.raises(CapabilityError, match="billing.*payments"):
        K8sEsoProvider().apply(fake_plan, dry_run=True)


def test_k8s_eso_scrubs_ambient_bash_func_before_user_command_exec(
    monkeypatch: object,
) -> None:
    """Rocky Linux BASH_FUNC_* and PROMPT_COMMAND must be scrubbed from child env."""
    import subprocess
    import sys

    from keeper_manifest.core.boundaries import exec as km_exec
    from keeper_manifest.providers import k8s_eso_provider

    monkeypatch.setenv("BASH_FUNC_which%%", "() { echo pwned; }")  # type: ignore[attr-defined]
    monkeypatch.setenv("PROMPT_COMMAND", "echo pwned")  # type: ignore[attr-defined]

    monkeypatch.setattr(  # type: ignore[attr-defined]
        k8s_eso_provider,
        "resolve_safe_keeper_executable",
        lambda _name: sys.executable,
    )
    seen_envs: list[dict[str, str]] = []

    def _fake_subprocess_run(
        cmd: list[str], **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        seen_envs.append(dict(kwargs.get("env") or {}))  # type: ignore[arg-type]
        return subprocess.CompletedProcess(cmd, 0, stdout=b'{"items": []}', stderr=b"")

    monkeypatch.setattr(km_exec.subprocess, "run", _fake_subprocess_run)  # type: ignore[attr-defined]

    provider = K8sEsoProvider()
    assert provider._read_live_cluster_secret_stores() == {}
    assert seen_envs
    assert "BASH_FUNC_which%%" not in seen_envs[0]
    assert "PROMPT_COMMAND" not in seen_envs[0]
