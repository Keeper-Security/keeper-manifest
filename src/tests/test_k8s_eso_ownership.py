"""Offline ownership, precondition binding, and scoped apply tests for K8sEsoProvider."""

from __future__ import annotations

import copy
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.models_k8s_eso import K8sEsoManifestV1
from keeper_manifest.core.planner import build_plan
from keeper_manifest.providers import k8s_eso_provider
from keeper_manifest.providers.k8s_eso_provider import (
    OWNERSHIP_LABEL_KEY,
    OWNERSHIP_MANAGED_BY_ANNOTATION,
    OWNERSHIP_MANAGED_BY_VALUE,
    OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION,
    OWNERSHIP_UID_REF_ANNOTATION,
    K8sEsoProvider,
)


def _manifest(
    *,
    store_name: str = "keeper-prod",
    store_namespace: str = "apps",
    allowed_namespaces: list[str] | None = None,
    secret_name: str = "app-secret",
    remote_key: str = "password",
) -> K8sEsoManifestV1:
    return K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": store_name,
                    "ks_uid": "ksm-secret",
                    "namespace": store_namespace,
                    "allowed_namespaces": (
                        allowed_namespaces if allowed_namespaces is not None else [store_namespace]
                    ),
                }
            ],
            "external_secrets": [
                {
                    "name": secret_name,
                    "store_ref": store_name,
                    "target_k8s_secret": secret_name,
                    "data": [
                        {
                            "keeper_uid_ref": "keeper-vault:records:db.root",
                            "remote_key": remote_key,
                            "property": "password",
                        }
                    ],
                }
            ],
        }
    )


def _live_copy(
    resource: dict[str, Any],
    *,
    uid: str,
    resource_version: str,
    extra_annotations: dict[str, str] | None = None,
) -> dict[str, Any]:
    live = copy.deepcopy(resource)
    metadata = live["metadata"]
    metadata["uid"] = uid
    metadata["resourceVersion"] = resource_version
    metadata["creationTimestamp"] = "2026-01-01T00:00:00Z"
    metadata["generation"] = 3
    metadata["managedFields"] = [{"manager": "kubectl-client-side-apply"}]
    annotations = dict(metadata.get("annotations") or {})
    annotations["kubectl.kubernetes.io/last-applied-configuration"] = "{}"
    if extra_annotations:
        annotations.update(extra_annotations)
    metadata["annotations"] = annotations
    return live


def _make_fake_kubectl(
    live_items: dict[str, list[dict[str, Any]]],
    *,
    calls: list[list[str]],
    rendered_docs: list[dict[str, Any]],
) -> Any:
    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(cmd))
        if "get" in cmd and "clustersecretstore" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"items": live_items.get("clustersecretstore", [])}),
                stderr="",
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"items": live_items.get("externalsecret", [])}),
                stderr="",
            )
        if "apply" in cmd:
            f_idx = cmd.index("-f") + 1
            rendered_docs.extend(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            return subprocess.CompletedProcess(cmd, 0, stdout="applied", stderr="")
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    return fake_run


def test_items_by_key_retains_ownership_metadata_and_versions() -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live = _live_copy(desired[0], uid="uid-css-1", resource_version="42")

    indexed = k8s_eso_provider._items_by_key({"items": [live]})
    retained = indexed[k8s_eso_provider._resource_key(desired[0])]

    assert retained["metadata"]["uid"] == "uid-css-1"
    assert retained["metadata"]["resourceVersion"] == "42"
    assert retained["metadata"]["labels"][OWNERSHIP_LABEL_KEY] == OWNERSHIP_MANAGED_BY_VALUE
    assert (
        retained["metadata"]["annotations"][OWNERSHIP_MANAGED_BY_ANNOTATION]
        == OWNERSHIP_MANAGED_BY_VALUE
    )
    assert retained["metadata"]["annotations"][
        OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION
    ] == k8s_eso_provider._manifest_identity(manifest)
    assert (
        retained["metadata"]["annotations"][OWNERSHIP_UID_REF_ANNOTATION]
        == "ClusterSecretStore:keeper-prod"
    )


def test_manifest_identity_is_deterministic_and_scoped_to_store_identity() -> None:
    base = _manifest()
    repeated = _manifest()
    changed_spec = _manifest(allowed_namespaces=["apps", "billing"], remote_key="db_pass")
    different_store = _manifest(store_name="other-store")
    different_namespace = _manifest(store_namespace="staging")

    base_id = k8s_eso_provider._manifest_identity(base)
    assert base_id.startswith("sha256:")
    assert base_id == k8s_eso_provider._manifest_identity(repeated)
    assert base_id == k8s_eso_provider._manifest_identity(changed_spec)
    assert base_id != k8s_eso_provider._manifest_identity(different_store)
    assert base_id != k8s_eso_provider._manifest_identity(different_namespace)


@pytest.mark.parametrize("resource_index", [0, 1])
@pytest.mark.parametrize(
    "tamper_kind",
    [
        "unlabeled",
        "foreign_label",
        "non_mapping_labels",
        "missing_annotations",
        "wrong_managed_by_annotation",
        "wrong_uid_ref_annotation",
    ],
)
def test_plan_refuses_unowned_same_name_resources(
    monkeypatch: pytest.MonkeyPatch,
    resource_index: int,
    tamper_kind: str,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    target = _live_copy(desired[resource_index], uid="foreign-uid", resource_version="99")

    if tamper_kind == "unlabeled":
        target["metadata"].pop("labels", None)
        target["metadata"].pop("annotations", None)
    elif tamper_kind == "foreign_label":
        target["metadata"]["labels"][OWNERSHIP_LABEL_KEY] = "other-tool"
    elif tamper_kind == "non_mapping_labels":
        target["metadata"]["labels"] = ["not-a-mapping"]
    elif tamper_kind == "missing_annotations":
        target["metadata"].pop("annotations", None)
    elif tamper_kind == "wrong_managed_by_annotation":
        target["metadata"]["annotations"][OWNERSHIP_MANAGED_BY_ANNOTATION] = "other-tool"
    elif tamper_kind == "wrong_uid_ref_annotation":
        target["metadata"]["annotations"][OWNERSHIP_UID_REF_ANNOTATION] = "ExternalSecret:other"

    other_index = 1 - resource_index
    other = _live_copy(desired[other_index], uid="owned-uid", resource_version="10")
    live_map = {
        k8s_eso_provider._resource_key(desired[resource_index]): target,
        k8s_eso_provider._resource_key(desired[other_index]): other,
    }

    provider = K8sEsoProvider()
    monkeypatch.setattr(provider, "_read_live", lambda _m: live_map)

    with pytest.raises(CapabilityError, match="refusing to manage") as exc_info:
        provider.plan(manifest)
    assert exc_info.value.resource_type == "keeper-k8s-eso.v1"


def test_plan_and_apply_refuse_same_name_object_from_different_manifest_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest_a = _manifest(store_name="shared-store", store_namespace="apps")
    manifest_b = _manifest(store_name="shared-store", store_namespace="other-ns")
    desired_a = k8s_eso_provider._desired_resources(manifest_a)
    foreign_store = _live_copy(desired_a[0], uid="uid-b-1", resource_version="77")
    foreign_store["metadata"]["annotations"][OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION] = (
        k8s_eso_provider._manifest_identity(manifest_b)
    )

    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        k8s_eso_provider.subprocess,
        "run",
        _make_fake_kubectl(
            {"clustersecretstore": [foreign_store], "externalsecret": []},
            calls=calls,
            rendered_docs=rendered_docs,
        ),
    )

    provider = K8sEsoProvider()
    with pytest.raises(CapabilityError, match=OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION):
        provider.plan(manifest_a)
    assert not any("apply" in cmd for cmd in calls)

    # Even if a plan with UPDATE is supplied directly, apply() refuses before kubectl apply.
    forged_plan = build_plan(
        manifest_a.k8s_eso_schema,
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="ClusterSecretStore:shared-store",
                resource_type="ClusterSecretStore",
                title="shared-store",
                keeper_uid="uid-b-1",
                after=desired_a[0],
                manifest_name=manifest_a.k8s_eso_schema,
            )
        ],
        ["ClusterSecretStore:shared-store"],
    )
    forged_plan._k8s_eso_manifest = manifest_a
    forged_plan._k8s_eso_live_bindings = {"ClusterSecretStore:shared-store": ("uid-b-1", "77")}

    calls.clear()
    with pytest.raises(CapabilityError, match=OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION):
        provider.apply(forged_plan, dry_run=False)
    assert not any("apply" in cmd for cmd in calls)
    assert rendered_docs == []


@pytest.mark.parametrize("race_field", ["uid", "resourceVersion"])
def test_apply_refuses_when_live_binding_changes_after_plan(
    monkeypatch: pytest.MonkeyPatch,
    race_field: str,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_store = _live_copy(desired[0], uid="uid-store-1", resource_version="10")
    live_secret_planned = _live_copy(desired[1], uid="uid-secret-1", resource_version="20")
    live_secret_planned["spec"]["target"]["name"] = "drifted-target"

    live_secret_raced = copy.deepcopy(live_secret_planned)
    if race_field == "uid":
        live_secret_raced["metadata"]["uid"] = "uid-secret-replaced"
    else:
        live_secret_raced["metadata"]["resourceVersion"] = "21"

    live_state: dict[str, list[dict[str, Any]]] = {
        "clustersecretstore": [live_store],
        "externalsecret": [live_secret_planned],
    }
    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        k8s_eso_provider.subprocess,
        "run",
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert [(c.kind, c.uid_ref) for c in plan.changes] == [
        (ChangeKind.NOOP, "ClusterSecretStore:keeper-prod"),
        (ChangeKind.UPDATE, "ExternalSecret:apps/app-secret"),
    ]

    live_state["externalsecret"] = [live_secret_raced]
    calls.clear()
    with pytest.raises(CapabilityError, match="changed since plan"):
        provider.apply(plan, dry_run=False)
    assert not any("apply" in cmd for cmd in calls)
    assert rendered_docs == []


def test_apply_refuses_update_without_complete_live_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_secret = _live_copy(desired[1], uid="uid-secret-1", resource_version="20")
    live_secret["spec"]["target"]["name"] = "drifted-target"

    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        k8s_eso_provider.subprocess,
        "run",
        _make_fake_kubectl(
            {"clustersecretstore": [], "externalsecret": [live_secret]},
            calls=calls,
            rendered_docs=rendered_docs,
        ),
    )

    plan = build_plan(
        manifest.k8s_eso_schema,
        [
            Change(
                kind=ChangeKind.UPDATE,
                uid_ref="ExternalSecret:apps/app-secret",
                resource_type="ExternalSecret",
                title="app-secret",
                after=desired[1],
                manifest_name=manifest.k8s_eso_schema,
            )
        ],
        ["ExternalSecret:apps/app-secret"],
    )
    plan._k8s_eso_manifest = manifest
    plan._k8s_eso_live_bindings = {}

    with pytest.raises(CapabilityError, match="missing reviewed live binding"):
        K8sEsoProvider().apply(plan, dry_run=False)
    assert not any("apply" in cmd for cmd in calls)


def test_apply_refuses_create_collision_after_plan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_state: dict[str, list[dict[str, Any]]] = {
        "clustersecretstore": [],
        "externalsecret": [],
    }
    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        k8s_eso_provider.subprocess,
        "run",
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert [c.kind for c in plan.changes] == [ChangeKind.CREATE, ChangeKind.CREATE]

    # Simulate an object appearing before apply().
    colliding = {
        "apiVersion": desired[0]["apiVersion"],
        "kind": "ClusterSecretStore",
        "metadata": {"name": "keeper-prod", "uid": "late-uid", "resourceVersion": "5"},
        "spec": {},
    }
    live_state["clustersecretstore"] = [colliding]
    calls.clear()

    with pytest.raises(CapabilityError, match="already exists before CREATE"):
        provider.apply(plan, dry_run=False)
    assert not any("apply" in cmd for cmd in calls)
    assert rendered_docs == []


def test_apply_sends_only_changed_owned_resource_with_bound_resource_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_store = _live_copy(desired[0], uid="uid-store-1", resource_version="10")
    live_secret = _live_copy(desired[1], uid="uid-secret-1", resource_version="25")
    live_secret["spec"]["target"]["name"] = "old-target"

    live_state = {
        "clustersecretstore": [live_store],
        "externalsecret": [live_secret],
    }
    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        k8s_eso_provider.subprocess,
        "run",
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert [(c.kind, c.uid_ref, c.keeper_uid) for c in plan.changes] == [
        (ChangeKind.NOOP, "ClusterSecretStore:keeper-prod", "uid-store-1"),
        (ChangeKind.UPDATE, "ExternalSecret:apps/app-secret", "uid-secret-1"),
    ]
    assert plan._k8s_eso_live_bindings == {
        "ClusterSecretStore:keeper-prod": ("uid-store-1", "10"),
        "ExternalSecret:apps/app-secret": ("uid-secret-1", "25"),
    }

    calls.clear()
    outcomes = provider.apply(plan, dry_run=False)

    apply_calls = [cmd for cmd in calls if "apply" in cmd]
    assert len(apply_calls) == 1
    assert len([cmd for cmd in calls if "get" in cmd]) == 2
    assert len(rendered_docs) == 1
    applied_doc = rendered_docs[0]
    assert applied_doc["kind"] == "ExternalSecret"
    assert applied_doc["metadata"]["name"] == "app-secret"
    assert applied_doc["metadata"]["resourceVersion"] == "25"
    assert applied_doc["metadata"]["labels"][OWNERSHIP_LABEL_KEY] == OWNERSHIP_MANAGED_BY_VALUE
    assert (
        applied_doc["metadata"]["annotations"][OWNERSHIP_MANAGED_BY_ANNOTATION]
        == OWNERSHIP_MANAGED_BY_VALUE
    )
    assert applied_doc["metadata"]["annotations"][
        OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION
    ] == k8s_eso_provider._manifest_identity(manifest)
    assert (
        applied_doc["metadata"]["annotations"][OWNERSHIP_UID_REF_ANNOTATION]
        == "ExternalSecret:apps/app-secret"
    )
    assert [(o.uid_ref, o.keeper_uid, o.action) for o in outcomes] == [
        ("ExternalSecret:apps/app-secret", "uid-secret-1", "update")
    ]


def test_apply_noop_plan_returns_empty_without_invoking_kubectl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_state = {
        "clustersecretstore": [_live_copy(desired[0], uid="uid-store-1", resource_version="10")],
        "externalsecret": [_live_copy(desired[1], uid="uid-secret-1", resource_version="20")],
    }
    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        k8s_eso_provider.subprocess,
        "run",
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert [c.kind for c in plan.changes] == [ChangeKind.NOOP, ChangeKind.NOOP]

    calls.clear()
    assert provider.apply(plan, dry_run=False) == []
    assert provider.apply(plan, dry_run=True) == []
    assert calls == []
    assert rendered_docs == []


def test_apply_refuses_when_owned_resource_disappears_or_loses_ownership_after_plan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_store = _live_copy(desired[0], uid="uid-store-1", resource_version="10")
    live_secret = _live_copy(desired[1], uid="uid-secret-1", resource_version="20")
    live_secret["spec"]["target"]["name"] = "old-target"

    live_state: dict[str, list[dict[str, Any]]] = {
        "clustersecretstore": [live_store],
        "externalsecret": [live_secret],
    }
    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    monkeypatch.setattr(
        k8s_eso_provider.subprocess,
        "run",
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)

    live_state["externalsecret"] = []
    calls.clear()
    with pytest.raises(CapabilityError, match="no longer exists before UPDATE"):
        provider.apply(plan, dry_run=False)
    assert not any("apply" in cmd for cmd in calls)

    stripped = copy.deepcopy(live_secret)
    stripped["metadata"]["annotations"].pop(OWNERSHIP_MANAGED_BY_ANNOTATION, None)
    live_state["externalsecret"] = [stripped]
    calls.clear()
    with pytest.raises(CapabilityError, match=OWNERSHIP_MANAGED_BY_ANNOTATION):
        provider.apply(plan, dry_run=False)
    assert not any("apply" in cmd for cmd in calls)


def test_cli_build_plan_preserves_k8s_eso_live_bindings(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    import click

    from keeper_manifest.cli._dispatch import plan_runner
    from keeper_manifest.cli._dispatch.registry import DispatchRegistry
    from keeper_manifest.cli._plan.build import build_plan as cli_build_plan
    from keeper_manifest.core.planner import build_plan as core_build_plan

    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_secret = _live_copy(desired[1], uid="uid-secret-cli", resource_version="33")
    live_secret["spec"]["target"]["name"] = "old-target"

    monkeypatch.setattr(
        K8sEsoProvider,
        "_read_live",
        lambda self, _m: {
            k8s_eso_provider._resource_key(desired[0]): _live_copy(
                desired[0], uid="uid-store-cli", resource_version="12"
            ),
            k8s_eso_provider._resource_key(desired[1]): live_secret,
        },
    )

    bundle_fields: dict[str, Any] = {attr: None for attr in DispatchRegistry().plan_order}
    bundle_fields.update(
        k8s_eso=manifest,
        manifest_name=manifest.k8s_eso_schema,
        order=k8s_eso_provider.k8s_eso_apply_order(manifest),
        provider=SimpleNamespace(unsupported_capabilities=lambda _s: []),
        terraform=None,
    )
    bundle = SimpleNamespace(**bundle_fields)
    ctx = click.Context(click.Command("plan"))
    ctx.obj = {"provider": "commander"}

    runtime = SimpleNamespace(
        _load_plan_context=lambda _c, _p: bundle,
        _dispatch_plan_changes=plan_runner._dispatch_plan_changes,
        OwnershipError=RuntimeError,
        CapabilityError=CapabilityError,
        EXIT_CAPABILITY=2,
        Change=Change,
        ChangeKind=ChangeKind,
        core_build_plan=core_build_plan,
        _echo_capability_error=lambda *_a: None,
    )

    plan = cli_build_plan(runtime, ctx, Path("m.yaml"), allow_delete=False)  # type: ignore[arg-type]
    assert plan._k8s_eso_live_bindings == {
        "ClusterSecretStore:keeper-prod": ("uid-store-cli", "12"),
        "ExternalSecret:apps/app-secret": ("uid-secret-cli", "33"),
    }
