"""Offline ownership, precondition binding, and scoped apply tests for K8sEsoProvider."""

from __future__ import annotations

import copy
import json
import os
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


@pytest.fixture(autouse=True)
def _stub_kubectl_resolver(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        k8s_eso_provider,
        "resolve_safe_keeper_executable",
        lambda _name: "kubectl",
    )


def _write_fd(fd: Any, content: str | bytes | None) -> None:
    if not isinstance(fd, int) or not content:
        return
    data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    view = memoryview(data)
    written = 0
    while written < len(view):
        written += os.write(fd, view[written:])


def _patch_kubectl_exec(monkeypatch: pytest.MonkeyPatch, fake_run: Any) -> list[list[str]]:
    """Inject a fake kubectl transport through UserCommandExec on POSIX and Windows."""
    resolved_calls: list[list[str]] = []

    def fake_resolve(argv: list[str], **_kwargs: Any) -> list[str]:
        cmd = list(argv)
        resolved_calls.append(cmd)
        return cmd

    def fake_exec_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[Any]:
        result = fake_run(cmd, **kwargs)
        stdout_fd = kwargs.get("stdout")
        stderr_fd = kwargs.get("stderr")
        _write_fd(stdout_fd, result.stdout)
        _write_fd(stderr_fd, result.stderr)
        if isinstance(stdout_fd, int) or isinstance(stderr_fd, int):
            return subprocess.CompletedProcess(
                result.args,
                result.returncode,
                stdout=None if isinstance(stdout_fd, int) else result.stdout,
                stderr=None if isinstance(stderr_fd, int) else result.stderr,
            )
        return result

    monkeypatch.setattr(k8s_eso_provider.km_exec.UserCommandExec, "resolve_and_audit", fake_resolve)
    monkeypatch.setattr(k8s_eso_provider.km_exec.UserCommandExec, "run", fake_exec_run)
    return resolved_calls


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
                            "keeper_uid_ref": "CCCCCCCCCCCCCCCCCCCCCQ",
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
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"items": live_items.get("secret", [])}),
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
    resolved_calls = _patch_kubectl_exec(
        monkeypatch,
        _make_fake_kubectl(
            {"clustersecretstore": [foreign_store], "externalsecret": []},
            calls=calls,
            rendered_docs=rendered_docs,
        ),
    )

    provider = K8sEsoProvider()
    with pytest.raises(CapabilityError, match=OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION):
        provider.plan(manifest_a)
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in calls)
    assert resolved_calls == calls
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
    resolved_calls.clear()
    with pytest.raises(CapabilityError, match=OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION):
        provider.apply(forged_plan, dry_run=False)
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in calls)
    assert resolved_calls == calls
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
    live_secret_planned["spec"]["data"][0]["remoteRef"]["key"] = "old-key"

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
    resolved_calls = _patch_kubectl_exec(
        monkeypatch,
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in calls)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in calls)
    assert resolved_calls == calls
    assert [(c.kind, c.uid_ref) for c in plan.changes] == [
        (ChangeKind.NOOP, "ClusterSecretStore:keeper-prod"),
        (ChangeKind.UPDATE, "ExternalSecret:apps/app-secret"),
    ]

    live_state["externalsecret"] = [live_secret_raced]
    calls.clear()
    resolved_calls.clear()
    with pytest.raises(CapabilityError, match="changed since plan"):
        provider.apply(plan, dry_run=False)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in calls)
    assert resolved_calls == calls
    assert not any("apply" in cmd for cmd in calls)
    assert rendered_docs == []


def test_apply_refuses_update_without_complete_live_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_secret = _live_copy(desired[1], uid="uid-secret-1", resource_version="20")
    live_secret["spec"]["data"][0]["remoteRef"]["key"] = "old-key"

    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    resolved_calls = _patch_kubectl_exec(
        monkeypatch,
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

    with pytest.raises(
        CapabilityError,
        match=r"pre-apply verification failed for ExternalSecret",
    ):
        K8sEsoProvider().apply(plan, dry_run=False)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in calls)
    assert resolved_calls == calls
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
    resolved_calls = _patch_kubectl_exec(
        monkeypatch,
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in calls)
    assert resolved_calls == calls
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
    resolved_calls.clear()

    with pytest.raises(CapabilityError, match="already exists before CREATE"):
        provider.apply(plan, dry_run=False)
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in calls)
    assert resolved_calls == calls
    assert not any("apply" in cmd for cmd in calls)
    assert rendered_docs == []


def test_apply_sends_only_changed_owned_resource_with_bound_resource_version(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_store = _live_copy(desired[0], uid="uid-store-1", resource_version="10")
    live_secret = _live_copy(desired[1], uid="uid-secret-1", resource_version="25")
    live_secret["spec"]["data"][0]["remoteRef"]["key"] = "old-key"

    live_state = {
        "clustersecretstore": [live_store],
        "externalsecret": [live_secret],
    }
    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    resolved_calls = _patch_kubectl_exec(
        monkeypatch,
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert resolved_calls == calls
    assert [(c.kind, c.uid_ref, c.keeper_uid) for c in plan.changes] == [
        (ChangeKind.NOOP, "ClusterSecretStore:keeper-prod", "uid-store-1"),
        (ChangeKind.UPDATE, "ExternalSecret:apps/app-secret", "uid-secret-1"),
    ]
    assert plan._k8s_eso_live_bindings == {
        "ClusterSecretStore:keeper-prod": ("uid-store-1", "10"),
        "ExternalSecret:apps/app-secret": ("uid-secret-1", "25"),
    }

    calls.clear()
    resolved_calls.clear()
    outcomes = provider.apply(plan, dry_run=False)

    apply_calls = [cmd for cmd in calls if "apply" in cmd]
    assert len(apply_calls) == 1
    assert resolved_calls == calls
    # Expect 5 reads: clustersecretstore, externalsecret, secret (C315),
    # store re-read before ES write (C329), and post-apply ES readback (042).
    assert len([cmd for cmd in calls if "get" in cmd]) == 5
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
    resolved_calls = _patch_kubectl_exec(
        monkeypatch,
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert resolved_calls == calls
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in calls)
    assert [c.kind for c in plan.changes] == [ChangeKind.NOOP, ChangeKind.NOOP]

    calls.clear()
    resolved_calls.clear()
    assert provider.apply(plan, dry_run=False) == []
    assert provider.apply(plan, dry_run=True) == []
    assert calls == []
    assert resolved_calls == []
    assert rendered_docs == []


def test_apply_refuses_when_owned_resource_disappears_or_loses_ownership_after_plan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_store = _live_copy(desired[0], uid="uid-store-1", resource_version="10")
    live_secret = _live_copy(desired[1], uid="uid-secret-1", resource_version="20")
    live_secret["spec"]["data"][0]["remoteRef"]["key"] = "old-key"

    live_state: dict[str, list[dict[str, Any]]] = {
        "clustersecretstore": [live_store],
        "externalsecret": [live_secret],
    }
    calls: list[list[str]] = []
    rendered_docs: list[dict[str, Any]] = []
    resolved_calls = _patch_kubectl_exec(
        monkeypatch,
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=rendered_docs),
    )

    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert resolved_calls == calls

    live_state["externalsecret"] = []
    calls.clear()
    resolved_calls.clear()
    with pytest.raises(
        CapabilityError,
        match=r"pre-apply verification failed for ExternalSecret",
    ):
        provider.apply(plan, dry_run=False)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in calls)
    assert resolved_calls == calls
    assert not any("apply" in cmd for cmd in calls)

    stripped = copy.deepcopy(live_secret)
    stripped["metadata"]["annotations"].pop(OWNERSHIP_MANAGED_BY_ANNOTATION, None)
    live_state["externalsecret"] = [stripped]
    calls.clear()
    resolved_calls.clear()
    with pytest.raises(CapabilityError, match=OWNERSHIP_MANAGED_BY_ANNOTATION):
        provider.apply(plan, dry_run=False)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in calls)
    assert resolved_calls == calls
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
    live_secret["spec"]["data"][0]["remoteRef"]["key"] = "old-key"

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


def test_c314_create_race_uses_kubectl_create_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A CREATE racing with a foreign same-name resource must use kubectl create and fail 409."""
    manifest = _manifest()
    foreign_store = {
        "apiVersion": "external-secrets.io/v1beta1",
        "kind": "ClusterSecretStore",
        "metadata": {"name": "keeper-prod", "uid": "foreign-uid", "resourceVersion": "5"},
        "spec": {"foreign": True},
    }
    cluster_stores: dict[str, dict[str, Any]] = {}
    write_calls: list[tuple[str, list[dict[str, Any]]]] = []
    get_count = 0

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal get_count
        if "get" in cmd and "clustersecretstore" in cmd:
            get_count += 1
            # Both plan read (#1) and pre-apply verification read (#2) see empty.
            items = list(cluster_stores.values())
            if get_count == 2:
                # Immediately after pre-apply read returns empty, a foreign actor creates it.
                cluster_stores["keeper-prod"] = copy.deepcopy(foreign_store)
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": items}), stderr=""
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "create" in cmd or "apply" in cmd:
            subcmd = "create" if "create" in cmd else "apply"
            f_idx = cmd.index("-f") + 1
            docs = list(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            write_calls.append((subcmd, docs))
            if subcmd == "apply":
                # Simulate kubectl apply overwriting the foreign object in place.
                for doc in docs:
                    if doc["kind"] == "ClusterSecretStore":
                        existing = cluster_stores.get(doc["metadata"]["name"])
                        uid = existing["metadata"]["uid"] if existing else "new-uid"
                        overwritten = copy.deepcopy(doc)
                        overwritten["metadata"]["uid"] = uid
                        cluster_stores[doc["metadata"]["name"]] = overwritten
                return subprocess.CompletedProcess(cmd, 0, stdout="applied", stderr="")
            # Kubernetes create semantics: 409 AlreadyExists without modifying existing object.
            for doc in docs:
                if (
                    doc["kind"] == "ClusterSecretStore"
                    and doc["metadata"]["name"] in cluster_stores
                ):
                    return subprocess.CompletedProcess(
                        cmd,
                        1,
                        stdout="",
                        stderr='Error from server (AlreadyExists): clustersecretstores.external-secrets.io "keeper-prod" already exists',
                    )
            return subprocess.CompletedProcess(cmd, 0, stdout="created", stderr="")
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    resolved_calls = _patch_kubectl_exec(monkeypatch, fake_run)
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in resolved_calls)
    assert [c.kind for c in plan.changes] == [ChangeKind.CREATE, ChangeKind.CREATE]

    with pytest.raises(CapabilityError, match="kubectl create failed"):
        provider.apply(plan, dry_run=False)

    assert any("create" in cmd for cmd in resolved_calls)
    assert [subcmd for subcmd, _ in write_calls] == ["create"]
    for doc in write_calls[0][1]:
        assert "resourceVersion" not in doc.get("metadata", {})
    assert cluster_stores["keeper-prod"] == foreign_store


def test_c314_mixed_create_and_update_uses_create_then_apply_with_rv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CREATE docs run via kubectl create (no rv); UPDATE docs run via kubectl apply (with rv)."""
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_secret = _live_copy(desired[1], uid="uid-es-1", resource_version="42")
    live_secret["spec"]["data"][0]["remoteRef"]["key"] = "old-key"
    live_stores: list[dict[str, Any]] = []
    write_calls: list[tuple[str, list[dict[str, Any]]]] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "get" in cmd and "clustersecretstore" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": live_stores}), stderr=""
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": [live_secret]}), stderr=""
            )
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "create" in cmd or "apply" in cmd:
            subcmd = "create" if "create" in cmd else "apply"
            f_idx = cmd.index("-f") + 1
            docs = list(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            write_calls.append((subcmd, docs))
            for doc in docs:
                if doc["kind"] == "ClusterSecretStore":
                    live_stores[:] = [_live_copy(doc, uid="store-uid-new", resource_version="10")]
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    resolved_calls = _patch_kubectl_exec(monkeypatch, fake_run)
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in resolved_calls)
    assert [(c.kind, c.uid_ref) for c in plan.changes] == [
        (ChangeKind.CREATE, "ClusterSecretStore:keeper-prod"),
        (ChangeKind.UPDATE, "ExternalSecret:apps/app-secret"),
    ]

    outcomes = provider.apply(plan, dry_run=False)
    assert [cmd[1] for cmd in resolved_calls if len(cmd) > 1 and cmd[1] in {"create", "apply"}] == [
        "create",
        "apply",
    ]
    assert [subcmd for subcmd, _ in write_calls] == ["create", "apply"]
    create_docs = write_calls[0][1]
    apply_docs = write_calls[1][1]
    assert [d["kind"] for d in create_docs] == ["ClusterSecretStore"]
    assert "resourceVersion" not in create_docs[0]["metadata"]
    assert [d["kind"] for d in apply_docs] == ["ExternalSecret"]
    assert apply_docs[0]["metadata"]["resourceVersion"] == "42"
    assert [(o.uid_ref, o.action) for o in outcomes] == [
        ("ClusterSecretStore:keeper-prod", "create"),
        ("ExternalSecret:apps/app-secret", "update"),
    ]


def test_c319_update_store_then_create_es_preserves_plan_order_and_stops_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C319: [UPDATE store, CREATE ES] runs apply(store) BEFORE create --save-config(ES)."""
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_store = _live_copy(desired[0], uid="store-uid", resource_version="42")
    live_store["spec"]["provider"]["keepersecurity"]["authRef"]["name"] = "old-config"
    live_external_secrets: list[dict[str, Any]] = []
    write_calls: list[tuple[list[str], list[dict[str, Any]]]] = []
    fail_apply = False

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "get" in cmd and "clustersecretstore" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": [live_store]}), stderr=""
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": live_external_secrets}), stderr=""
            )
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "create" in cmd or "apply" in cmd:
            f_idx = cmd.index("-f") + 1
            docs = list(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            write_calls.append((list(cmd), docs))
            if fail_apply and "apply" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="store update failed")
            if "create" in cmd:
                for doc in docs:
                    if doc.get("kind") == "ExternalSecret":
                        live_external_secrets.append(
                            _live_copy(doc, uid="es-uid-created", resource_version="1")
                        )
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    resolved_calls = _patch_kubectl_exec(monkeypatch, fake_run)
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in resolved_calls)
    assert [(c.kind, c.uid_ref) for c in plan.ordered()] == [
        (ChangeKind.UPDATE, "ClusterSecretStore:keeper-prod"),
        (ChangeKind.CREATE, "ExternalSecret:apps/app-secret"),
    ]

    outcomes = provider.apply(plan, dry_run=False)
    assert [cmd[1] for cmd in resolved_calls if len(cmd) > 1 and cmd[1] in {"create", "apply"}] == [
        "apply",
        "create",
    ]
    assert len(write_calls) == 2
    apply_cmd, apply_docs = write_calls[0]
    create_cmd, create_docs = write_calls[1]
    assert "apply" in apply_cmd
    assert [d["kind"] for d in apply_docs] == ["ClusterSecretStore"]
    assert apply_docs[0]["metadata"]["resourceVersion"] == "42"
    assert "create" in create_cmd and "--save-config" in create_cmd
    assert [d["kind"] for d in create_docs] == ["ExternalSecret"]
    assert "resourceVersion" not in create_docs[0]["metadata"]
    assert [(o.uid_ref, o.action) for o in outcomes] == [
        ("ClusterSecretStore:keeper-prod", "update"),
        ("ExternalSecret:apps/app-secret", "create"),
    ]

    # When store UPDATE fails, the dependent ES CREATE must NOT have been executed.
    write_calls.clear()
    live_external_secrets.clear()
    fail_apply = True
    with pytest.raises(CapabilityError, match="kubectl apply failed"):
        provider.apply(plan, dry_run=False)
    assert len(write_calls) == 1
    assert "apply" in write_calls[0][0]


def test_c319_create_store_then_update_es_preserves_plan_order_with_save_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C319: [CREATE store, UPDATE ES] runs create --save-config(store) BEFORE apply(ES)."""
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_secret = _live_copy(desired[1], uid="es-uid", resource_version="55")
    live_secret["spec"]["data"][0]["remoteRef"]["key"] = "old-key"
    live_stores: list[dict[str, Any]] = []
    write_calls: list[tuple[list[str], list[dict[str, Any]]]] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "get" in cmd and "clustersecretstore" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": live_stores}), stderr=""
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": [live_secret]}), stderr=""
            )
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "create" in cmd or "apply" in cmd:
            f_idx = cmd.index("-f") + 1
            docs = list(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            write_calls.append((list(cmd), docs))
            for doc in docs:
                if doc["kind"] == "ClusterSecretStore":
                    live_stores[:] = [_live_copy(doc, uid="store-uid-new", resource_version="10")]
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    resolved_calls = _patch_kubectl_exec(monkeypatch, fake_run)
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in resolved_calls)
    assert [(c.kind, c.uid_ref) for c in plan.ordered()] == [
        (ChangeKind.CREATE, "ClusterSecretStore:keeper-prod"),
        (ChangeKind.UPDATE, "ExternalSecret:apps/app-secret"),
    ]

    provider.apply(plan, dry_run=False)
    assert [cmd[1] for cmd in resolved_calls if len(cmd) > 1 and cmd[1] in {"create", "apply"}] == [
        "create",
        "apply",
    ]
    assert len(write_calls) == 2
    create_cmd, create_docs = write_calls[0]
    apply_cmd, apply_docs = write_calls[1]
    assert "create" in create_cmd and "--save-config" in create_cmd
    assert [d["kind"] for d in create_docs] == ["ClusterSecretStore"]
    assert "resourceVersion" not in create_docs[0]["metadata"]
    assert "apply" in apply_cmd
    assert [d["kind"] for d in apply_docs] == ["ExternalSecret"]
    assert apply_docs[0]["metadata"]["resourceVersion"] == "55"


def test_c329_create_store_already_exists_never_creates_dependent_es(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C329: ClusterSecretStore CREATE AlreadyExists aborts with ZERO ExternalSecret writes."""
    manifest = _manifest()
    foreign_store = {
        "apiVersion": "external-secrets.io/v1beta1",
        "kind": "ClusterSecretStore",
        "metadata": {"name": "keeper-prod", "uid": "attacker-store-uid", "resourceVersion": "7"},
        "spec": {"provider": {"fake": {"data": [{"key": "pw", "value": "spoofed"}]}}},
    }
    live_stores: list[dict[str, Any]] = []
    write_calls: list[tuple[str, list[dict[str, Any]]]] = []
    store_get_count = 0

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal store_get_count
        if "get" in cmd and "clustersecretstore" in cmd:
            store_get_count += 1
            items = list(live_stores)
            if store_get_count == 2:
                # Race: foreign store appears right after pre-apply check returns empty.
                live_stores.append(foreign_store)
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": items}), stderr=""
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "create" in cmd or "apply" in cmd:
            subcmd = "create" if "create" in cmd else "apply"
            f_idx = cmd.index("-f") + 1
            docs = list(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            write_calls.append((subcmd, docs))
            # Single-document create: store AlreadyExists fails rc=1; ES must never even be invoked.
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="",
                stderr='Error from server (AlreadyExists): clustersecretstores "keeper-prod" already exists',
            )
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    resolved_calls = _patch_kubectl_exec(monkeypatch, fake_run)
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    with pytest.raises(CapabilityError, match="kubectl create failed"):
        provider.apply(plan, dry_run=False)

    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in resolved_calls)
    assert [cmd[1] for cmd in resolved_calls if len(cmd) > 1 and cmd[1] in {"create", "apply"}] == [
        "create"
    ]
    assert len(write_calls) == 1
    assert write_calls[0][0] == "create"
    assert [d["kind"] for d in write_calls[0][1]] == ["ClusterSecretStore"]


def test_c329_update_store_rv_conflict_never_updates_dependent_es(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C329 sibling: UPDATE store RV conflict aborts singly with ZERO ExternalSecret writes."""
    manifest = _manifest()
    desired = k8s_eso_provider._desired_resources(manifest)
    live_store = _live_copy(desired[0], uid="store-uid-1", resource_version="10")
    live_store["spec"]["provider"]["keepersecurity"]["authRef"]["name"] = "old-config"
    live_secret = _live_copy(desired[1], uid="es-uid-1", resource_version="20")
    live_secret["spec"]["data"][0]["remoteRef"]["key"] = "old-key"
    write_calls: list[tuple[str, list[dict[str, Any]]]] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "get" in cmd and "clustersecretstore" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": [live_store]}), stderr=""
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": [live_secret]}), stderr=""
            )
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "create" in cmd or "apply" in cmd:
            subcmd = "create" if "create" in cmd else "apply"
            f_idx = cmd.index("-f") + 1
            docs = list(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            write_calls.append((subcmd, docs))
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr="Error from server (Conflict): resourceVersion mismatch"
            )
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    resolved_calls = _patch_kubectl_exec(monkeypatch, fake_run)
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    with pytest.raises(CapabilityError, match="kubectl apply failed"):
        provider.apply(plan, dry_run=False)

    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in resolved_calls)
    assert [cmd[1] for cmd in resolved_calls if len(cmd) > 1 and cmd[1] in {"create", "apply"}] == [
        "apply"
    ]
    assert len(write_calls) == 1
    assert write_calls[0][0] == "apply"
    assert [d["kind"] for d in write_calls[0][1]] == ["ClusterSecretStore"]


def test_c329_store_swapped_after_create_blocks_dependent_es(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C329: post-create store readback mismatch aborts before writing ExternalSecret."""
    manifest = _manifest()
    foreign_store = {
        "apiVersion": "external-secrets.io/v1beta1",
        "kind": "ClusterSecretStore",
        "metadata": {"name": "keeper-prod", "uid": "foreign-uid", "resourceVersion": "9"},
        "spec": {},
    }
    live_stores: list[dict[str, Any]] = []
    write_calls: list[tuple[str, list[dict[str, Any]]]] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "get" in cmd and "clustersecretstore" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": live_stores}), stderr=""
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "create" in cmd or "apply" in cmd:
            subcmd = "create" if "create" in cmd else "apply"
            f_idx = cmd.index("-f") + 1
            docs = list(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            write_calls.append((subcmd, docs))
            # Simulate foreign store replacing the created store before readback.
            live_stores[:] = [foreign_store]
            return subprocess.CompletedProcess(cmd, 0, stdout="created", stderr="")
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    resolved_calls = _patch_kubectl_exec(monkeypatch, fake_run)
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    with pytest.raises(CapabilityError, match="refusing to manage ClusterSecretStore"):
        provider.apply(plan, dry_run=False)

    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in resolved_calls)
    assert [cmd[1] for cmd in resolved_calls if len(cmd) > 1 and cmd[1] in {"create", "apply"}] == [
        "create"
    ]
    assert len(write_calls) == 1
    assert [d["kind"] for d in write_calls[0][1]] == ["ClusterSecretStore"]


def test_c331_migration_bridge_name_prevents_truncation_and_normalization_collisions() -> None:
    """C331: long names and normalized variants produce distinct DNS-safe (<=63 char) names."""
    import re

    from keeper_manifest.migrate.transformers.kubernetes import _eso_bridge_name

    dns_label_re = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    long_one = "a" * 59 + "-one"
    long_two = "a" * 59 + "-two"
    b1 = _eso_bridge_name(long_one)
    b2 = _eso_bridge_name(long_two)
    assert b1 != b2
    assert len(b1) <= 63 and dns_label_re.fullmatch(b1)
    assert len(b2) <= 63 and dns_label_re.fullmatch(b2)

    variants = [
        _eso_bridge_name(n)
        for n in ("app.db", "app-db", "foo_bar", "foo.bar", "Foo-Bar", "foo-bar")
    ]
    assert len(set(variants)) == len(variants)
    for v in variants:
        assert len(v) <= 63 and dns_label_re.fullmatch(v)

    assert dns_label_re.fullmatch(_eso_bridge_name("___"))


def test_c329_partial_success_recorded_when_es_fails_after_store_created(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C329: when store succeeds and dependent ES fails, error records partial_success."""
    manifest = _manifest()
    live_stores: list[dict[str, Any]] = []
    write_calls: list[tuple[str, list[dict[str, Any]]]] = []

    def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "get" in cmd and "clustersecretstore" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"items": live_stores}), stderr=""
            )
        if "get" in cmd and "externalsecret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "get" in cmd and "secret" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"items": []}), stderr="")
        if "create" in cmd:
            f_idx = cmd.index("-f") + 1
            docs = list(yaml.safe_load_all(Path(cmd[f_idx]).read_text(encoding="utf-8")))
            write_calls.append(("create", docs))
            if docs[0]["kind"] == "ClusterSecretStore":
                live_stores[:] = [_live_copy(docs[0], uid="store-uid-ok", resource_version="10")]
                return subprocess.CompletedProcess(cmd, 0, stdout="created", stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="ES create denied")
        raise AssertionError(f"unexpected kubectl command: {cmd}")

    resolved_calls = _patch_kubectl_exec(monkeypatch, fake_run)
    provider = K8sEsoProvider()
    plan = provider.plan(manifest)
    with pytest.raises(CapabilityError, match="partial apply stopped") as exc_info:
        provider.apply(plan, dry_run=False)
    assert any("get" in cmd and "clustersecretstore" in cmd for cmd in resolved_calls)
    assert [cmd[1] for cmd in resolved_calls if len(cmd) > 1 and cmd[1] in {"create", "apply"}] == [
        "create",
        "create",
    ]
    assert exc_info.value.context["partial_success"] is True
    assert exc_info.value.context["applied_uid_refs"] == ["ClusterSecretStore:keeper-prod"]
    assert "failed_uid_ref" in exc_info.value.context
    assert len(write_calls) == 2


def test_c331_provider_refuses_silent_es_retarget_unless_adopted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """C331: colliding ExternalSecret with different target_k8s_secret fails closed."""
    base = _manifest(secret_name="shared-es")
    base_desired = k8s_eso_provider._desired_resources(base)
    live_store = _live_copy(base_desired[0], uid="store-uid-1", resource_version="10")
    live_es = _live_copy(base_desired[1], uid="es-uid-1", resource_version="20")

    retargeted = K8sEsoManifestV1.model_validate(
        {
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [
                {
                    "name": "keeper-prod",
                    "ks_uid": "ksm-secret",
                    "namespace": "apps",
                    "allowed_namespaces": ["apps"],
                }
            ],
            "external_secrets": [
                {
                    "name": "shared-es",
                    "store_ref": "keeper-prod",
                    "target_k8s_secret": "different-target",  # pragma: allowlist secret
                    "adopt_existing_secret": False,
                    "data": [
                        {
                            "keeper_uid_ref": "CCCCCCCCCCCCCCCCCCCCCQ",
                            "remote_key": "password",
                            "property": "password",
                        }
                    ],
                }
            ],
        }
    )
    provider = K8sEsoProvider()
    monkeypatch.setattr(
        provider,
        "_read_live",
        lambda _m: {
            k8s_eso_provider._resource_key(base_desired[0]): live_store,
            k8s_eso_provider._resource_key(base_desired[1]): live_es,
        },
    )
    with pytest.raises(CapabilityError, match="target secret mismatch|C331"):
        provider.plan(retargeted)

    # Codex 342 / C331: adopt_existing_secret authorizes adopting a pre-existing target Secret,
    # NOT redirecting an already-managed ExternalSecret to a different spec.target.name.
    adopted = retargeted.model_copy(
        update={
            "external_secrets": [
                retargeted.external_secrets[0].model_copy(update={"adopt_existing_secret": True})
            ]
        }
    )
    with pytest.raises(CapabilityError, match="target secret mismatch|C331"):
        provider.plan(adopted)

    # Pre-apply precondition verification must also refuse retargeting with adopt_existing_secret.
    adopted_desired = k8s_eso_provider._desired_resources(adopted)
    es_obj = adopted.external_secrets[0]
    with pytest.raises(CapabilityError, match="target secret mismatch|C331"):
        k8s_eso_provider._verify_pre_apply_state(
            [
                Change(
                    kind=ChangeKind.UPDATE,
                    uid_ref="ExternalSecret:apps/shared-es",
                    resource_type="ExternalSecret",
                    title="shared-es",
                    after=adopted_desired[1],
                    manifest_name=adopted.k8s_eso_schema,
                )
            ],
            desired_by_uid_ref={"ExternalSecret:apps/shared-es": adopted_desired[1]},
            current_live={
                k8s_eso_provider._resource_key(base_desired[0]): live_store,
                k8s_eso_provider._resource_key(base_desired[1]): live_es,
            },
            manifest_identity=k8s_eso_provider._manifest_identity(adopted),
            live_bindings={"ExternalSecret:apps/shared-es": ("es-uid-1", "20")},
            es_map={("apps", "shared-es"): es_obj},
        )


def test_c398_create_refuses_duplicate_target_external_secret_when_secret_absent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Codex 398: old ES present + target Secret absent + new 24-hex ES -> fail closed."""
    legacy_manifest = _manifest(secret_name="app-db-secret")
    legacy_manifest = legacy_manifest.model_copy(
        update={
            "external_secrets": [
                legacy_manifest.external_secrets[0].model_copy(
                    update={
                        "name": "app-db-ksm",
                        "target_k8s_secret": "app-db-secret",  # pragma: allowlist secret
                    }  # pragma: allowlist secret
                )
            ]
        }
    )
    new_manifest = legacy_manifest.model_copy(
        update={
            "external_secrets": [
                legacy_manifest.external_secrets[0].model_copy(
                    update={
                        "name": "app-db-e8574e2e580bdf6458d46c94-ksm",
                        "target_k8s_secret": "app-db-secret",  # pragma: allowlist secret
                    }
                )
            ]
        }
    )
    legacy_desired = k8s_eso_provider._desired_resources(legacy_manifest)
    new_desired = k8s_eso_provider._desired_resources(new_manifest)
    live_store = _live_copy(legacy_desired[0], uid="store-uid-1", resource_version="10")
    old_es = _live_copy(legacy_desired[1], uid="old-es-uid-99", resource_version="20")
    live_state: dict[str, list[dict[str, Any]]] = {
        "clustersecretstore": [live_store],
        "externalsecret": [old_es],
    }
    calls: list[list[str]] = []
    resolved_calls = _patch_kubectl_exec(
        monkeypatch,
        _make_fake_kubectl(live_state, calls=calls, rendered_docs=[]),
    )

    provider = K8sEsoProvider()
    # 1. plan() must fail closed with exact conflicting ES uid/name even with Secret absent.
    with pytest.raises(
        CapabilityError,
        match=r"apps/app-db-ksm \(uid=old-es-uid-99\).*apps/app-db-secret.*398",
    ):
        provider.plan(new_manifest)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in calls)
    assert resolved_calls == calls

    # 2. _verify_pre_apply_state() must fail closed even on a synthetic CREATE plan.
    new_es_doc = new_desired[1]
    create_change = Change(
        kind=ChangeKind.CREATE,
        uid_ref="ExternalSecret:apps/app-db-e8574e2e580bdf6458d46c94-ksm",
        resource_type="ExternalSecret",
        title="app-db-e8574e2e580bdf6458d46c94-ksm",
        after=new_es_doc,
        manifest_name=new_manifest.k8s_eso_schema,
    )
    with pytest.raises(
        CapabilityError,
        match=r"apps/app-db-ksm \(uid=old-es-uid-99\).*398",
    ):
        k8s_eso_provider._verify_pre_apply_state(
            [create_change],
            desired_by_uid_ref={create_change.uid_ref: new_es_doc},
            current_live={
                k8s_eso_provider._resource_key(live_store): live_store,
                k8s_eso_provider._resource_key(old_es): old_es,
            },
            live_bindings={},
            manifest_identity=k8s_eso_provider._manifest_identity(new_manifest),
        )

    # 3. apply() must also fail closed immediately before kubectl create when the old ES
    # appears between plan() and kubectl create (target Secret absent throughout).
    live_state["externalsecret"] = []
    monkeypatch.setattr(provider, "_read_live_secrets", lambda _ns: {})
    clean_plan = provider.plan(new_manifest)
    live_state["externalsecret"] = [old_es]
    calls.clear()
    resolved_calls.clear()
    with pytest.raises(
        CapabilityError,
        match=r"apps/app-db-ksm \(uid=old-es-uid-99\).*398",
    ):
        provider.apply(clean_plan, dry_run=False)
    assert any("get" in cmd and "externalsecret" in cmd for cmd in calls)
    assert resolved_calls == calls
    assert not any("create" in cmd for cmd in calls)

    # 4. Also catches legacy ES whose spec.target.name is omitted (defaults to metadata.name).
    implicit_target_es = {
        "apiVersion": "external-secrets.io/v1beta1",
        "kind": "ExternalSecret",
        "metadata": {"name": "app-db-secret", "namespace": "apps", "uid": "implicit-uid-7"},
        "spec": {"target": {}},
    }
    with pytest.raises(
        CapabilityError,
        match=r"apps/app-db-secret \(uid=implicit-uid-7\).*398",
    ):
        k8s_eso_provider._assert_no_duplicate_target_external_secret(
            new_es_doc,
            {("ExternalSecret", "apps", "app-db-secret"): implicit_target_es},
            context="plan CREATE",
        )
