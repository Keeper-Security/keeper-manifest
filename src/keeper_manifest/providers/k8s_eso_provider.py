"""Kubernetes External Secrets Operator delivery provider."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TypeGuard

import yaml

from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord, Provider
from keeper_manifest.core.models_k8s_eso import ExternalSecret, K8sEsoManifestV1
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.integrations.k8s import (
    generate_cluster_secret_store,
    generate_external_secret,
)

_KUBECTL_TIMEOUT_SECONDS = 120
_KUBECONFIG_ENV = "KEEPER_MANIFEST_KUBECONFIG"

OWNERSHIP_LABEL_KEY = "app.kubernetes.io/managed-by"
OWNERSHIP_MANAGED_BY_VALUE = "keeper-manifest"
OWNERSHIP_MANAGED_BY_ANNOTATION = "keeper-manifest.keepersecurity.com/managed-by"
OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION = "keeper-manifest.keepersecurity.com/manifest-identity"
OWNERSHIP_UID_REF_ANNOTATION = "keeper-manifest.keepersecurity.com/uid-ref"
_OWNERSHIP_ANNOTATIONS = (
    OWNERSHIP_MANAGED_BY_ANNOTATION,
    OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION,
    OWNERSHIP_UID_REF_ANNOTATION,
)


def _kubectl_command_and_env(*args: str) -> tuple[list[str], dict[str, str]]:
    """Build ``kubectl`` argv and env honoring ``KEEPER_MANIFEST_KUBECONFIG``.

    Scrubs ``KEEPER_*`` secret environment variables from the child process
    (keeping ``KUBECONFIG`` and non-Keeper auth-plugin variables). When
    ``KEEPER_MANIFEST_KUBECONFIG`` is set in the environment, fail closed if it
    is empty, starts with ``-``, is a symlink/junction, or does not point to an
    existing regular file, and pass both ``--kubeconfig <path>`` and
    ``KUBECONFIG=<path>`` so ``kubectl`` cannot fall back to an ambient cluster
    configuration.
    """
    raw = os.environ.get(_KUBECONFIG_ENV)
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("KEEPER_")}
    if raw is None:
        return ["kubectl", *args], env
    cleaned = raw.strip()
    if not cleaned:
        raise CapabilityError(
            reason=f"{_KUBECONFIG_ENV} is set but empty",
            next_action=f"set {_KUBECONFIG_ENV} to an existing kubeconfig file path or unset it",
            resource_type="keeper-k8s-eso.v1",
        )
    if cleaned.startswith("-"):
        raise CapabilityError(
            reason=f"{_KUBECONFIG_ENV} must not start with '-'",
            next_action=f"set {_KUBECONFIG_ENV} to a valid kubeconfig file path or unset it",
            resource_type="keeper-k8s-eso.v1",
        )
    kubeconfig_path = Path(cleaned).expanduser()
    is_junction = getattr(kubeconfig_path, "is_junction", None)
    if kubeconfig_path.is_symlink() or (callable(is_junction) and is_junction()):
        raise CapabilityError(
            reason=f"{_KUBECONFIG_ENV} must not be a symlink or junction: {kubeconfig_path}",
            next_action=f"point {_KUBECONFIG_ENV} at a regular kubeconfig file or unset it",
            resource_type="keeper-k8s-eso.v1",
        )
    try:
        st = os.lstat(kubeconfig_path)
    except OSError as exc:
        raise CapabilityError(
            reason=f"{_KUBECONFIG_ENV} path does not exist or is not accessible: {kubeconfig_path}",
            next_action=f"point {_KUBECONFIG_ENV} at a valid kubeconfig file or unset it",
            resource_type="keeper-k8s-eso.v1",
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise CapabilityError(
            reason=f"{_KUBECONFIG_ENV} path must be a regular file: {kubeconfig_path}",
            next_action=f"point {_KUBECONFIG_ENV} at a regular kubeconfig file or unset it",
            resource_type="keeper-k8s-eso.v1",
        )
    resolved = str(kubeconfig_path)
    env["KUBECONFIG"] = resolved
    return ["kubectl", "--kubeconfig", resolved, *args], env


class K8sEsoProvider(Provider):
    """Render ESO resources and deliver them with ``kubectl apply``."""

    def discover(self) -> list[LiveRecord]:
        """Keeper Manifest plan routing uses :meth:`plan`; generic discovery is empty."""
        return []

    def plan(self, manifest: K8sEsoManifestV1) -> Plan:
        """Diff desired ESO resources against live Kubernetes resources.

        Existing resources must carry matching Keeper Manifest ownership labels
        and annotations (including manifest identity and ``uid_ref``).
        """
        manifest_identity = _manifest_identity(manifest)
        desired = _desired_resources(manifest)
        try:
            live = self._read_live(manifest)
        except FileNotFoundError:
            live = {}

        changes: list[Change] = []
        order: list[str] = []
        live_bindings: dict[str, tuple[str, str]] = {}
        for desired_resource in desired:
            key = _resource_key(desired_resource)
            uid_ref = _resource_uid_ref(desired_resource)
            order.append(uid_ref)
            before = live.get(key)
            if before is None:
                changes.append(
                    Change(
                        kind=ChangeKind.CREATE,
                        uid_ref=uid_ref,
                        resource_type=str(desired_resource["kind"]),
                        title=str(desired_resource["metadata"]["name"]),
                        after=desired_resource,
                        manifest_name=manifest.k8s_eso_schema,
                    )
                )
                continue

            _assert_live_ownership(
                before,
                expected_manifest_identity=manifest_identity,
                expected_uid_ref=uid_ref,
                key=key,
            )
            live_uid, live_rv = _extract_live_binding(before)
            live_bindings[uid_ref] = (live_uid, live_rv)
            normalized_before = _normalize_resource(before)
            if normalized_before == desired_resource:
                changes.append(
                    Change(
                        kind=ChangeKind.NOOP,
                        uid_ref=uid_ref,
                        resource_type=str(desired_resource["kind"]),
                        title=str(desired_resource["metadata"]["name"]),
                        keeper_uid=live_uid or None,
                        before=normalized_before,
                        after=desired_resource,
                        reason="Kubernetes resource matches desired manifest",
                        manifest_name=manifest.k8s_eso_schema,
                    )
                )
            else:
                changes.append(
                    Change(
                        kind=ChangeKind.UPDATE,
                        uid_ref=uid_ref,
                        resource_type=str(desired_resource["kind"]),
                        title=str(desired_resource["metadata"]["name"]),
                        keeper_uid=live_uid or _live_identifier(normalized_before),
                        before=normalized_before,
                        after=desired_resource,
                        manifest_name=manifest.k8s_eso_schema,
                    )
                )

        plan = build_plan(manifest.k8s_eso_schema, changes, order)
        plan._k8s_eso_manifest = manifest
        plan._k8s_eso_live_bindings = live_bindings
        return plan

    def apply(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Apply only approved ``CREATE``/``UPDATE`` ESO resources via ``kubectl apply``.

        For non-dry-run applies, live state is re-read immediately before
        invoking ``kubectl apply`` to verify ownership, absence of ``CREATE``
        collisions, and unchanged live ``uid`` / ``resourceVersion`` bindings
        for every ``UPDATE``.
        """
        manifest = getattr(plan, "_k8s_eso_manifest", None)
        if not isinstance(manifest, K8sEsoManifestV1):
            manifest = _manifest_from_plan(plan)
        try:
            desired = _desired_resources(manifest)
        except ValueError as exc:
            raise CapabilityError(
                reason=str(exc),
                next_action=(
                    "declare a non-empty allowed_namespaces list or explicit "
                    "allow_cluster_wide: true on every eso_store"
                ),
                resource_type="keeper-k8s-eso.v1",
            ) from exc

        actionable = [
            change
            for change in plan.ordered()
            if change.kind in (ChangeKind.CREATE, ChangeKind.UPDATE)
        ]
        if not actionable:
            return []

        desired_by_uid_ref = {_resource_uid_ref(row): row for row in desired}
        for change in actionable:
            uid_ref = change.uid_ref or ""
            if uid_ref not in desired_by_uid_ref:
                raise CapabilityError(
                    reason=f"plan references unknown K8s ESO resource {uid_ref!r}",
                    next_action="rebuild the plan with K8sEsoProvider.plan(manifest)",
                    resource_type="keeper-k8s-eso.v1",
                )

        manifest_identity = _manifest_identity(manifest)
        raw_bindings = getattr(plan, "_k8s_eso_live_bindings", None)
        live_bindings = raw_bindings if isinstance(raw_bindings, Mapping) else {}

        if not dry_run:
            try:
                current_live = self._read_live(manifest)
            except FileNotFoundError as exc:
                raise CapabilityError(
                    reason="kubectl not found",
                    next_action="install kubectl or use --dry-run",
                    resource_type="keeper-k8s-eso.v1",
                ) from exc
            _verify_pre_apply_state(
                actionable,
                desired_by_uid_ref=desired_by_uid_ref,
                current_live=current_live,
                live_bindings=live_bindings,
                manifest_identity=manifest_identity,
            )

        resources_to_apply: list[dict[str, Any]] = []
        for change in actionable:
            uid_ref = change.uid_ref or ""
            doc = copy.deepcopy(desired_by_uid_ref[uid_ref])
            if change.kind is ChangeKind.UPDATE:
                binding = live_bindings.get(uid_ref)
                expected_rv = binding[1] if _is_valid_binding_pair(binding) else ""
                if expected_rv:
                    doc["metadata"]["resourceVersion"] = expected_rv
            resources_to_apply.append(doc)

        kubectl_args = ["apply"]
        if dry_run:
            kubectl_args.append("--dry-run=client")
        command, kubectl_env = _kubectl_command_and_env(*kubectl_args)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".yaml", delete=False, encoding="utf-8"
        ) as tmp:
            os.chmod(tmp.name, 0o600)
            yaml.safe_dump_all(resources_to_apply, tmp, sort_keys=False)
            tmp_path = Path(tmp.name)
        os.chmod(tmp_path, 0o600)
        try:
            subprocess.run(
                [*command, "-f", str(tmp_path)],
                check=True,
                text=True,
                env=kubectl_env,
                timeout=_KUBECTL_TIMEOUT_SECONDS,
            )

        except FileNotFoundError as exc:
            raise CapabilityError(
                reason="kubectl not found",
                next_action="install kubectl or use --dry-run",
                resource_type="keeper-k8s-eso.v1",
            ) from exc
        except subprocess.CalledProcessError as exc:
            raise CapabilityError(
                reason=f"kubectl apply failed with exit code {exc.returncode}",
                next_action="inspect kubectl stderr and cluster/ESO CRD availability",
                resource_type="keeper-k8s-eso.v1",
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise CapabilityError(
                reason=f"kubectl apply timed out after {_KUBECTL_TIMEOUT_SECONDS}s",
                next_action="inspect cluster/API server availability and retry",
                resource_type="keeper-k8s-eso.v1",
            ) from exc
        finally:
            tmp_path.unlink(missing_ok=True)

        return [
            ApplyOutcome(
                uid_ref=change.uid_ref or "",
                keeper_uid=change.keeper_uid or "",
                action=change.kind.value,
                details={"dry_run": dry_run, "tool": "kubectl"},
            )
            for change in actionable
        ]

    def apply_plan(self, plan: Plan, *, dry_run: bool = False) -> list[ApplyOutcome]:
        """Provider protocol alias for :meth:`apply`."""
        return self.apply(plan, dry_run=dry_run)

    @staticmethod
    def offline_plan(manifest: K8sEsoManifestV1) -> Plan:
        """Build a plan treating all desired resources as new without invoking kubectl.

        Used by the mock provider path so that ``--provider mock`` is fully
        in-memory: no live-discovery subprocess, all resources plan as CREATE.
        """
        desired = _desired_resources(manifest)
        changes = [
            Change(
                kind=ChangeKind.CREATE,
                uid_ref=_resource_uid_ref(r),
                resource_type=str(r["kind"]),
                title=str(r["metadata"]["name"]),
                after=r,
                manifest_name=manifest.k8s_eso_schema,
            )
            for r in desired
        ]
        order = [_resource_uid_ref(r) for r in desired]
        plan = build_plan(manifest.k8s_eso_schema, changes, order)
        plan._k8s_eso_manifest = manifest
        plan._k8s_eso_live_bindings = {}
        return plan

    def unsupported_capabilities(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """Kubernetes delivery is handled by this provider."""
        return []

    def check_tenant_bindings(self, manifest: object = None) -> list[str]:  # noqa: ARG002
        """No Keeper tenant bindings are checked by the Kubernetes provider."""
        return []

    def _read_live(self, manifest: K8sEsoManifestV1) -> dict[tuple[str, str, str], dict[str, Any]]:
        live: dict[tuple[str, str, str], dict[str, Any]] = {}
        live.update(self._read_live_cluster_secret_stores())
        for namespace in _external_secret_namespaces(manifest):
            live.update(self._read_live_external_secrets(namespace))
        return live

    def _read_live_cluster_secret_stores(self) -> dict[tuple[str, str, str], dict[str, Any]]:
        command, kubectl_env = _kubectl_command_and_env("get", "clustersecretstore", "-o", "json")
        try:
            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                env=kubectl_env,
                timeout=_KUBECTL_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as exc:
            raise CapabilityError(
                reason=f"kubectl get clustersecretstore timed out after {_KUBECTL_TIMEOUT_SECONDS}s",
                next_action="inspect cluster/API server availability and retry",
                resource_type="keeper-k8s-eso.v1",
            ) from exc
        if result.returncode != 0:
            raise CapabilityError(
                reason=f"kubectl get clustersecretstore failed with exit code {result.returncode}",
                next_action="inspect kubectl stderr and cluster/ESO CRD availability",
                resource_type="keeper-k8s-eso.v1",
            )
        return _items_by_key(json.loads(result.stdout or "{}"))

    def _read_live_external_secrets(
        self,
        namespace: str,
    ) -> dict[tuple[str, str, str], dict[str, Any]]:
        command, kubectl_env = _kubectl_command_and_env(
            "get", "externalsecret", "-n", namespace, "-o", "json"
        )
        try:
            result = subprocess.run(
                command,
                check=False,
                capture_output=True,
                text=True,
                env=kubectl_env,
                timeout=_KUBECTL_TIMEOUT_SECONDS,
            )
        except subprocess.TimeoutExpired as exc:
            raise CapabilityError(
                reason=(
                    f"kubectl get externalsecret -n {namespace} timed out "
                    f"after {_KUBECTL_TIMEOUT_SECONDS}s"
                ),
                next_action="inspect cluster/API server availability and retry",
                resource_type="keeper-k8s-eso.v1",
            ) from exc
        if result.returncode != 0:
            raise CapabilityError(
                reason=(
                    f"kubectl get externalsecret -n {namespace} failed "
                    f"with exit code {result.returncode}"
                ),
                next_action="inspect kubectl stderr and cluster/ESO CRD availability",
                resource_type="keeper-k8s-eso.v1",
            )
        return _items_by_key(json.loads(result.stdout or "{}"))


def k8s_eso_apply_order(manifest: K8sEsoManifestV1) -> list[str]:
    """Return uid_ref ordering for CLI plan/apply (matches :meth:`K8sEsoProvider.plan`)."""
    return [_resource_uid_ref(resource) for resource in _desired_resources(manifest)]


def _manifest_identity(manifest: K8sEsoManifestV1) -> str:
    """Return a deterministic SHA-256 identity derived from manifest schema and store scope."""
    payload = {
        "schema": manifest.k8s_eso_schema,
        "stores": sorted((store.name, store.namespace) for store in manifest.eso_stores),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()[:24]}"


def _stamp_ownership(
    resource: dict[str, Any],
    *,
    manifest_identity: str,
    uid_ref: str,
) -> dict[str, Any]:
    stamped = copy.deepcopy(resource)
    metadata = dict(stamped.get("metadata") or {})
    labels = (
        dict(metadata.get("labels") or {}) if isinstance(metadata.get("labels"), Mapping) else {}
    )
    annotations = (
        dict(metadata.get("annotations") or {})
        if isinstance(metadata.get("annotations"), Mapping)
        else {}
    )
    labels[OWNERSHIP_LABEL_KEY] = OWNERSHIP_MANAGED_BY_VALUE
    annotations[OWNERSHIP_MANAGED_BY_ANNOTATION] = OWNERSHIP_MANAGED_BY_VALUE
    annotations[OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION] = manifest_identity
    annotations[OWNERSHIP_UID_REF_ANNOTATION] = uid_ref
    metadata["labels"] = labels
    metadata["annotations"] = annotations
    stamped["metadata"] = metadata
    return stamped


def _desired_resources(manifest: K8sEsoManifestV1) -> list[dict[str, Any]]:
    manifest_identity = _manifest_identity(manifest)
    stores = [generate_cluster_secret_store(store) for store in manifest.eso_stores]
    external_secrets = [
        _external_secret_with_namespace(secret, manifest) for secret in manifest.external_secrets
    ]
    out: list[dict[str, Any]] = []
    for row in [*stores, *external_secrets]:
        uid_ref = _resource_uid_ref(row)
        stamped = _stamp_ownership(row, manifest_identity=manifest_identity, uid_ref=uid_ref)
        out.append(_normalize_resource(stamped))
    return out


def _external_secret_with_namespace(
    secret: ExternalSecret,
    manifest: K8sEsoManifestV1,
) -> dict[str, Any]:
    rendered = generate_external_secret(secret)
    store = next(store for store in manifest.eso_stores if store.name == secret.store_ref)
    metadata = dict(rendered.get("metadata") or {})
    metadata["namespace"] = secret.namespace or store.namespace
    rendered["metadata"] = metadata
    return rendered


def _external_secret_namespaces(manifest: K8sEsoManifestV1) -> list[str]:
    stores_by_name = {store.name: store for store in manifest.eso_stores}
    namespaces = {
        secret.namespace or stores_by_name[secret.store_ref].namespace
        for secret in manifest.external_secrets
        if secret.store_ref in stores_by_name
    }
    return sorted(namespaces)


def _items_by_key(payload: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
    out: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in payload.get("items") or []:
        if not isinstance(item, dict):
            continue
        retained = _retain_live_resource(item)
        out[_resource_key(retained)] = retained
    return out


def _retain_live_resource(resource: dict[str, Any]) -> dict[str, Any]:
    """Retain fields needed for ownership checks and optimistic concurrency."""
    raw_metadata = resource.get("metadata")
    retained_metadata: dict[str, Any] = {}
    if isinstance(raw_metadata, Mapping):
        for field_name in ("name", "namespace", "uid", "resourceVersion", "labels", "annotations"):
            if field_name in raw_metadata and raw_metadata[field_name] is not None:
                retained_metadata[field_name] = copy.deepcopy(raw_metadata[field_name])
    return {
        "apiVersion": resource.get("apiVersion"),
        "kind": resource.get("kind"),
        "metadata": retained_metadata,
        "spec": copy.deepcopy(resource.get("spec") or {}),
    }


def _normalize_resource(resource: dict[str, Any]) -> dict[str, Any]:
    """Return a comparison view retaining ownership markers and ignoring server fields."""
    raw_metadata = resource.get("metadata")
    metadata = dict(raw_metadata) if isinstance(raw_metadata, Mapping) else {}
    normalized_metadata: dict[str, Any] = {"name": metadata.get("name")}
    if metadata.get("namespace"):
        normalized_metadata["namespace"] = metadata["namespace"]

    labels = metadata.get("labels")
    if isinstance(labels, Mapping) and OWNERSHIP_LABEL_KEY in labels:
        normalized_metadata["labels"] = {OWNERSHIP_LABEL_KEY: labels[OWNERSHIP_LABEL_KEY]}

    annotations = metadata.get("annotations")
    if isinstance(annotations, Mapping):
        kept_annotations = {
            key: annotations[key] for key in _OWNERSHIP_ANNOTATIONS if key in annotations
        }
        if kept_annotations:
            normalized_metadata["annotations"] = kept_annotations

    return {
        "apiVersion": resource.get("apiVersion"),
        "kind": resource.get("kind"),
        "metadata": normalized_metadata,
        "spec": copy.deepcopy(resource.get("spec") or {}),
    }


def _extract_live_binding(resource: dict[str, Any]) -> tuple[str, str]:
    metadata = resource.get("metadata")
    if not isinstance(metadata, Mapping):
        return ("", "")
    uid = metadata.get("uid")
    rv = metadata.get("resourceVersion")
    return (
        uid.strip() if isinstance(uid, str) else "",
        rv.strip() if isinstance(rv, str) else "",
    )


def _is_valid_binding_pair(binding: Any) -> TypeGuard[tuple[str, str]]:
    return (
        isinstance(binding, tuple)
        and len(binding) == 2
        and isinstance(binding[0], str)
        and isinstance(binding[1], str)
    )


def _resource_label(key: tuple[str, str, str]) -> str:
    kind, namespace, name = key
    if namespace:
        return f"{kind}:{namespace}/{name}"
    return f"{kind}:{name}"


def _assert_live_ownership(
    live_resource: dict[str, Any],
    *,
    expected_manifest_identity: str,
    expected_uid_ref: str,
    key: tuple[str, str, str],
) -> None:
    """Fail closed unless a live resource carries matching Keeper Manifest ownership markers."""
    label = _resource_label(key)
    next_action = (
        "remove or rename the existing Kubernetes resource, or ensure its ownership "
        "labels and annotations match this Keeper Manifest"
    )
    metadata = live_resource.get("metadata")
    if not isinstance(metadata, Mapping):
        raise CapabilityError(
            reason=f"refusing to manage {label}: live resource is missing metadata",
            next_action=next_action,
            resource_type="keeper-k8s-eso.v1",
        )

    labels = metadata.get("labels")
    if not isinstance(labels, Mapping) or labels.get(OWNERSHIP_LABEL_KEY) != (
        OWNERSHIP_MANAGED_BY_VALUE
    ):
        raise CapabilityError(
            reason=(
                f"refusing to manage {label}: missing or mismatched ownership label "
                f"{OWNERSHIP_LABEL_KEY}"
            ),
            next_action=next_action,
            resource_type="keeper-k8s-eso.v1",
        )

    annotations = metadata.get("annotations")
    if not isinstance(annotations, Mapping):
        raise CapabilityError(
            reason=f"refusing to manage {label}: missing Keeper Manifest ownership annotations",
            next_action=next_action,
            resource_type="keeper-k8s-eso.v1",
        )

    expected_annotations = (
        (OWNERSHIP_MANAGED_BY_ANNOTATION, OWNERSHIP_MANAGED_BY_VALUE),
        (OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION, expected_manifest_identity),
        (OWNERSHIP_UID_REF_ANNOTATION, expected_uid_ref),
    )
    for ann_key, expected_val in expected_annotations:
        if annotations.get(ann_key) != expected_val:
            raise CapabilityError(
                reason=(
                    f"refusing to manage {label}: missing or mismatched ownership annotation "
                    f"{ann_key}"
                ),
                next_action=next_action,
                resource_type="keeper-k8s-eso.v1",
            )


def _verify_pre_apply_state(
    actionable: list[Change],
    *,
    desired_by_uid_ref: dict[str, dict[str, Any]],
    current_live: dict[tuple[str, str, str], dict[str, Any]],
    live_bindings: Mapping[str, Any],
    manifest_identity: str,
) -> None:
    """Re-verify ownership, absence of CREATE collisions, and live bindings before apply."""
    for change in actionable:
        uid_ref = change.uid_ref or ""
        desired_resource = desired_by_uid_ref[uid_ref]
        key = _resource_key(desired_resource)
        label = _resource_label(key)
        current = current_live.get(key)

        if change.kind is ChangeKind.CREATE:
            if current is not None:
                raise CapabilityError(
                    reason=(
                        f"pre-apply verification failed for {label}: "
                        "resource already exists before CREATE"
                    ),
                    next_action="re-run plan and inspect the existing Kubernetes resource",
                    resource_type="keeper-k8s-eso.v1",
                )
            continue

        if current is None:
            raise CapabilityError(
                reason=(
                    f"pre-apply verification failed for {label}: resource no longer exists "
                    "before UPDATE"
                ),
                next_action="re-run plan before applying",
                resource_type="keeper-k8s-eso.v1",
            )

        _assert_live_ownership(
            current,
            expected_manifest_identity=manifest_identity,
            expected_uid_ref=uid_ref,
            key=key,
        )
        binding = live_bindings.get(uid_ref)
        if not _is_valid_binding_pair(binding):
            raise CapabilityError(
                reason=(
                    f"pre-apply verification failed for {label}: missing reviewed live binding"
                ),
                next_action="rebuild the plan with K8sEsoProvider.plan(manifest) before applying",
                resource_type="keeper-k8s-eso.v1",
            )
        expected_uid, expected_rv = binding
        if not expected_uid or not expected_rv:
            raise CapabilityError(
                reason=(
                    f"pre-apply verification failed for {label}: incomplete live uid or "
                    "resourceVersion binding"
                ),
                next_action=(
                    "ensure live Kubernetes metadata includes uid and resourceVersion "
                    "and re-run plan"
                ),
                resource_type="keeper-k8s-eso.v1",
            )
        live_uid, live_rv = _extract_live_binding(current)
        if live_uid != expected_uid or live_rv != expected_rv:
            raise CapabilityError(
                reason=(
                    f"pre-apply verification failed for {label}: live uid or resourceVersion "
                    "changed since plan"
                ),
                next_action="re-run plan to review the latest cluster state before applying",
                resource_type="keeper-k8s-eso.v1",
            )


def _resource_key(resource: dict[str, Any]) -> tuple[str, str, str]:
    metadata = resource.get("metadata") or {}
    namespace = str(metadata.get("namespace") or "")
    return (str(resource.get("kind") or ""), namespace, str(metadata.get("name") or ""))


def _resource_uid_ref(resource: dict[str, Any]) -> str:
    kind, namespace, name = _resource_key(resource)
    if namespace:
        return f"{kind}:{namespace}/{name}"
    return f"{kind}:{name}"


def _live_identifier(resource: dict[str, Any]) -> str:
    _kind, namespace, name = _resource_key(resource)
    return f"{namespace}/{name}" if namespace else name


def _manifest_from_plan(plan: Plan) -> K8sEsoManifestV1:
    resources = [change.after for change in plan.changes if change.after]
    raise CapabilityError(
        reason="K8s ESO plan is missing source manifest",
        next_action=(
            "build plans with K8sEsoProvider.plan(manifest) before calling apply"
            if resources
            else "provide a non-empty K8s ESO plan"
        ),
        resource_type="keeper-k8s-eso.v1",
    )
