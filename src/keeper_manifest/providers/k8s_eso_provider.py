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

from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.boundaries.exec import resolve_safe_keeper_executable
from keeper_manifest.core.child_cwd import child_env_for_private_cwd
from keeper_manifest.core.diff import Change, ChangeKind
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.core.interfaces import ApplyOutcome, LiveRecord, Provider
from keeper_manifest.core.models_k8s_eso import ExternalSecret, K8sEsoManifestV1
from keeper_manifest.core.planner import Plan, build_plan
from keeper_manifest.integrations.k8s import (
    generate_cluster_secret_store,
    generate_external_secret,
)
from keeper_manifest.providers._gateway.executor import execute_verified_write

_KUBECTL_TIMEOUT_SECONDS = 120
_KUBECONFIG_ENV = "KEEPER_MANIFEST_KUBECONFIG"

OWNERSHIP_LABEL_KEY = "app.kubernetes.io/managed-by"
OWNERSHIP_MANAGED_BY_VALUE = "keeper-manifest"
OWNERSHIP_MANAGED_BY_ANNOTATION = "keeper-manifest.keepersecurity.com/managed-by"
OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION = "keeper-manifest.keepersecurity.com/manifest-identity"
OWNERSHIP_UID_REF_ANNOTATION = "keeper-manifest.keepersecurity.com/uid-ref"
OWNERSHIP_TARGET_SECRET_ANNOTATION = "keeper-manifest.keepersecurity.com/target-secret"  # nosec B105 -- Kubernetes annotation key name, not a secret  # pragma: allowlist secret
_OWNERSHIP_ANNOTATIONS = (
    OWNERSHIP_MANAGED_BY_ANNOTATION,
    OWNERSHIP_MANIFEST_IDENTITY_ANNOTATION,
    OWNERSHIP_UID_REF_ANNOTATION,
    OWNERSHIP_TARGET_SECRET_ANNOTATION,
)


def _kubectl_command_and_env(*args: str) -> tuple[list[str], dict[str, str]]:
    """Build ``kubectl`` argv and env honoring ``KEEPER_MANIFEST_KUBECONFIG``.

    Resolves ``kubectl`` via :func:`resolve_safe_keeper_executable` and scrubs
    ``KEEPER_*`` and ``KSM_*`` secret environment variables from the child
    process (keeping ``KUBECONFIG`` and non-Keeper auth-plugin variables). When
    ``KEEPER_MANIFEST_KUBECONFIG`` is set in the environment, fail closed if it
    is empty, starts with ``-``, is a symlink/junction, or does not point to an
    existing regular file, and pass both ``--kubeconfig <path>`` and
    ``KUBECONFIG=<path>`` so ``kubectl`` cannot fall back to an ambient cluster
    configuration.
    """
    try:
        kubectl_bin = resolve_safe_keeper_executable("kubectl")
    except (FileNotFoundError, ValueError) as exc:
        raise CapabilityError(
            reason=f"kubectl not found or refused on PATH: {exc}",
            next_action=(
                "install kubectl in a trusted directory on PATH "
                "(not a git checkout, temp dir, or venv)"
            ),
            resource_type="keeper-k8s-eso.v1",
        ) from exc
    raw = os.environ.get(_KUBECONFIG_ENV)
    env = child_env_for_private_cwd(
        {k: v for k, v in os.environ.items() if not k.upper().startswith(("KEEPER_", "KSM_"))}
    )
    if raw is None:
        return [kubectl_bin, *args], env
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
    return [kubectl_bin, "--kubeconfig", resolved, *args], env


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
                if key[0] == "ExternalSecret":
                    _assert_no_duplicate_target_external_secret(
                        desired_resource,
                        live,
                        context="plan CREATE",
                    )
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

            expected_target = (
                _es_target_secret(desired_resource) if key[0] == "ExternalSecret" else None
            )
            _assert_live_ownership(
                before,
                expected_manifest_identity=manifest_identity,
                expected_uid_ref=uid_ref,
                key=key,
                expected_target_secret=expected_target,
                allow_retarget=False,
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
        """Apply only approved ``CREATE``/``UPDATE`` ESO resources via ``kubectl``.

        Each resource executes **singly** in ``plan.ordered()`` order (never
        coalesced into multi-document ``kubectl`` batches, preventing a failed
        ``ClusterSecretStore`` write from still creating/updating a dependent
        ``ExternalSecret``; C329). ``CREATE`` runs with ``kubectl create
        --save-config`` so a late collision returns ``409 AlreadyExists`` instead
        of overwriting while preserving last-applied config. ``UPDATE`` runs
        with ``kubectl apply`` bound to verified live ``uid`` /
        ``resourceVersion``. Immediately after each store write and before each
        dependent ``ExternalSecret`` write, the store's live UID and ownership
        markers are re-read and verified.

        Note (C315): target-Secret prechecks narrow the orphan-adoption race at
        the provider level; full asynchronous race closure still requires
        cluster RBAC and admission-policy enforcement.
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
        es_map = _es_by_ns_name(manifest)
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
                es_map=es_map,
            )
            _verify_target_secrets_safe(
                manifest,
                actionable,
                desired_by_uid_ref=desired_by_uid_ref,
                reader=self._read_live_secrets,
                live_bindings=live_bindings,
            )

        def _exec_kubectl(
            subcommand: str,
            docs: list[dict[str, Any]],
            *,
            extra_args: tuple[str, ...] = (),
            label: str,
        ) -> None:
            kubectl_args = [subcommand, *extra_args]
            if dry_run:
                kubectl_args.append("--dry-run=client")
            command, kubectl_env = _kubectl_command_and_env(*kubectl_args)
            yaml_text = yaml.safe_dump_all(docs, sort_keys=False)
            with km_fs.private_temp_root(prefix="km-k8s-eso-") as tmp_root:
                tmp_path = km_fs.write_text_atomic(
                    tmp_root,
                    "resources.yaml",
                    yaml_text,
                    mode=0o600,
                    label=label,
                )
                try:
                    resolved = km_exec.UserCommandExec.resolve_and_audit(
                        [*command, "-f", str(tmp_path)]
                    )
                    proc = km_exec.UserCommandExec.run(
                        resolved,
                        env=kubectl_env,
                        timeout=_KUBECTL_TIMEOUT_SECONDS,
                    )
                    if proc.returncode != 0:
                        raise CapabilityError(
                            reason=f"kubectl {subcommand} failed with exit code {proc.returncode}",
                            next_action="inspect kubectl stderr and cluster/ESO CRD availability",
                            resource_type="keeper-k8s-eso.v1",
                        )
                except FileNotFoundError as exc:
                    raise CapabilityError(
                        reason="kubectl not found",
                        next_action="install kubectl or use --dry-run",
                        resource_type="keeper-k8s-eso.v1",
                    ) from exc
                except subprocess.CalledProcessError as exc:
                    raise CapabilityError(
                        reason=f"kubectl {subcommand} failed with exit code {exc.returncode}",
                        next_action="inspect kubectl stderr and cluster/ESO CRD availability",
                        resource_type="keeper-k8s-eso.v1",
                    ) from exc
                except subprocess.TimeoutExpired as exc:
                    raise CapabilityError(
                        reason=f"kubectl {subcommand} timed out after {_KUBECTL_TIMEOUT_SECONDS}s",
                        next_action="inspect cluster/API server availability and retry",
                        resource_type="keeper-k8s-eso.v1",
                    ) from exc

        def _verify_store_live(
            store_name: str,
            *,
            expected_uid: str = "",
            context: str,
        ) -> str:
            live_stores = self._read_live_cluster_secret_stores()
            store_key = ("ClusterSecretStore", "", store_name)
            store_uid_ref = f"ClusterSecretStore:{store_name}"
            live_store = live_stores.get(store_key)
            if live_store is None:
                raise CapabilityError(
                    reason=(
                        f"{context} verification failed for {_resource_label(store_key)}: "
                        "ClusterSecretStore not found (C329)"
                    ),
                    next_action="inspect kubectl output and cluster state before retrying",
                    resource_type="keeper-k8s-eso.v1",
                )
            _assert_live_ownership(
                live_store,
                expected_manifest_identity=manifest_identity,
                expected_uid_ref=store_uid_ref,
                key=store_key,
            )
            live_store_uid, _live_store_rv = _extract_live_binding(live_store)
            if not live_store_uid:
                raise CapabilityError(
                    reason=(
                        f"{context} verification failed for {_resource_label(store_key)}: "
                        "ClusterSecretStore is missing live uid (C329)"
                    ),
                    next_action="inspect cluster state and ensure the store carries metadata.uid",
                    resource_type="keeper-k8s-eso.v1",
                )
            if expected_uid and live_store_uid != expected_uid:
                raise CapabilityError(
                    reason=(
                        f"{context} verification failed for {_resource_label(store_key)}: "
                        "ClusterSecretStore uid changed (C329)"
                    ),
                    next_action="re-run plan and inspect the ClusterSecretStore before retrying",
                    resource_type="keeper-k8s-eso.v1",
                )
            return live_store_uid

        verified_store_uids: dict[str, str] = {}
        outcomes: list[ApplyOutcome] = []
        for change in actionable:
            uid_ref = change.uid_ref or ""
            doc = copy.deepcopy(desired_by_uid_ref[uid_ref])
            doc_kind = str(doc.get("kind") or "")
            doc_name = str((doc.get("metadata") or {}).get("name") or "")

            if not dry_run and doc_kind == "ExternalSecret":
                store_ref = str(
                    ((doc.get("spec") or {}).get("secretStoreRef") or {}).get("name") or ""
                )
                if store_ref:
                    store_uid_ref = f"ClusterSecretStore:{store_ref}"
                    expected_store_uid = verified_store_uids.get(store_ref, "")
                    if not expected_store_uid:
                        store_binding = live_bindings.get(store_uid_ref)
                        if _is_valid_binding_pair(store_binding):
                            expected_store_uid = store_binding[0].strip()
                    verified_store_uids[store_ref] = _verify_store_live(
                        store_ref,
                        expected_uid=expected_store_uid,
                        context="pre-ExternalSecret",
                    )

            subcommand: str
            extra_args: tuple[str, ...]
            label: str
            if change.kind is ChangeKind.CREATE:
                doc["metadata"].pop("resourceVersion", None)
                subcommand, extra_args, label = (
                    "create",
                    ("--save-config",),
                    "k8s-eso create manifest",
                )
            else:
                binding = live_bindings.get(uid_ref)
                expected_rv = binding[1] if _is_valid_binding_pair(binding) else ""
                if expected_rv:
                    doc["metadata"]["resourceVersion"] = expected_rv
                subcommand, extra_args, label = ("apply", (), "k8s-eso apply manifest")

            # C329: apply each resource singly through the unified write-verification
            # boundary so a store failure cannot mutate dependent ES docs.
            try:
                if dry_run:
                    _exec_kubectl(subcommand, [doc], extra_args=extra_args, label=label)
                    verified_uid = ""
                else:
                    expected_uid = ""
                    if change.kind is ChangeKind.UPDATE:
                        binding = live_bindings.get(uid_ref)
                        if _is_valid_binding_pair(binding):
                            expected_uid = binding[0].strip()

                    if doc_kind == "ClusterSecretStore":

                        def _readback_store(
                            _tid: str,
                            _out: Any,
                            *,
                            bypass_cache: bool = True,  # noqa: ARG001
                            _name: str = doc_name,
                            _exp_uid: str = expected_uid,
                        ) -> str:
                            return _verify_store_live(
                                _name,
                                expected_uid=_exp_uid,
                                context="post-apply",
                            )

                        store_write_kwargs: dict[str, Any] = (
                            {"expected_id": expected_uid, "require_native_id": True}
                            if expected_uid
                            else {
                                "resolve_id_from_readback": lambda live_uid, _out: str(
                                    live_uid or ""
                                ).strip()
                            }
                        )

                        def _write_store(
                            _sc: str = subcommand,
                            _d: dict[str, Any] = doc,
                            _ea: tuple[str, ...] = extra_args,
                            _lb: str = label,
                        ) -> Any:
                            return _exec_kubectl(_sc, [_d], extra_args=_ea, label=_lb)

                        verified = execute_verified_write(
                            _write_store,
                            readback=_readback_store,
                            verify_state=lambda live_uid, _tid: (
                                str(live_uid).strip() if live_uid else False
                            ),
                            label=f"k8s-eso {subcommand} {uid_ref}",
                            resource_type="keeper-k8s-eso.v1",
                            next_action="inspect kubectl output and cluster state before retrying",
                            **store_write_kwargs,
                        )
                        verified_uid = str(verified.target_id)
                        verified_store_uids[doc_name] = verified_uid
                    else:
                        doc_ns = str((doc.get("metadata") or {}).get("namespace") or "default")
                        es_key = (doc_kind, doc_ns, doc_name)

                        def _readback_es(
                            _tid: str,
                            _out: Any,
                            *,
                            bypass_cache: bool = True,  # noqa: ARG001
                            _ns: str = doc_ns,
                            _key: tuple[str, str, str] = es_key,
                            _uref: str = uid_ref,
                            _exp_uid: str = expected_uid,
                        ) -> dict[str, Any]:
                            live_es = self._read_live_external_secrets(_ns).get(_key)
                            if live_es is None:
                                raise CapabilityError(
                                    reason=(
                                        f"post-apply verification failed for {_resource_label(_key)}: "
                                        "ExternalSecret not found (C329)"
                                    ),
                                    next_action="inspect kubectl output and cluster state before retrying",
                                    resource_type="keeper-k8s-eso.v1",
                                )
                            _assert_live_ownership(
                                live_es,
                                expected_manifest_identity=manifest_identity,
                                expected_uid_ref=_uref,
                                key=_key,
                            )
                            live_es_uid, _live_es_rv = _extract_live_binding(live_es)
                            if not live_es_uid:
                                raise CapabilityError(
                                    reason=(
                                        f"post-apply verification failed for {_resource_label(_key)}: "
                                        "ExternalSecret is missing live uid (C329)"
                                    ),
                                    next_action="inspect cluster state and ensure the resource carries metadata.uid",
                                    resource_type="keeper-k8s-eso.v1",
                                )
                            if _exp_uid and live_es_uid != _exp_uid:
                                raise CapabilityError(
                                    reason=(
                                        f"post-apply verification failed for {_resource_label(_key)}: "
                                        "ExternalSecret uid changed (C329)"
                                    ),
                                    next_action="re-run plan and inspect the ExternalSecret before retrying",
                                    resource_type="keeper-k8s-eso.v1",
                                )
                            return live_es

                        es_write_kwargs: dict[str, Any] = (
                            {"expected_id": expected_uid, "require_native_id": True}
                            if expected_uid
                            else {
                                "resolve_id_from_readback": lambda live_es, _out: (
                                    _extract_live_binding(dict(live_es))[0]
                                    if isinstance(live_es, Mapping)
                                    else ""
                                )
                            }
                        )
                        if subcommand == "create":
                            _assert_no_duplicate_target_external_secret(
                                doc,
                                self._read_live_external_secrets(doc_ns),
                                context="pre-kubectl-create",
                            )

                        def _write_es(
                            _sc: str = subcommand,
                            _d: dict[str, Any] = doc,
                            _ea: tuple[str, ...] = extra_args,
                            _lb: str = label,
                        ) -> Any:
                            return _exec_kubectl(_sc, [_d], extra_args=_ea, label=_lb)

                        verified = execute_verified_write(
                            _write_es,
                            readback=_readback_es,
                            verify_state=lambda live_es, _tid: (
                                _extract_live_binding(dict(live_es))[0]
                                if isinstance(live_es, Mapping)
                                else False
                            ),
                            label=f"k8s-eso {subcommand} {uid_ref}",
                            resource_type="keeper-k8s-eso.v1",
                            next_action="inspect kubectl output and cluster state before retrying",
                            **es_write_kwargs,
                        )
                        verified_uid = str(verified.target_id)
            except CapabilityError as exc:
                if outcomes:
                    applied_refs = [o.uid_ref for o in outcomes]
                    raise CapabilityError(
                        reason=(
                            f"{exc.reason}; partial apply stopped after writing "
                            f"{len(applied_refs)} resource(s): {applied_refs} (C329)"
                        ),
                        next_action=exc.next_action,
                        resource_type=exc.resource_type,
                        context={
                            "partial_success": True,
                            "applied_uid_refs": applied_refs,
                            "failed_uid_ref": uid_ref,
                        },
                    ) from exc
                raise

            outcomes.append(
                ApplyOutcome(
                    uid_ref=uid_ref,
                    keeper_uid=verified_uid or change.keeper_uid or "",
                    action=change.kind.value,
                    details={"dry_run": dry_run, "tool": "kubectl"},
                )
            )
        return outcomes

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

    def _run_kubectl_json(
        self, command: list[str], *, env: dict[str, str], label: str
    ) -> dict[tuple[str, str, str], dict[str, Any]]:
        try:
            resolved = km_exec.UserCommandExec.resolve_and_audit(command)
            with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
                result = km_exec.UserCommandExec.run(
                    resolved,
                    env=env,
                    stdout=out_file.fileno(),
                    stderr=err_file.fileno(),
                    timeout=_KUBECTL_TIMEOUT_SECONDS,
                )
                out_file.seek(0)
                stdout_bytes = out_file.read()
        except subprocess.TimeoutExpired as exc:
            raise CapabilityError(
                reason=f"{label} timed out after {_KUBECTL_TIMEOUT_SECONDS}s",
                next_action="inspect cluster/API server availability and retry",
                resource_type="keeper-k8s-eso.v1",
            ) from exc
        if result.returncode != 0:
            raise CapabilityError(
                reason=f"{label} failed with exit code {result.returncode}",
                next_action="inspect kubectl stderr and cluster/ESO CRD availability",
                resource_type="keeper-k8s-eso.v1",
            )
        if isinstance(result.stdout, str):
            raw_stdout = result.stdout
        elif isinstance(result.stdout, bytes):
            raw_stdout = result.stdout.decode("utf-8", errors="replace")
        else:
            raw_stdout = stdout_bytes.decode("utf-8", errors="replace")
        return _items_by_key(json.loads(raw_stdout or "{}"))

    def _read_live_cluster_secret_stores(self) -> dict[tuple[str, str, str], dict[str, Any]]:
        command, kubectl_env = _kubectl_command_and_env("get", "clustersecretstore", "-o", "json")
        return self._run_kubectl_json(
            command, env=kubectl_env, label="kubectl get clustersecretstore"
        )

    def _read_live_external_secrets(
        self,
        namespace: str,
    ) -> dict[tuple[str, str, str], dict[str, Any]]:
        command, kubectl_env = _kubectl_command_and_env(
            "get", "externalsecret", "-n", namespace, "-o", "json"
        )
        return self._run_kubectl_json(
            command, env=kubectl_env, label=f"kubectl get externalsecret -n {namespace}"
        )

    def _read_live_secrets(
        self,
        namespace: str,
    ) -> dict[tuple[str, str, str], dict[str, Any]]:
        command, kubectl_env = _kubectl_command_and_env(
            "get", "secret", "-n", namespace, "-o", "json"
        )
        return self._run_kubectl_json(
            command, env=kubectl_env, label=f"kubectl get secret -n {namespace}"
        )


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


def _es_target_secret(resource: Mapping[str, Any]) -> str:
    return str(((resource.get("spec") or {}).get("target") or {}).get("name") or "")


def _es_by_ns_name(manifest: K8sEsoManifestV1) -> dict[tuple[str, str], ExternalSecret]:
    stores_by_name = {store.name: store for store in manifest.eso_stores}
    out: dict[tuple[str, str], ExternalSecret] = {}
    for es in manifest.external_secrets:
        store = stores_by_name.get(es.store_ref)
        ns = es.namespace or (store.namespace if store else "")
        out[(ns, es.name)] = es
    return out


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
    if stamped.get("kind") == "ExternalSecret":
        target_name = _es_target_secret(stamped)
        if target_name:
            annotations[OWNERSHIP_TARGET_SECRET_ANNOTATION] = target_name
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
    from keeper_manifest.core.boundaries.identity import select_unique_by_key  # noqa: PLC0415

    rendered = generate_external_secret(secret)
    store = select_unique_by_key(
        manifest.eso_stores,
        key=lambda item: str(item.name),
        target=str(secret.store_ref),
        entity_label="ESO store",
        hint="ensure ESO store names are unique within the manifest",
    )
    if store is None:
        raise ValueError(f"ESO store {secret.store_ref!r} not found for secret {secret.name!r}")
    resolved_namespace = secret.namespace or store.namespace
    if not store.allow_cluster_wide and (
        not store.allowed_namespaces or resolved_namespace not in store.allowed_namespaces
    ):
        raise ValueError(
            f"external_secret {secret.name!r} resolves to namespace "
            f"{resolved_namespace!r}, which is not permitted by store "
            f"{store.name!r} allowed_namespaces {store.allowed_namespaces!r}"
        )
    metadata = dict(rendered.get("metadata") or {})
    metadata["namespace"] = resolved_namespace
    rendered["metadata"] = metadata
    return rendered


def _external_secret_namespaces(manifest: K8sEsoManifestV1) -> list[str]:
    from keeper_manifest.core.boundaries.identity import index_unique_by_key  # noqa: PLC0415

    stores_by_name = index_unique_by_key(
        manifest.eso_stores,
        key=lambda store: str(store.name),
        entity_label="ESO store",
        hint="ensure ESO store names are unique within the manifest",
    )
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


def _verify_target_secrets_safe(
    manifest: K8sEsoManifestV1,
    actionable: list[Change],
    *,
    desired_by_uid_ref: dict[str, dict[str, Any]],
    reader: Any,
    live_bindings: Mapping[str, Any],
) -> None:
    """Refuse applying an ExternalSecret over an unowned/orphan target Secret (C315).

    NOTE: This mitigates C315 at the provider precheck level, not fully closing
    it. An asynchronous Secret insert or controller reconciliation race after the
    precheck still requires cluster RBAC and admission-policy enforcement.

    Rules:
    - If ``adopt_existing_secret: true`` is set explicitly, allow.
    - On ``CREATE`` (no live ExternalSecret UID exists yet), refuse every
      pre-existing target Secret; labels and annotations are never trusted.
    - On ``UPDATE``, allow an existing target Secret only when its
      ``metadata.ownerReferences`` includes an entry matching
      ``kind == "ExternalSecret"``, ``name == es_name``, and ``uid == live_es_uid``
      from ``live_bindings``. Labels/annotations and stale/unrelated owner UIDs
      are rejected.
    """
    es_by_key = _es_by_ns_name(manifest)

    secrets_cache: dict[str, dict[tuple[str, str, str], dict[str, Any]]] = {}
    for change in actionable:
        uid_ref = change.uid_ref or ""
        desired_resource = desired_by_uid_ref[uid_ref]
        if desired_resource.get("kind") != "ExternalSecret":
            continue
        metadata = desired_resource.get("metadata") or {}
        ns = str(metadata.get("namespace") or "")
        es_name = str(metadata.get("name") or "")
        es_obj = es_by_key.get((ns, es_name))
        if es_obj is not None and es_obj.adopt_existing_secret:
            continue
        target_name = str(
            ((desired_resource.get("spec") or {}).get("target") or {}).get("name") or ""
        )
        if not target_name:
            continue
        if ns not in secrets_cache:
            try:
                secrets_cache[ns] = reader(ns)
            except FileNotFoundError:
                secrets_cache[ns] = {}
        existing = secrets_cache[ns].get(("Secret", ns, target_name))
        if existing is None:
            continue
        if change.kind is ChangeKind.CREATE:
            raise CapabilityError(
                reason=(
                    f"refusing to CREATE ExternalSecret {ns}/{es_name}: target Secret "
                    f"{ns}/{target_name} already exists (no live ExternalSecret UID exists yet; "
                    "labels/annotations are not accepted as ownership proof) (C315)"
                ),
                next_action=(
                    "rename target_k8s_secret, remove the existing orphan Secret, or set "
                    "adopt_existing_secret: true explicitly (pair with ESO RBAC/admission policy)"
                ),
                resource_type="keeper-k8s-eso.v1",
            )
        binding = live_bindings.get(uid_ref)
        live_es_uid = (
            binding[0].strip() if _is_valid_binding_pair(binding) and binding[0].strip() else ""
        )
        ex_meta = existing.get("metadata") or {}
        owner_refs = ex_meta.get("ownerReferences") or []
        owned_by_this_es = bool(live_es_uid) and any(
            isinstance(ref, Mapping)
            and ref.get("kind") == "ExternalSecret"
            and ref.get("name") == es_name
            and ref.get("uid") == live_es_uid
            for ref in owner_refs
        )
        if not owned_by_this_es:
            raise CapabilityError(
                reason=(
                    f"refusing to UPDATE ExternalSecret {ns}/{es_name}: target Secret "
                    f"{ns}/{target_name} already exists without matching ownerReferences UID "
                    f"for live ExternalSecret (C315)"
                ),
                next_action=(
                    "rename target_k8s_secret, remove the existing orphan Secret, or set "
                    "adopt_existing_secret: true explicitly (pair with ESO RBAC/admission policy)"
                ),
                resource_type="keeper-k8s-eso.v1",
            )


def _retain_live_resource(resource: dict[str, Any]) -> dict[str, Any]:
    """Retain fields needed for ownership checks and optimistic concurrency."""
    raw_metadata = resource.get("metadata")
    retained_metadata: dict[str, Any] = {}
    if isinstance(raw_metadata, Mapping):
        for field_name in (
            "name",
            "namespace",
            "uid",
            "resourceVersion",
            "labels",
            "annotations",
            "ownerReferences",
        ):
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
    expected_target_secret: str | None = None,
    allow_retarget: bool = False,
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

    # C331: refuse silently retargeting an existing ExternalSecret to a different Secret name.
    if key[0] == "ExternalSecret" and expected_target_secret and not allow_retarget:
        annotated_target = annotations.get(OWNERSHIP_TARGET_SECRET_ANNOTATION)
        live_spec_target = _es_target_secret(live_resource)
        if annotated_target is not None and annotated_target != expected_target_secret:
            raise CapabilityError(
                reason=(
                    f"refusing to manage {label}: target secret mismatch on annotation "
                    f"{OWNERSHIP_TARGET_SECRET_ANNOTATION} "
                    f"(live={annotated_target!r}, desired={expected_target_secret!r}) (C331)"
                ),
                next_action=(
                    "use a distinct ExternalSecret name or remove and recreate the "
                    "ExternalSecret via an explicit migration (adopt_existing_secret only "
                    "authorizes adopting a pre-existing target Secret, not retargeting)"
                ),
                resource_type="keeper-k8s-eso.v1",
            )
        if live_spec_target and live_spec_target != expected_target_secret:
            raise CapabilityError(
                reason=(
                    f"refusing to manage {label}: live spec.target.name {live_spec_target!r} "
                    f"does not match desired target {expected_target_secret!r} (C331)"
                ),
                next_action=(
                    "use a distinct ExternalSecret name or remove and recreate the "
                    "ExternalSecret via an explicit migration (adopt_existing_secret only "
                    "authorizes adopting a pre-existing target Secret, not retargeting)"
                ),
                resource_type="keeper-k8s-eso.v1",
            )


def _effective_es_target_secret(resource: Mapping[str, Any]) -> str:
    """Return the effective target Secret name for an ExternalSecret (defaults to metadata.name)."""
    spec = resource.get("spec")
    target = spec.get("target") if isinstance(spec, Mapping) else None
    name = str(target.get("name") or "").strip() if isinstance(target, Mapping) else ""
    if name:
        return name
    metadata = resource.get("metadata")
    return str(metadata.get("name") or "").strip() if isinstance(metadata, Mapping) else ""


def _assert_no_duplicate_target_external_secret(
    desired_resource: Mapping[str, Any],
    live_resources: Mapping[tuple[str, str, str], dict[str, Any]],
    *,
    context: str,
) -> None:
    """Fail closed if another live ExternalSecret already targets the same Secret (398)."""
    if desired_resource.get("kind") != "ExternalSecret":
        return
    desired_meta = desired_resource.get("metadata") or {}
    desired_ns = str(desired_meta.get("namespace") or "")
    desired_name = str(desired_meta.get("name") or "")
    desired_target = _effective_es_target_secret(desired_resource)
    if not desired_target:
        return
    for (kind, live_ns, live_name), live_res in live_resources.items():
        if kind != "ExternalSecret" or live_ns != desired_ns or live_name == desired_name:
            continue
        if _effective_es_target_secret(live_res) != desired_target:
            continue
        live_uid, _live_rv = _extract_live_binding(live_res)
        uid_label = live_uid or "unknown"
        raise CapabilityError(
            reason=(
                f"{context} refused for ExternalSecret {desired_ns}/{desired_name}: "
                f"another live ExternalSecret {live_ns}/{live_name} (uid={uid_label}) "
                f"already targets Secret {desired_ns}/{desired_target} (398)"
            ),
            next_action=(
                "pin legacy external_secrets[].name in the manifest to match the existing "
                "ExternalSecret, or perform an explicit reviewed migration (never auto-deleted "
                "or auto-adopted); pair with cluster RBAC/admission policy for concurrent writers"
            ),
            resource_type="keeper-k8s-eso.v1",
        )


def _verify_pre_apply_state(
    actionable: list[Change],
    *,
    desired_by_uid_ref: dict[str, dict[str, Any]],
    current_live: dict[tuple[str, str, str], dict[str, Any]],
    live_bindings: Mapping[str, Any],
    manifest_identity: str,
    es_map: Mapping[tuple[str, str], ExternalSecret] | None = None,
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
            if key[0] == "ExternalSecret":
                _assert_no_duplicate_target_external_secret(
                    desired_resource,
                    current_live,
                    context="pre-apply verification",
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

        _ = es_map
        expected_target = (
            _es_target_secret(desired_resource) if key[0] == "ExternalSecret" else None
        )
        _assert_live_ownership(
            current,
            expected_manifest_identity=manifest_identity,
            expected_uid_ref=uid_ref,
            key=key,
            expected_target_secret=expected_target,
            allow_retarget=False,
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
