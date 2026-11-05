"""
Keeper PAM Kubernetes Operator - kopf prototype.

Watches PamEnvironment CRDs and calls keeper-manifest apply to converge state.
Production deployment: run as a Pod in keeper-system namespace.

Requires: kopf, kubernetes Python clients, keeper-manifest on PATH.
Install: pip install kopf kubernetes

Run locally (for dev):
  kopf run integrations/kubernetes/operator/operator.py --namespace=keeper-system
"""

from __future__ import annotations

import base64
import json
import logging
import os
import subprocess
import tempfile
from typing import Any

from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    ensure_payload_within_limit,
    json_loads_limited,
    positive_int_env,
)

try:
    import kopf  # isort: skip
    import kubernetes

    _KOPF_AVAILABLE = True
except ImportError:
    _KOPF_AVAILABLE = False
    kopf = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)
DEFAULT_OPERATOR_COMMAND_TIMEOUT_SECONDS = 300
DEFAULT_OPERATOR_MAX_STDOUT_BYTES = 5 * 1024 * 1024
DEFAULT_OPERATOR_MAX_JSON_DEPTH = 64
DEFAULT_OPERATOR_MAX_MANIFEST_BYTES = 20 * 1024 * 1024


def _operator_command_timeout_seconds() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_OPERATOR_COMMAND_TIMEOUT_SECONDS",
        DEFAULT_OPERATOR_COMMAND_TIMEOUT_SECONDS,
    )


def _operator_max_stdout_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_OPERATOR_MAX_STDOUT_BYTES", DEFAULT_OPERATOR_MAX_STDOUT_BYTES
    )


def _operator_max_json_depth() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_OPERATOR_MAX_JSON_DEPTH", DEFAULT_OPERATOR_MAX_JSON_DEPTH
    )


def _operator_max_manifest_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_OPERATOR_MAX_MANIFEST_BYTES", DEFAULT_OPERATOR_MAX_MANIFEST_BYTES
    )


def _require_kopf() -> None:
    if not _KOPF_AVAILABLE:
        raise ImportError("kopf and kubernetes packages required. pip install kopf kubernetes")


def _read_configmap(namespace: str, name: str) -> str:
    """Read Keeper Manifest manifest YAML from a ConfigMap data key 'manifest.yaml'."""
    _require_kopf()
    kubernetes.config.load_incluster_config()
    v1 = kubernetes.client.CoreV1Api()
    cm = v1.read_namespaced_config_map(name, namespace)
    data = cm.data or {}
    return data.get("manifest.yaml", "")


def _read_credentials(namespace: str, name: str) -> dict[str, str]:
    """Read Keeper credentials from a Secret."""
    _require_kopf()
    kubernetes.config.load_incluster_config()
    v1 = kubernetes.client.CoreV1Api()
    secret = v1.read_namespaced_secret(name, namespace)
    result = {}
    for key, val in (secret.data or {}).items():
        result[key] = base64.b64decode(val).decode()
    return result


def _run_keeper_manifest_apply(
    manifest_yaml: str, credentials: dict[str, str], dry_run: bool
) -> dict[str, Any]:
    """Write manifest to temp file and run keeper-manifest apply --json."""
    try:
        ensure_payload_within_limit(
            manifest_yaml,
            max_bytes=_operator_max_manifest_bytes(),
            label="operator manifest",
            limit_name="KEEPER_MANIFEST_OPERATOR_MAX_MANIFEST_BYTES",
        )
    except ResourceLimitError as exc:
        return {"exit_code": 413, "summary": {"error": str(exc)}}

    env = os.environ.copy()
    env.update(
        {
            "KEEPER_EMAIL": credentials.get("email", ""),
            "KEEPER_PASSWORD": credentials.get("password", ""),
            "KEEPER_TOTP_SECRET": credentials.get("totpSecret", ""),
        }
    )
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
        f.write(manifest_yaml)
        manifest_path = f.name

    try:
        cmd = ["keeper-manifest", "plan", manifest_path, "--json"]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=env,
                timeout=_operator_command_timeout_seconds(),
            )
        except subprocess.TimeoutExpired:
            return {"exit_code": 124, "summary": {"error": "keeper-manifest plan timed out"}}

        try:
            plan = json_loads_limited(
                result.stdout or "{}",
                max_bytes=_operator_max_stdout_bytes(),
                max_depth=_operator_max_json_depth(),
                label="operator keeper-manifest stdout",
                byte_limit_name="KEEPER_MANIFEST_OPERATOR_MAX_STDOUT_BYTES",
                depth_limit_name="KEEPER_MANIFEST_OPERATOR_MAX_JSON_DEPTH",
            )
            summary = plan.get("summary", {}) if isinstance(plan, dict) else {}
        except (json.JSONDecodeError, ValueError, ResourceLimitError):
            summary = {}

        if not dry_run and result.returncode in (0, 2):
            try:
                apply_result = subprocess.run(
                    ["keeper-manifest", "apply", manifest_path, "--auto-approve"],
                    env=env,
                    timeout=_operator_command_timeout_seconds(),
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if apply_result.returncode not in (0, 2):
                    return {
                        "exit_code": apply_result.returncode,
                        "summary": {"error": (apply_result.stderr or "")[:500]},
                    }
            except subprocess.TimeoutExpired:
                logger.warning("keeper-manifest apply timed out for %s", manifest_path)

        return {"exit_code": result.returncode, "summary": summary}
    finally:
        try:
            os.unlink(manifest_path)
        except OSError:
            logger.warning("could not remove temporary manifest %s", manifest_path)


if _KOPF_AVAILABLE and kopf is not None:

    @kopf.on.create("keeper.io", "v1", "pamenvironments")  # type: ignore[misc]
    @kopf.on.update("keeper.io", "v1", "pamenvironments")  # type: ignore[misc]
    @kopf.timer("keeper.io", "v1", "pamenvironments", interval=300.0)  # type: ignore[misc]
    def reconcile(spec: dict[str, Any], namespace: str, name: str, **_: Any) -> dict[str, Any]:
        """Reconcile a PamEnvironment CRD by running keeper-manifest apply."""
        manifest_ref = spec.get("manifestRef", {})
        creds_ref = spec.get("credentialsRef", {})
        dry_run = spec.get("dryRun", True)

        manifest_yaml = _read_configmap(namespace, manifest_ref.get("configMapName", ""))
        credentials = _read_credentials(namespace, creds_ref.get("secretName", ""))

        result = _run_keeper_manifest_apply(manifest_yaml, credentials, dry_run)
        logger.info("Reconciled %s/%s: %s", namespace, name, result)
        return {"planSummary": result["summary"]}
