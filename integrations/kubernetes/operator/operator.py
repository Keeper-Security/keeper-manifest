"""
Keeper PAM Kubernetes Operator - kopf prototype.

Watches PamEnvironment CRDs and calls keeper-manifest apply to converge state.
Production deployment: run as a Pod in keeper-system namespace.

Requires: kopf, kubernetes Python clients, keeper-manifest on PATH.
Install: pip install kopf kubernetes

Before reconciliation, annotate both referenced ConfigMap and Secret with
`keeper.io/pamenvironment-uid: <metadata.uid of the PamEnvironment>`, and
annotate the Secret with `keeper.io/manifest-configmap-uid: <ConfigMap metadata.uid>`.
The operator refuses unbound references, even for dry-run, so a principal
who can create a CR cannot borrow credentials from an unrelated Secret.
Only trusted deployment automation with access to the Secret should set
or change the binding annotation.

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
from collections.abc import Iterable, Mapping
from typing import Any

from keeper_manifest.core.redact import redact_command_output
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
_CR_BINDING_ANNOTATION = "keeper.io/pamenvironment-uid"
_MANIFEST_BINDING_ANNOTATION = "keeper.io/manifest-configmap-uid"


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


def _require_cr_binding(resource: Any, cr_uid: str) -> None:
    """Only read references explicitly bound to the server-issued CR identity."""
    metadata = getattr(resource, "metadata", None)
    annotations = getattr(metadata, "annotations", None)
    if (
        not cr_uid
        or not isinstance(annotations, Mapping)
        or annotations.get(_CR_BINDING_ANNOTATION) != cr_uid
    ):
        raise RuntimeError("referenced ConfigMap/Secret is not bound to this PamEnvironment UID")


def _read_configmap(namespace: str, name: str, cr_uid: str) -> tuple[str, str]:
    """Read Keeper Manifest manifest YAML from a ConfigMap data key 'manifest.yaml'."""
    _require_kopf()
    kubernetes.config.load_incluster_config()
    v1 = kubernetes.client.CoreV1Api()
    cm = v1.read_namespaced_config_map(name, namespace)
    _require_cr_binding(cm, cr_uid)
    cm_uid = getattr(getattr(cm, "metadata", None), "uid", None)
    if not isinstance(cm_uid, str) or not cm_uid:
        raise RuntimeError("referenced ConfigMap has no server-issued UID")
    data = cm.data or {}
    return data.get("manifest.yaml", ""), cm_uid


def _read_credentials(namespace: str, name: str, cr_uid: str, configmap_uid: str) -> dict[str, str]:
    """Read Keeper credentials from a Secret."""
    _require_kopf()
    kubernetes.config.load_incluster_config()
    v1 = kubernetes.client.CoreV1Api()
    secret = v1.read_namespaced_secret(name, namespace)
    _require_cr_binding(secret, cr_uid)
    annotations = secret.metadata.annotations
    if annotations.get(_MANIFEST_BINDING_ANNOTATION) != configmap_uid:
        raise RuntimeError("referenced Secret is not bound to this ConfigMap UID")
    result = {}
    for key, val in (secret.data or {}).items():
        result[key] = base64.b64decode(val).decode()
    return result


_REQUIRED_SUMMARY_KEYS = ("create", "update", "delete", "conflict", "noop")


def _scrub_operator_diagnostic(
    cmd: str,
    text: str,
    credentials: Mapping[str, str],
    *,
    max_chars: int = 500,
) -> str:
    extra: Iterable[str | None] = (
        *credentials.values(),
        os.environ.get("KEEPER_PASSWORD"),
        os.environ.get("KEEPER_TOTP_SECRET"),
    )
    scrubbed = redact_command_output(f"keeper-manifest {cmd}", text or "", extra_secrets=extra)
    return scrubbed[:max_chars]


def _validate_operator_plan_envelope(
    raw_stdout: str,
    *,
    returncode: int,
    allow_changes: bool,
) -> tuple[bool, dict[str, int], str]:
    """Validate real ``_plan_to_dict`` JSON output and exit-code consistency."""
    if not (raw_stdout or "").strip():
        return False, {}, f"keeper-manifest plan returned empty stdout (exit_code={returncode})"
    try:
        parsed = json_loads_limited(
            raw_stdout,
            max_bytes=_operator_max_stdout_bytes(),
            max_depth=_operator_max_json_depth(),
            label="operator keeper-manifest stdout",
            byte_limit_name="KEEPER_MANIFEST_OPERATOR_MAX_STDOUT_BYTES",
            depth_limit_name="KEEPER_MANIFEST_OPERATOR_MAX_JSON_DEPTH",
        )
    except ResourceLimitError as exc:
        return False, {}, f"keeper-manifest plan stdout exceeded limits: {exc}"
    except (json.JSONDecodeError, ValueError) as exc:
        return False, {}, f"keeper-manifest plan returned invalid JSON: {exc}"

    if not isinstance(parsed, dict):
        return False, {}, "keeper-manifest plan JSON was not an object"

    raw_summary = parsed.get("summary")
    if not isinstance(raw_summary, dict):
        return False, {}, "keeper-manifest plan JSON missing summary object"

    summary: dict[str, int] = {}
    for key in _REQUIRED_SUMMARY_KEYS:
        if key not in raw_summary:
            return False, {}, f"keeper-manifest plan summary missing required key '{key}'"
        val = raw_summary[key]
        if not isinstance(val, int) or isinstance(val, bool) or val < 0:
            return False, {}, f"keeper-manifest plan summary['{key}'] must be a non-negative int"
        summary[key] = val

    for list_key in ("warnings", "order", "changes"):
        if list_key in parsed and not isinstance(parsed[list_key], list):
            return False, {}, f"keeper-manifest plan '{list_key}' must be a list"

    changes_list = parsed.get("changes")
    if isinstance(changes_list, list):
        for item in changes_list:
            if not isinstance(item, dict):
                return False, {}, "keeper-manifest plan changes entry must be an object"

    pending_mutations = summary["create"] + summary["update"] + summary["delete"]
    if summary["conflict"] != 0:
        return False, {}, f"keeper-manifest plan reported {summary['conflict']} conflict(s)"

    if returncode == 0:
        if pending_mutations != 0:
            return (
                False,
                {},
                "keeper-manifest plan exit_code=0 inconsistent with non-zero pending mutations",
            )
        if isinstance(changes_list, list) and any(
            item.get("kind") not in ("noop", "skip") for item in changes_list
        ):
            return (
                False,
                {},
                "keeper-manifest plan exit_code=0 contained non-noop/skip change entry",
            )
        return True, summary, ""

    if returncode == 2 and allow_changes:
        if pending_mutations <= 0:
            return (
                False,
                {},
                "keeper-manifest plan exit_code=2 inconsistent with zero pending mutations",
            )
        return True, summary, ""

    return False, {}, f"keeper-manifest plan failed with exit_code={returncode}"


_OPERATOR_TUNING_ENV_PREFIX = "KEEPER_MANIFEST_OPERATOR_"
_BENIGN_NON_AUTH_ENV_VARS = frozenset(
    {
        "KEEPER_MANIFEST_CI",
        "KEEPER_MANIFEST_COVERAGE",
        "KEEPER_MANIFEST_PREVIEW",
        "KEEPER_MANIFEST_DEMO_RUN_DIR",
    }
)
_EXACT_CONFLICTING_AUTH_ENV_VARS = frozenset(
    {
        "KEEPER_CREDENTIAL",
        "KSM_CONFIG_FILE",
        "TF_VAR_ksm_config",
    }
)


def _is_keeper_or_ksm_env_var(name: str) -> bool:
    return (
        name in _EXACT_CONFLICTING_AUTH_ENV_VARS
        or name.startswith("KSM_")
        or (name.startswith("KEEPER_") and not name.startswith(_OPERATOR_TUNING_ENV_PREFIX))
    )


def _is_conflicting_ambient_auth_var(name: str, value: str) -> bool:
    cleaned = value.strip()
    if not cleaned:
        return False
    if name in _BENIGN_NON_AUTH_ENV_VARS:
        return False
    # Disabling config autodiscovery explicitly ("0") is safe/hardened; any other value conflicts.
    if name == "KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY" and cleaned in {"0", "false", "no"}:
        return False
    return _is_keeper_or_ksm_env_var(name)


def _build_operator_env(
    credentials: Mapping[str, str],
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build an isolated subprocess environment strictly from bound Secret credentials.

    Rejects any non-empty ambient Keeper/KSM authentication, helper, config, or
    scope environment variable (except parent-only ``KEEPER_MANIFEST_OPERATOR_*``
    tuning settings and hardened/non-auth toggles) so ambient deployment env
    cannot override or broaden the bound Secret identity.
    """
    source = os.environ if base_env is None else base_env
    conflicts = sorted(
        key
        for key, value in source.items()
        if isinstance(value, str) and _is_conflicting_ambient_auth_var(key, value)
    )
    if conflicts:
        raise RuntimeError(
            "conflicting ambient Keeper/KSM environment variable(s) present: "
            + ", ".join(conflicts)
        )
    env = {key: value for key, value in source.items() if not _is_keeper_or_ksm_env_var(key)}
    env.update(
        {
            "KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY": "0",
            "KEEPER_EMAIL": credentials.get("email", ""),
            "KEEPER_PASSWORD": credentials.get("password", ""),
            "KEEPER_TOTP_SECRET": credentials.get("totpSecret", ""),
        }
    )
    server = credentials.get("server", "")
    if server:
        env["KEEPER_SERVER"] = server
    return env


def _run_keeper_manifest_apply(
    manifest_yaml: str, credentials: dict[str, str], dry_run: bool
) -> dict[str, Any]:
    """Write manifest to temp file and converge via validated plan/apply/post-plan."""
    try:
        ensure_payload_within_limit(
            manifest_yaml,
            max_bytes=_operator_max_manifest_bytes(),
            label="operator manifest",
            limit_name="KEEPER_MANIFEST_OPERATOR_MAX_MANIFEST_BYTES",
        )
    except ResourceLimitError as exc:
        scrubbed_exc = _scrub_operator_diagnostic("plan", str(exc), credentials)
        return {
            "exit_code": 413,
            "summary": {"error": scrubbed_exc},
            "ok": False,
            "error": scrubbed_exc,
        }

    try:
        env = _build_operator_env(credentials)
    except RuntimeError as exc:
        scrubbed_exc = _scrub_operator_diagnostic("plan", str(exc), credentials)
        return {
            "exit_code": 1,
            "summary": {"error": scrubbed_exc},
            "ok": False,
            "error": scrubbed_exc,
        }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
        f.write(manifest_yaml)
        manifest_path = f.name

    try:
        cmd = ["keeper-manifest", "plan", manifest_path, "--provider", "commander", "--json"]
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=env,
                timeout=_operator_command_timeout_seconds(),
            )
        except subprocess.TimeoutExpired:
            return {
                "exit_code": 124,
                "summary": {"error": "keeper-manifest plan timed out"},
                "ok": False,
                "error": "keeper-manifest plan timed out",
            }

        valid, summary, reason = _validate_operator_plan_envelope(
            result.stdout or "",
            returncode=result.returncode,
            allow_changes=True,
        )
        if not valid:
            stderr_note = _scrub_operator_diagnostic("plan", result.stderr or "", credentials)
            reason_clean = _scrub_operator_diagnostic("plan", reason, credentials)
            diag = f"{reason_clean} ({stderr_note})" if stderr_note else reason_clean
            if dry_run:
                return {
                    "exit_code": result.returncode,
                    "summary": {},
                    "ok": False,
                    "error": diag,
                }
            return {
                "exit_code": result.returncode if result.returncode != 0 else 1,
                "summary": {"error": diag},
                "ok": False,
                "error": diag,
            }

        if dry_run:
            return {"exit_code": result.returncode, "summary": summary, "ok": True}

        if result.returncode == 0:
            return {"exit_code": 0, "summary": summary, "ok": True}

        try:
            apply_result = subprocess.run(
                [
                    "keeper-manifest",
                    "apply",
                    manifest_path,
                    "--provider",
                    "commander",
                    "--auto-approve",
                ],
                env=env,
                timeout=_operator_command_timeout_seconds(),
                check=False,
                capture_output=True,
                text=True,
            )
        except subprocess.TimeoutExpired:
            logger.warning("keeper-manifest apply timed out for %s", manifest_path)
            return {
                "exit_code": 124,
                "summary": {"error": "keeper-manifest apply timed out"},
                "ok": False,
                "error": "keeper-manifest apply timed out",
            }

        if apply_result.returncode != 0:
            scrubbed_err = _scrub_operator_diagnostic(
                "apply",
                apply_result.stderr
                or apply_result.stdout
                or f"exit_code={apply_result.returncode}",
                credentials,
            )
            return {
                "exit_code": apply_result.returncode,
                "summary": {"error": scrubbed_err},
                "ok": False,
                "error": scrubbed_err,
            }

        try:
            post_plan = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                env=env,
                timeout=_operator_command_timeout_seconds(),
            )
        except subprocess.TimeoutExpired:
            return {
                "exit_code": 124,
                "summary": {"error": "keeper-manifest post-apply plan timed out"},
                "ok": False,
                "error": "keeper-manifest post-apply plan timed out",
            }

        post_valid, post_summary, post_reason = _validate_operator_plan_envelope(
            post_plan.stdout or "",
            returncode=post_plan.returncode,
            allow_changes=False,
        )
        if not post_valid:
            post_stderr = _scrub_operator_diagnostic("plan", post_plan.stderr or "", credentials)
            post_reason_clean = _scrub_operator_diagnostic("plan", post_reason, credentials)
            post_diag = f"{post_reason_clean} ({post_stderr})" if post_stderr else post_reason_clean
            return {
                "exit_code": post_plan.returncode if post_plan.returncode != 0 else 1,
                "summary": {"error": post_diag},
                "ok": False,
                "error": post_diag,
            }

        return {"exit_code": 0, "summary": post_summary, "ok": True}
    finally:
        try:
            os.unlink(manifest_path)
        except OSError:
            logger.warning("could not remove temporary manifest %s", manifest_path)


if _KOPF_AVAILABLE and kopf is not None:

    @kopf.on.create("keeper.io", "v1", "pamenvironments")  # type: ignore[misc]
    @kopf.on.update("keeper.io", "v1", "pamenvironments")  # type: ignore[misc]
    @kopf.timer("keeper.io", "v1", "pamenvironments", interval=300.0)  # type: ignore[misc]
    def reconcile(
        spec: dict[str, Any], namespace: str, name: str, uid: str, **_: Any
    ) -> dict[str, Any]:
        """Reconcile a PamEnvironment CRD by running keeper-manifest apply."""
        manifest_ref = spec.get("manifestRef", {})
        creds_ref = spec.get("credentialsRef", {})
        dry_run = bool(spec.get("dryRun", True))

        manifest_yaml, configmap_uid = _read_configmap(
            namespace, manifest_ref.get("configMapName", ""), uid
        )
        credentials = _read_credentials(
            namespace, creds_ref.get("secretName", ""), uid, configmap_uid
        )

        result = _run_keeper_manifest_apply(manifest_yaml, credentials, dry_run)
        if not result.get("ok", False):
            err_msg = str(result.get("error") or "keeper-manifest reconcile failed")
            logger.error(
                "Reconcile failed for %s/%s (exit_code=%s): %s",
                namespace,
                name,
                result.get("exit_code"),
                err_msg,
            )
            raise RuntimeError(err_msg)
        logger.info(
            "Reconciled %s/%s: exit_code=%s summary=%s",
            namespace,
            name,
            result.get("exit_code"),
            result.get("summary"),
        )
        return {"planSummary": result["summary"]}
