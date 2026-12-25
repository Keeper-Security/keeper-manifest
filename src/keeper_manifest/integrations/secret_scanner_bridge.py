"""Secret scanner webhook bridge.

Receives GitHub GHAS secret-scanning webhook events, verifies HMAC,
maps the secret type to a Keeper credential uid_ref, and triggers rotation.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import yaml

from keeper_manifest.core.child_cwd import child_env_for_private_cwd, private_child_cwd
from keeper_manifest.core.redact import redact
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    ensure_payload_within_limit,
    json_loads_limited,
    positive_int_env,
    read_yaml_file_limited,
)

log = logging.getLogger(__name__)

# Replay-protection cache: key -> monotonic timestamp of first sighting.
_REPLAY_CACHE: dict[str, float] = {}
_REPLAY_LOCK = threading.Lock()
_REPLAY_CACHE_MAX_ENTRIES = 4096
DEFAULT_REPLAY_WINDOW_SECONDS = 24 * 60 * 60


def _replay_window_seconds() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_SECRET_SCANNER_REPLAY_WINDOW_SECONDS",
        DEFAULT_REPLAY_WINDOW_SECONDS,
    )


DEFAULT_WEBHOOK_PAYLOAD_BYTES = 1_048_576
DEFAULT_WEBHOOK_JSON_DEPTH = 32
_MAX_UID_REF_LENGTH = 256
_ROTATION_TIMEOUT_SECONDS = 60


class ScannerBridgeError(Exception):
    pass


def _validate_uid_ref(uid_ref: object) -> str:
    """Validate that *uid_ref* is a safe Keeper Manifest identifier."""
    if not isinstance(uid_ref, str) or not uid_ref.strip():
        raise ScannerBridgeError("invalid uid_ref: must be a non-empty string")
    if len(uid_ref) > _MAX_UID_REF_LENGTH:
        raise ScannerBridgeError(
            f"invalid uid_ref: exceeds maximum length of {_MAX_UID_REF_LENGTH}"
        )
    if uid_ref.startswith("-"):
        raise ScannerBridgeError("invalid uid_ref: must not start with '-'")
    if any(
        ord(ch) < 32 or ord(ch) == 127 or ch in {"\u0085", "\u2028", "\u2029"} for ch in uid_ref
    ):
        raise ScannerBridgeError("invalid uid_ref: contains control characters")
    return uid_ref


def _max_webhook_payload_bytes() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_SECRET_SCANNER_MAX_WEBHOOK_BYTES", DEFAULT_WEBHOOK_PAYLOAD_BYTES
    )


def _max_webhook_json_depth() -> int:
    return positive_int_env(
        "KEEPER_MANIFEST_SECRET_SCANNER_MAX_JSON_DEPTH", DEFAULT_WEBHOOK_JSON_DEPTH
    )


def verify_github_hmac(payload: bytes, signature_header: str, secret: str) -> bool:
    """Verify GitHub webhook HMAC-SHA256 signature."""
    if not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


def normalize_github_alert(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical fields from a GitHub secret-scanning alert payload."""
    alert = payload.get("alert", {})
    return {
        "secret_type": alert.get("secret_type", ""),
        "state": alert.get("state", ""),
        "repo": payload.get("repository", {}).get("full_name", ""),
        "url": alert.get("html_url", ""),
        "alert_number": alert.get("number"),
    }


def find_mapping(secret_type: str, mappings: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Find the first mapping matching the detected secret type."""
    for m in mappings:
        if m.get("secret_type", "").lower() == secret_type.lower():
            return m
    return None


def _scoped_rotation_manifest(uid_ref: str, manifest_path: str) -> tuple[str, Path | None]:
    """Create a one-resource rotation manifest for the webhook-triggered apply."""
    _validate_uid_ref(uid_ref)
    source = Path(manifest_path)
    if not source.exists():
        # Preserve the unit-test seam; the real CLI path is always a file.
        return manifest_path, None
    try:
        document = read_yaml_file_limited(
            source,
            max_bytes=_max_webhook_payload_bytes(),
            max_depth=_max_webhook_json_depth(),
            label="rotation-policy manifest",
            byte_limit_name="KEEPER_MANIFEST_SECRET_SCANNER_MAX_WEBHOOK_BYTES",
            depth_limit_name="KEEPER_MANIFEST_SECRET_SCANNER_MAX_JSON_DEPTH",
        )
    except ResourceLimitError as exc:
        raise ScannerBridgeError(str(exc)) from exc
    if not isinstance(document, dict) or document.get("schema") != "rotation-policy.v1":
        raise ScannerBridgeError("rotation trigger requires a rotation-policy.v1 manifest")
    policies = document.get("policies")
    if not isinstance(policies, list):
        raise ScannerBridgeError("rotation-policy.v1 manifest has no policies list")
    selected: list[dict[str, Any]] = []
    for policy in policies:
        if not isinstance(policy, dict):
            continue
        if uid_ref in (policy.get("applies_to") or []) or policy.get("resource_uid_ref") == uid_ref:
            narrowed = copy.deepcopy(policy)
            if "applies_to" in narrowed:
                narrowed["applies_to"] = [uid_ref]
            selected.append(narrowed)
    if not selected:
        raise ScannerBridgeError(f"no rotation policy in manifest targets {uid_ref!r}")
    scoped = dict(document)
    scoped["policies"] = selected
    handle = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", prefix="keeper-rotation-", suffix=".yaml", delete=False
    )
    try:
        os.chmod(handle.name, 0o600)
        with handle:
            yaml.safe_dump(scoped, handle, sort_keys=False)
    except Exception:
        Path(handle.name).unlink(missing_ok=True)
        raise
    return handle.name, Path(handle.name)


def trigger_rotation(uid_ref: str, manifest_path: str | None = None) -> dict[str, Any]:
    """Invoke ``keeper-manifest apply`` to rotate a credential.

    Args:
        uid_ref: Keeper Manifest uid_ref of the credential to rotate.
        manifest_path: Path to the rotation-policy manifest file.  When *None*
            the subprocess call is skipped and ``triggered`` is False.

    Returns:
        Mapping with keys ``triggered`` (bool), ``uid_ref`` (str), and
        ``exit_code`` (int or None).
    """
    try:
        _validate_uid_ref(uid_ref)
    except ScannerBridgeError as exc:
        log.warning("trigger_rotation: rejecting invalid uid_ref: %s", exc)
        return {"triggered": False, "uid_ref": str(uid_ref), "exit_code": None, "error": str(exc)}

    if manifest_path is None:
        log.warning(
            "trigger_rotation: no manifest_path provided for uid_ref=%r - skipping",
            uid_ref,
        )
        return {"triggered": False, "uid_ref": uid_ref, "exit_code": None}

    try:
        scoped_manifest, temporary_manifest = _scoped_rotation_manifest(uid_ref, manifest_path)
    except (OSError, ValueError, ScannerBridgeError) as exc:
        log.warning("trigger_rotation: refusing unscoped apply: %s", exc)
        return {"triggered": False, "uid_ref": uid_ref, "exit_code": None, "error": str(exc)}

    if scoped_manifest.startswith("-"):
        if temporary_manifest is not None:
            temporary_manifest.unlink(missing_ok=True)
        return {
            "triggered": False,
            "uid_ref": uid_ref,
            "exit_code": None,
            "error": f"invalid manifest_path: must not start with '-': {scoped_manifest!r}",
        }

    cmd = [
        sys.executable,
        "-P",
        "-m",
        "keeper_manifest",
        "apply",
        "--provider",
        "commander",
        scoped_manifest,
    ]
    log.info("Triggering rotation for uid_ref=%r", uid_ref)
    try:
        # Resolve relative manifest paths before isolating the child's cwd.
        # Python safe-path mode and a private cwd prevent imports from a checkout
        # or Commander config/command files from the webhook process's cwd.
        cmd[-1] = str(Path(scoped_manifest).expanduser().resolve())
        with private_child_cwd() as cwd:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=_ROTATION_TIMEOUT_SECONDS,
                cwd=cwd,
                env=child_env_for_private_cwd(),
            )
    except subprocess.TimeoutExpired as exc:
        log.warning(
            "trigger_rotation: apply timed out after %ds for uid_ref=%r",
            _ROTATION_TIMEOUT_SECONDS,
            uid_ref,
        )
        return {
            "triggered": False,
            "uid_ref": uid_ref,
            "exit_code": None,
            "error": f"rotation apply timed out after {_ROTATION_TIMEOUT_SECONDS}s: {exc}",
        }
    finally:
        if temporary_manifest is not None:
            temporary_manifest.unlink(missing_ok=True)
    if result.returncode != 0:
        log.warning(
            "trigger_rotation: apply exited %d for uid_ref=%r stderr=%r",
            result.returncode,
            uid_ref,
            redact(result.stderr[:500]),
        )
    return {"triggered": True, "uid_ref": uid_ref, "exit_code": result.returncode}


_trigger_rotation = trigger_rotation


def _replay_key(raw_payload: bytes, delivery_id: str | None) -> str:
    """Return the identity used to detect a replayed delivery."""
    # Always hash canonicalized payload bytes (falling back to exact bytes on
    # non-JSON/oversized bodies) so varying X-GitHub-Delivery or whitespace/key
    # order cannot replay a previously accepted signed alert body.
    _ = delivery_id
    digest_bytes = raw_payload
    try:
        parsed = json_loads_limited(
            raw_payload,
            max_bytes=_max_webhook_payload_bytes(),
            max_depth=_max_webhook_json_depth(),
            label="secret scanner webhook payload",
            byte_limit_name="KEEPER_MANIFEST_SECRET_SCANNER_MAX_WEBHOOK_BYTES",
            depth_limit_name="KEEPER_MANIFEST_SECRET_SCANNER_MAX_JSON_DEPTH",
        )
        digest_bytes = json.dumps(
            parsed,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    except (json.JSONDecodeError, ResourceLimitError, UnicodeDecodeError):
        pass
    return "payload:" + hashlib.sha256(digest_bytes).hexdigest()


def _seen_recently(key: str) -> bool:
    """Record *key* and report whether it was already seen inside the TTL window."""
    ttl = _replay_window_seconds()
    now = time.monotonic()
    with _REPLAY_LOCK:
        # Opportunistic eviction keeps the cache bounded without a background task.
        for cached_key, seen_at in list(_REPLAY_CACHE.items()):
            if now - seen_at > ttl:
                del _REPLAY_CACHE[cached_key]
        if key in _REPLAY_CACHE:
            return True
        if len(_REPLAY_CACHE) >= _REPLAY_CACHE_MAX_ENTRIES:
            oldest = min(_REPLAY_CACHE, key=lambda k: _REPLAY_CACHE[k])
            del _REPLAY_CACHE[oldest]
        _REPLAY_CACHE[key] = now
        return False


def handle_alert(
    raw_payload: bytes,
    signature: str,
    manifest_mappings: list[dict[str, Any]],
    dry_run: bool = True,
    manifest_path: str | None = None,
    delivery_id: str | None = None,
) -> dict[str, Any]:
    """Process a scanner webhook alert. Returns action summary dict.

    ``delivery_id`` should be the ``X-GitHub-Delivery`` header. HMAC alone proves
    authenticity but not freshness: without a nonce, a single captured signed
    request could be replayed to re-trigger a live credential rotation at an
    attacker-chosen time, repeatedly. Pass the header whenever it is available.
    """
    try:
        ensure_payload_within_limit(
            raw_payload,
            max_bytes=_max_webhook_payload_bytes(),
            label="secret scanner webhook payload",
            limit_name="KEEPER_MANIFEST_SECRET_SCANNER_MAX_WEBHOOK_BYTES",
        )
    except ResourceLimitError as exc:
        raise ScannerBridgeError(str(exc)) from exc

    secret_env = os.environ.get("SECRET_SCANNER_WEBHOOK_SECRET", "")
    if not secret_env.strip():
        raise ScannerBridgeError(
            "SECRET_SCANNER_WEBHOOK_SECRET is not set - "
            "refusing to process webhook without HMAC verification. "
            "Set this env var to the shared secret configured on the webhook."
        )
    if not verify_github_hmac(raw_payload, signature, secret_env):
        raise ScannerBridgeError("HMAC verification failed - alert rejected")

    # Freshness gate, after authenticity so an unauthenticated caller cannot probe
    # or poison the cache. Returns a skip rather than raising: a webhook sender
    # treats an error as retryable and would storm.
    replay_key = _replay_key(raw_payload, delivery_id)
    if _seen_recently(replay_key):
        log.warning("Duplicate scanner webhook delivery ignored (%s)", replay_key)
        return {"action": "skip", "reason": "duplicate_delivery"}

    try:
        payload = json_loads_limited(
            raw_payload,
            max_bytes=_max_webhook_payload_bytes(),
            max_depth=_max_webhook_json_depth(),
            label="secret scanner webhook payload",
            byte_limit_name="KEEPER_MANIFEST_SECRET_SCANNER_MAX_WEBHOOK_BYTES",
            depth_limit_name="KEEPER_MANIFEST_SECRET_SCANNER_MAX_JSON_DEPTH",
        )
    except (json.JSONDecodeError, ResourceLimitError) as exc:
        raise ScannerBridgeError(f"invalid scanner payload: {exc}") from exc
    alert = normalize_github_alert(payload)

    if alert["state"] != "open":
        return {"action": "skip", "reason": f"alert state={alert['state']}"}

    mapping = find_mapping(alert["secret_type"], manifest_mappings)
    if not mapping:
        log.warning("No Keeper Manifest mapping for the supplied secret_type")
        return {
            "action": "skip",
            "reason": "no_mapping",
            "secret_type": str(alert.get("secret_type", "unknown")),
        }

    uid_ref = _validate_uid_ref(mapping.get("keeper_uid_ref"))
    result = {
        "action": "rotate" if mapping.get("auto_rotate", False) else "ticket",
        "uid_ref": uid_ref,
        "severity": mapping.get("severity", "critical"),
        "dry_run": dry_run,
        "repo": alert["repo"],
        "alert_url": alert["url"],
    }
    if dry_run:
        log.info("[DRY-RUN] Would rotate %s - %r", uid_ref, result)
    elif result["action"] == "rotate":
        log.warning(
            "ROTATION TRIGGERED: uid_ref=%s",
            uid_ref,
        )
        rotation_result = trigger_rotation(uid_ref, manifest_path)
        result["rotation"] = rotation_result

    return result
