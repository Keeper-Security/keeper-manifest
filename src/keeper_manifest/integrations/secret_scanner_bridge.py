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
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import yaml

from keeper_manifest.core.boundaries import fs
from keeper_manifest.core.path_guard import is_symlink_or_junction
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


def _mapping_allows_repo(mapping: dict[str, Any], repo: str) -> bool:
    """Return True if *mapping*'s explicit repo binding (when present) allows *repo*."""
    raw_bindings: list[str] = []
    for key in ("repository", "repo"):
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            raw_bindings.append(val.strip().lower())
    for list_key in ("repositories", "repos"):
        repos_list = mapping.get(list_key)
        if isinstance(repos_list, list):
            raw_bindings.extend(
                str(item).strip().lower() for item in repos_list if str(item).strip()
            )
    if not raw_bindings:
        return True
    target = repo.strip().lower()
    if not target:
        return False
    return target in raw_bindings


def _has_repo_binding(mapping: dict[str, Any]) -> bool:
    for key in ("repository", "repo"):
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return True
    return any(
        isinstance(mapping.get(list_key), list)
        and any(str(item).strip() for item in mapping[list_key])
        for list_key in ("repositories", "repos")
    )


def find_mapping(
    secret_type: str,
    mappings: list[dict[str, Any]],
    *,
    repo: str | None = None,
    require_repo_binding: bool = False,
) -> dict[str, Any] | None:
    """Find the unique mapping matching the detected secret type and repo binding.

    When *require_repo_binding* is True and *repo* is supplied, refuses any matching
    mapping lacking an explicit repository allowlist or any alert missing *repo*.
    """
    if repo is not None and not str(repo).strip():
        raise ScannerBridgeError(
            "alert missing repository.full_name; refusing unpinned scanner event"
        )
    target = secret_type.lower()
    matches = [
        m
        for m in mappings
        if str(m.get("secret_type", "")).lower() == target
        and (repo is None or _mapping_allows_repo(m, repo))
    ]
    if len(matches) > 1:
        raise ScannerBridgeError(
            f"Ambiguous mapping for secret_type {secret_type!r}: found {len(matches)} matches"
        )
    if not matches:
        return None
    selected = matches[0]
    if require_repo_binding and not _has_repo_binding(selected):
        raise ScannerBridgeError(
            f"scanner mapping for {secret_type!r} has no explicit repository binding; "
            "configure mapping.repositories, manifest_repos, or SECRET_SCANNER_ALLOWED_REPOS"
        )
    return selected


def _scoped_rotation_manifest(uid_ref: str, manifest_path: str) -> tuple[str, Path | None]:
    """Create a one-resource rotation manifest for the webhook-triggered apply."""
    _validate_uid_ref(uid_ref)
    source = Path(manifest_path)
    if is_symlink_or_junction(source):
        raise ScannerBridgeError(
            f"rotation-policy manifest must not be a symlink: {manifest_path!r}"
        )
    if not source.exists() or not source.is_file():
        raise ScannerBridgeError(
            f"rotation-policy manifest not found or not a regular file: {manifest_path!r}"
        )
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
    tmp_dir = Path(tempfile.mkdtemp(prefix="keeper-rotation-"))
    try:
        with fs.PrivateTempRoot(tmp_dir) as temp_root:
            out_path = fs.write_text_atomic(
                temp_root,
                "keeper-rotation-manifest.yaml",
                yaml.safe_dump(scoped, sort_keys=False),
                mode=0o600,
                label="scoped rotation manifest",
            )
    except Exception:
        fs.rmtree_no_follow(tmp_dir, ignore_errors=True)
        raise
    return str(out_path), out_path


_UNSUPPORTED_ROTATION_REASON = (
    "immediate rotation via secret_scanner_bridge is unsupported "
    "(use pam action rotate -r <UID>; see docs/integrations/SECRET_SCANNER_BRIDGE.md)"
)


def trigger_rotation(uid_ref: str, manifest_path: str | None = None) -> dict[str, Any]:
    """Fail closed instead of invoking policy ``apply`` as immediate credential rotation.

    Policy ``apply`` only runs ``pam rotation edit`` (and NOOPs when the policy
    already matches), so reporting ``triggered=True`` would falsely claim a
    credential was rotated. Immediate rotation requires ``pam action rotate``.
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
        return {
            "triggered": False,
            "supported": False,
            "uid_ref": uid_ref,
            "exit_code": None,
            "reason": _UNSUPPORTED_ROTATION_REASON,
        }

    log.warning(
        "trigger_rotation: refusing policy apply as immediate rotation for uid_ref=%r: %s",
        uid_ref,
        _UNSUPPORTED_ROTATION_REASON,
    )
    return {
        "triggered": False,
        "supported": False,
        "uid_ref": uid_ref,
        "exit_code": None,
        "reason": _UNSUPPORTED_ROTATION_REASON,
    }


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
    manifest_repos: list[str] | tuple[str, ...] | set[str] | None = None,
) -> dict[str, Any]:
    """Process a scanner webhook alert. Returns action summary dict.

    ``delivery_id`` should be the ``X-GitHub-Delivery`` header. HMAC alone proves
    authenticity but not freshness: without a nonce, a single captured signed
    request could be replayed to re-trigger a live credential rotation at an
    attacker-chosen time, repeatedly. Pass the header whenever it is available.
    Non-dry-run calls require an explicit root repository allowlist via
    ``manifest_repos`` or ``SECRET_SCANNER_ALLOWED_REPOS``.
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

    alert_repo = str(alert.get("repo") or "").strip().lower()
    if not alert_repo:
        raise ScannerBridgeError(
            "alert missing repository.full_name; refusing unpinned scanner event"
        )

    raw_allowed_repos = os.environ.get("SECRET_SCANNER_ALLOWED_REPOS", "")
    env_allowed = {item.strip().lower() for item in raw_allowed_repos.split(",") if item.strip()}
    manifest_allowed = {
        str(item).strip().lower() for item in (manifest_repos or ()) if str(item).strip()
    }
    if not dry_run and not (env_allowed or manifest_allowed):
        raise ScannerBridgeError(
            "non-dry-run scanner alert has no explicit repository allowlist; "
            "pass manifest_repos or set SECRET_SCANNER_ALLOWED_REPOS"
        )
    if env_allowed and alert_repo not in env_allowed:
        raise ScannerBridgeError(
            f"repository {alert.get('repo')!r} is not in SECRET_SCANNER_ALLOWED_REPOS"
        )
    if manifest_allowed and alert_repo not in manifest_allowed:
        raise ScannerBridgeError(
            f"repository {alert.get('repo')!r} is not in manifest repos allowlist"
        )

    mapping = find_mapping(
        alert["secret_type"],
        manifest_mappings,
        repo=alert_repo,
        require_repo_binding=not (env_allowed or manifest_allowed),
    )
    if not mapping:
        log.warning("No Keeper Manifest mapping for the supplied secret_type")
        return {
            "action": "skip",
            "reason": "no_mapping",
            "secret_type": str(alert.get("secret_type", "unknown")),
        }

    uid_ref = _validate_uid_ref(mapping.get("keeper_uid_ref"))
    wants_rotation = bool(mapping.get("auto_rotate", False))
    result: dict[str, Any] = {
        "action": "rotation_unsupported" if wants_rotation else "ticket",
        "uid_ref": uid_ref,
        "severity": mapping.get("severity", "critical"),
        "dry_run": dry_run,
        "repo": alert["repo"],
        "alert_url": alert["url"],
    }
    if dry_run:
        if wants_rotation:
            result["reason"] = _UNSUPPORTED_ROTATION_REASON
            log.warning(
                "[DRY-RUN] ROTATION UNSUPPORTED for %s - %s",
                uid_ref,
                _UNSUPPORTED_ROTATION_REASON,
            )
        else:
            log.info("[DRY-RUN] Would open ticket for %s - %r", uid_ref, result)
    elif wants_rotation:
        rotation_result = trigger_rotation(uid_ref, manifest_path)
        result["rotation"] = rotation_result
        result["action"] = (
            "rotate" if rotation_result.get("triggered") is True else "rotation_unsupported"
        )
        if result["action"] == "rotate":
            log.warning("ROTATION TRIGGERED: uid_ref=%s", uid_ref)
        else:
            log.warning(
                "ROTATION UNSUPPORTED: uid_ref=%s reason=%s",
                uid_ref,
                rotation_result.get("reason") or rotation_result.get("error") or "not triggered",
            )

    return result
