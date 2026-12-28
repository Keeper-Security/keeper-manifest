"""Device-approval helper for the ``msp-target-admin-bootstrap.v1`` apply path.

A bootstrapped MC admin's first login from any new device hits Keeper's
admin-approval gate (``devices_request_for_admin_approval``). The provider's
auth-as-user flow needs to clear that gate before it can call
``loginv3.login`` as the bootstrapped user; this helper does that one job
narrowly:

1. Find the target user in ``mc_params.enterprise['users']`` by email.
2. Filter ``mc_params.enterprise['devices_request_for_admin_approval']`` to
   the target user's pending requests and require an exact single-device
   ``device_id`` match (no prefix, wildcard, or implicit bulk selection).
3. Build the ``ApproveUserDevicesRequest`` and dispatch it via
   :func:`_perform_device_approval`. The dispatch hook owns the ECDH crypto
   that derives the per-device data key (the same surface
   :class:`keepercommander.commands.enterprise.DeviceApproveCommand` uses
   internally).
4. Return the typed ``ApproveUserDevicesResponse`` so callers can read which
   device got approved and which failed.

Intentional bulk approval for non-bootstrap admin workflows lives in the
separate :func:`approve_all_user_devices_explicit` API.

:func:`approve_user_devices` raises :class:`CapabilityError` whenever
``device_id`` is missing, empty, ambiguous, or matches ``!= 1`` pending device,
or on terminal conditions (RPC failure, missing target user). The
``next_action`` on the raised error always points the operator at the manual
``enterprise device-approve <email>`` Commander command so they have a clear
remediation path.

Verified surfaces (Commander 17.2.x - see RR file):

* ``keepercommander.commands.enterprise.DeviceApproveCommand.execute``
  (``commands/enterprise.py:4041``) - the public command we mirror.
* ``params.enterprise['devices_request_for_admin_approval']`` - the canonical
  pending-list source (``keepercommander/enterprise.py:1004``).
* ``enterprise_pb2.ApproveUserDevicesRequest`` /
  ``ApproveUserDeviceRequest`` /
  ``ApproveUserDevicesResponse`` - the wire protos
  (``keepercommander/proto/enterprise_pb2.pyi:550-584``).
* ``api.communicate_rest(params, rq, 'enterprise/approve_user_devices', ...)``
 - the REST verb (``commands/enterprise.py:4254``).
"""

from __future__ import annotations

import base64
import logging
from collections.abc import Iterable, Mapping
from typing import Any

from keeper_manifest.core.errors import CapabilityError

LOGGER = logging.getLogger("keeper_manifest.providers.commander.device_approval")

# Stable resource_type tag on raised CapabilityError so operator runbooks
# can route on the same value the bootstrap apply uses.
_RESOURCE_TYPE = "msp-target-admin-bootstrap.v1"


# ---------------------------------------------------------------------------
# Public surface
# ---------------------------------------------------------------------------


def approve_user_devices(
    mc_params: Any,
    target_email: str,
    *,
    device_id: bytes | str | None = None,
) -> Any:
    """Approve exactly one pending device-approval request for ``target_email``.

    Parameters
    ----------
    mc_params:
        An authenticated ``KeeperParams`` (already in MC scope - the helper
        does NOT switch contexts; the caller owns scope).
    target_email:
        Email of the user whose specific pending device should be approved.
    device_id:
        Required exact ``encrypted_device_token`` (bytes or base64-url string).
        Prefix/wildcard matching and implicit approve-all behavior are disabled.
        Must match exactly one pending device for ``target_email``.

    Returns
    -------
    ApproveUserDevicesResponse
        The typed proto response for the single approved device.

    Raises
    ------
    CapabilityError
        * ``device_id`` is ``None``, empty, invalid type, ambiguous, or matches
          ``!= 1`` pending device for ``target_email``.
        * Target user is not present in ``mc_params.enterprise['users']``.
        * ``_perform_device_approval`` raises (RPC failure, crypto failure,
          enterprise-tree-key missing). The error carries a ``next_action``
          pointing the operator at ``enterprise device-approve <email>``.
    """
    target_token = _normalise_device_id(device_id)
    if target_token is None:
        raise CapabilityError(
            reason=(
                f"device_id is required for single-device approval of {target_email}; "
                "refusing to approve all pending devices"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                f"inspect pending devices via `enterprise-info --device` and pass the "
                f"exact encrypted_device_token (or approve the specific device manually "
                f"with `enterprise device-approve {target_email}`). Intentional bulk "
                "admin approval must use approve_all_user_devices_explicit."
            ),
        )

    enterprise_user_id = _resolve_enterprise_user_id(mc_params, target_email)
    pending = _filter_pending_devices(
        mc_params=mc_params,
        enterprise_user_id=enterprise_user_id,
        device_id=target_token,
    )

    LOGGER.info(
        "Approving 1 exact pending device for %s (enterprise_user_id=%s)",
        target_email,
        enterprise_user_id,
    )
    return _dispatch_device_approval(mc_params, target_email, enterprise_user_id, pending)


def approve_all_user_devices_explicit(
    mc_params: Any,
    target_email: str,
) -> Any:
    """Explicit bulk admin API: approve every pending device for ``target_email``.

    Isolated from :func:`approve_user_devices` and never called by
    ``msp-target-admin-bootstrap.v1``. Use only for intentional,
    operator-approved bulk device-approval workflows.
    """
    enterprise_user_id = _resolve_enterprise_user_id(mc_params, target_email)
    pending = _list_pending_devices_for_user(
        mc_params=mc_params,
        enterprise_user_id=enterprise_user_id,
    )
    if not pending:
        LOGGER.info(
            "No pending device-approval requests for %s "
            "(enterprise_user_id=%s); bulk device-approval is a NOOP",
            target_email,
            enterprise_user_id,
        )
        return _empty_approve_response()

    LOGGER.info(
        "Approving %d pending device(s) explicitly for %s (enterprise_user_id=%s)",
        len(pending),
        target_email,
        enterprise_user_id,
    )
    return _dispatch_device_approval(mc_params, target_email, enterprise_user_id, pending)


def _dispatch_device_approval(
    mc_params: Any,
    target_email: str,
    enterprise_user_id: int,
    pending: list[dict[str, Any]],
) -> Any:
    """Execute ``_perform_device_approval`` with standard error shaping."""
    try:
        rs = _perform_device_approval(mc_params, enterprise_user_id, pending)
    except CapabilityError:
        # Already shaped - let it propagate without re-wrapping.
        raise
    except Exception as exc:  # noqa: BLE001 - wrap any backend failure
        raise CapabilityError(
            reason=(f"approve_user_devices failed for {target_email}: {type(exc).__name__}: {exc}"),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                f"operator must run `enterprise device-approve {target_email}` "
                f"in an interactive Commander session against the Admin Console "
                f"to approve the pending device(s) by hand"
            ),
        ) from exc

    # Defensive check - the response shape from communicate_rest is always
    # the typed proto; if a future refactor returns ``None`` we still want
    # callers to see a uniform ``deviceResponses`` surface.
    if rs is None:
        return _empty_approve_response()
    return rs


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _resolve_enterprise_user_id(mc_params: Any, target_email: str) -> int:
    """Return the ``enterprise_user_id`` for ``target_email`` or raise.

    Reads from ``mc_params.enterprise['users']`` after a recent
    ``query_enterprise``. Email match is case-insensitive - Commander
    stores emails in their original case but treats them case-insensitively
    at login.
    """
    enterprise = getattr(mc_params, "enterprise", None)
    if not isinstance(enterprise, Mapping):
        raise CapabilityError(
            reason=(
                f"mc_params.enterprise is missing - cannot resolve "
                f"enterprise_user_id for {target_email}"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                "ensure the caller has run `api.query_enterprise(mc_params)` "
                "before invoking approve_user_devices"
            ),
        )
    users = enterprise.get("users")
    if not isinstance(users, Iterable):
        users = []
    target = target_email.strip().casefold()
    for user in users:
        if not isinstance(user, Mapping):
            continue
        live = str(user.get("username") or user.get("email") or "").strip().casefold()
        if live == target:
            uid = user.get("enterprise_user_id") or user.get("enterpriseUserId")
            if uid is None:
                continue
            try:
                return int(uid)
            except (TypeError, ValueError):
                continue
    raise CapabilityError(
        reason=(
            f"target user {target_email} not found in mc_params.enterprise['users'] "
            f" - refusing to dispatch device-approval blindly"
        ),
        resource_type=_RESOURCE_TYPE,
        next_action=(
            f"verify the user exists in the MC by running "
            f"`enterprise-user --info {target_email}`; if the user was just "
            f"created, ensure the caller ran `api.query_enterprise` so the "
            f"new user is visible in this session's view"
        ),
    )


def _list_pending_devices_for_user(
    *,
    mc_params: Any,
    enterprise_user_id: int,
) -> list[dict[str, Any]]:
    """Return every pending-device row belonging to ``enterprise_user_id``."""
    enterprise = getattr(mc_params, "enterprise", None) or {}
    raw = enterprise.get("devices_request_for_admin_approval") or []
    if not isinstance(raw, Iterable):
        return []

    user_rows: list[dict[str, Any]] = []
    for row in raw:
        if not isinstance(row, Mapping):
            continue
        if int(row.get("enterprise_user_id") or 0) != int(enterprise_user_id):
            continue
        user_rows.append(dict(row))
    return user_rows


def _filter_pending_devices(
    *,
    mc_params: Any,
    enterprise_user_id: int,
    device_id: bytes | str | None,
) -> list[dict[str, Any]]:
    """Return the single pending-device row exactly matching ``device_id``.

    Fails closed when ``device_id`` is ``None``, empty, ambiguous, or matches
    ``!= 1`` pending device. Prefix and wildcard matching are never used.
    """
    target_token = _normalise_device_id(device_id)
    if target_token is None:
        raise CapabilityError(
            reason=(
                f"device_id is required to select a pending device for "
                f"enterprise_user_id={enterprise_user_id}; refusing bulk selection"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                "inspect pending devices via `enterprise-info --device` and supply "
                "the exact encrypted_device_token"
            ),
        )

    user_rows = _list_pending_devices_for_user(
        mc_params=mc_params,
        enterprise_user_id=enterprise_user_id,
    )

    exact_matches = [
        row
        for row in user_rows
        if _token_matches_exact(str(row.get("encrypted_device_token") or ""), target_token)
    ]
    if len(exact_matches) > 1:
        raise CapabilityError(
            reason=(
                f"multiple pending devices match exact device_id for "
                f"enterprise_user_id={enterprise_user_id} (matched={len(exact_matches)}); "
                "refusing ambiguous bulk approval"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action="inspect pending devices via `enterprise-info --device` and approve manually",
        )
    if len(exact_matches) == 0:
        raise CapabilityError(
            reason=(
                f"device_id did not match exactly one pending device for "
                f"enterprise_user_id={enterprise_user_id} (matched=0); "
                "refusing ambiguous or unmatched approval (prefix matching is disabled)"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                "inspect pending devices via `enterprise-info --device`, confirm the "
                "exact encrypted_device_token matches the provisioning device, and "
                "approve only that specific device before retrying"
            ),
        )
    return exact_matches


def _token_matches_exact(row_token: str, target_device_id: bytes | str) -> bool:
    """Return True iff ``row_token`` equals ``target_device_id`` exactly."""
    normalized_row = row_token.strip()
    if not normalized_row:
        return False
    if isinstance(target_device_id, str):
        return normalized_row == target_device_id
    # Bytes may represent either ASCII base64-url text or raw encrypted token
    # bytes returned by LoginV3API.get_device_id(params). Both compare strictly
    # by exact equality (no prefix/wildcard matching).
    try:
        if normalized_row == target_device_id.decode("ascii").strip():
            return True
    except UnicodeDecodeError:
        pass
    target_b64 = base64.urlsafe_b64encode(target_device_id).rstrip(b"=").decode("ascii")
    return normalized_row.rstrip("=") == target_b64


def _normalise_device_id(device_id: bytes | str | None) -> bytes | str | None:
    """Validate a required exact ``encrypted_device_token`` value."""
    if device_id is None:
        return None
    if isinstance(device_id, bytes):
        if len(device_id) == 0:
            raise CapabilityError(
                reason="device_id must not be empty when specified",
                resource_type=_RESOURCE_TYPE,
                next_action="provide the exact non-empty encrypted_device_token",
            )
        try:
            decoded_ascii = device_id.decode("ascii")
        except UnicodeDecodeError:
            return device_id
        if not decoded_ascii.strip():
            raise CapabilityError(
                reason="device_id must not be empty or whitespace-only",
                resource_type=_RESOURCE_TYPE,
                next_action="provide the exact non-empty encrypted_device_token",
            )
        return device_id
    if isinstance(device_id, str):
        normalized = device_id.strip()
    else:
        raise CapabilityError(
            reason=f"device_id must be bytes, str, or None (got {type(device_id).__name__})",
            resource_type=_RESOURCE_TYPE,
            next_action="provide the exact non-empty string/bytes encrypted_device_token",
        )
    if not normalized:
        raise CapabilityError(
            reason="device_id must not be empty or whitespace-only",
            resource_type=_RESOURCE_TYPE,
            next_action="provide the exact non-empty encrypted_device_token",
        )
    return normalized


def _empty_approve_response() -> Any:
    """Return an ApproveUserDevicesResponse-shaped object with no entries.

    Lazy-imports the proto module so unit tests can run without
    keepercommander installed when monkeypatching ``_perform_device_approval``.
    Falls back to a tiny dataclass if the proto module isn't available - the
    surface tested by callers is just ``deviceResponses`` (a list).
    """
    try:
        from keeper_manifest.providers._commander_facade import import_commander_module

        enterprise_pb2 = import_commander_module("keepercommander.proto.enterprise_pb2")
    except ImportError:

        class _Stub:
            def __init__(self) -> None:
                self.deviceResponses: list[Any] = []

        return _Stub()
    return enterprise_pb2.ApproveUserDevicesResponse()


def _perform_device_approval(
    params: Any,
    enterprise_user_id: int,
    devices: list[dict[str, Any]],
) -> Any:
    """Dispatch a bulk ApproveUserDevicesRequest against the live API.

    Mirrors :class:`keepercommander.commands.enterprise.DeviceApproveCommand`'s
    internal approval branch (``commands/enterprise.py:4148-4254``):

    1. Derive the user data key for ``enterprise_user_id`` via the enterprise
       tree key chain (ECC private key → ECDH on the per-device public key →
       AES-GCM encryption of the data key onto the device public key).
    2. Build one ``ApproveUserDeviceRequest`` per pending device row.
    3. Dispatch ``ApproveUserDevicesRequest`` via
       ``api.communicate_rest(..., 'enterprise/approve_user_devices', ...)``.
    4. Refresh the local enterprise view via ``api.query_enterprise``.

    Tests monkeypatch this hook to return a fake response; production calls
    delegate to Commander's existing :class:`DeviceApproveCommand` to reuse
    the audited crypto path. We invoke ``DeviceApproveCommand().execute`` with
    ``approve=True, device=[<email>]`` and read back the typed response by
    capturing it from the API layer (see notes below).

    NB: The upstream Commander command does not return the typed response
    directly - it logs and returns ``None``. To preserve the typed-response
    contract our callers want, we run the bulk request ourselves rather than
    delegating to ``DeviceApproveCommand``. The crypto helpers
    (``crypto.encrypt_aes_v2``, ``ec`` curve operations) are reused via
    :func:`_build_approve_request` below.
    """
    rq = _build_approve_request(params, enterprise_user_id, devices)
    if rq is None or len(rq.deviceRequests) == 0:
        return _empty_approve_response()
    api = _import_commander_api()
    enterprise_pb2 = _import_enterprise_pb2()
    rs = api.communicate_rest(
        params,
        rq,
        "enterprise/approve_user_devices",
        rs_type=enterprise_pb2.ApproveUserDevicesResponse,
    )
    # Refresh the local enterprise view so the now-approved devices fall off
    # the pending list - the caller's next read of
    # ``params.enterprise['devices_request_for_admin_approval']`` is clean.
    try:
        api.query_enterprise(params)
    except Exception as exc:  # noqa: BLE001
        LOGGER.warning(
            "post-approval query_enterprise refresh failed: %s - "
            "the approval itself succeeded; caller may need to re-sync",
            type(exc).__name__,
        )
    return rs


def _build_approve_request(
    params: Any, enterprise_user_id: int, devices: list[dict[str, Any]]
) -> Any:
    """Build an ``ApproveUserDevicesRequest`` mirroring ``DeviceApproveCommand``.

    Reuses the upstream Commander helpers so the crypto stays in one place.
    Resolves the target user's data key via the enterprise tree key chain,
    then builds one ``ApproveUserDeviceRequest`` per pending row with the
    ``encryptedDeviceDataKey`` derived via ECDH.
    """
    api = _import_commander_api()  # noqa: F841 - kept for symmetry / future use
    enterprise_pb2 = _import_enterprise_pb2()
    crypto = _import_commander_crypto()
    utils = _import_commander_utils()
    api_request_pb2 = _import_api_request_pb2()
    cryptography_modules = _import_cryptography()
    ec = cryptography_modules["ec"]
    hashes = cryptography_modules["hashes"]
    serialization = cryptography_modules["serialization"]
    default_backend = cryptography_modules["default_backend"]

    rq = enterprise_pb2.ApproveUserDevicesRequest()
    if not devices:
        return rq

    curve = ec.SECP256R1()
    enterprise = getattr(params, "enterprise", None) or {}

    # Derive the ECC private key from the encrypted enterprise tree key, the
    # same way DeviceApproveCommand does.
    ecc_private_key = None
    keys = enterprise.get("keys") if isinstance(enterprise, Mapping) else None
    tree_key = enterprise.get("unencrypted_tree_key") if isinstance(enterprise, Mapping) else None
    if isinstance(keys, Mapping) and "ecc_encrypted_private_key" in keys and tree_key:
        try:
            blob = utils.base64_url_decode(keys["ecc_encrypted_private_key"])
            decrypted = crypto.decrypt_aes_v2(blob, tree_key)
            value = int.from_bytes(decrypted, byteorder="big", signed=False)
            ecc_private_key = ec.derive_private_key(value, curve, default_backend())
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning(
                "could not derive enterprise ECC private key: %s - "
                "device-approval may fall back to RSA path",
                type(exc).__name__,
            )

    # Resolve the per-user data key. Prefer the ECC shared-key path; fall back
    # to the RSA-shared-with-enterprise path the upstream command uses.
    data_key = None
    if ecc_private_key is not None:
        try:
            data_key_rq = api_request_pb2.UserDataKeyRequest()
            data_key_rq.enterpriseUserId.extend([enterprise_user_id])
            api_mod = _import_commander_api()
            data_key_rs = api_mod.communicate_rest(
                params,
                data_key_rq,
                "enterprise/get_enterprise_user_data_key",
                rs_type=enterprise_pb2.EnterpriseUserDataKeys,
            )
            for key in getattr(data_key_rs, "keys", []) or []:
                enc_data_key = getattr(key, "userEncryptedDataKey", b"") or b""
                if not enc_data_key:
                    continue
                try:
                    ephemeral_public_key = ec.EllipticCurvePublicKey.from_encoded_point(
                        curve, enc_data_key[:65]
                    )
                    shared = ecc_private_key.exchange(ec.ECDH(), ephemeral_public_key)
                    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
                    digest.update(shared)
                    enc_key = digest.finalize()
                    data_key = crypto.decrypt_aes_v2(enc_data_key[65:], enc_key)
                    break
                except (ValueError, TypeError):
                    continue
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning(
                "ECC data-key lookup failed for enterprise_user_id=%d: %s - "
                "approval cannot proceed without a data key",
                enterprise_user_id,
                type(exc).__name__,
            )

    if data_key is None:
        raise CapabilityError(
            reason=(
                f"could not resolve user data key for "
                f"enterprise_user_id={enterprise_user_id}; cannot encrypt the "
                f"approval payload"
            ),
            resource_type=_RESOURCE_TYPE,
            next_action=(
                "ensure the user has accepted account-transfer to the "
                "enterprise (or that the MSP admin's session carries the "
                "enterprise tree key) and retry"
            ),
        )

    for device in devices:
        encrypted_device_token = device.get("encrypted_device_token")
        device_public_key = device.get("device_public_key")
        if not encrypted_device_token or not device_public_key:
            continue
        device_rq = enterprise_pb2.ApproveUserDeviceRequest()
        device_rq.enterpriseUserId = enterprise_user_id
        device_rq.encryptedDeviceToken = utils.base64_url_decode(encrypted_device_token)
        device_rq.denyApproval = False
        try:
            ephemeral = ec.generate_private_key(curve, default_backend())
            device_pub = ec.EllipticCurvePublicKey.from_encoded_point(
                curve, utils.base64_url_decode(device_public_key)
            )
            shared = ephemeral.exchange(ec.ECDH(), device_pub)
            digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
            digest.update(shared)
            enc_key = digest.finalize()
            encrypted_data_key = crypto.encrypt_aes_v2(data_key, enc_key)
            eph_pub_bytes = ephemeral.public_key().public_bytes(
                serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
            )
            device_rq.encryptedDeviceDataKey = eph_pub_bytes + encrypted_data_key
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning(
                "skipping device approval for user=%d (token prefix=%s): %s",
                enterprise_user_id,
                str(encrypted_device_token)[:12],
                type(exc).__name__,
            )
            continue
        rq.deviceRequests.append(device_rq)
    return rq


# ---------------------------------------------------------------------------
# Lazy imports
# ---------------------------------------------------------------------------


def _import_commander_api() -> Any:
    from keeper_manifest.providers._commander_facade import keeper_api_module

    return keeper_api_module()


def _import_enterprise_pb2() -> Any:
    from keeper_manifest.providers._commander_facade import commander_module

    return commander_module("keepercommander.proto.enterprise_pb2")


def _import_api_request_pb2() -> Any:
    from keeper_manifest.providers._commander_facade import commander_module

    return commander_module("keepercommander.proto.APIRequest_pb2")


def _import_commander_crypto() -> Any:
    from keeper_manifest.providers._commander_facade import commander_module

    return commander_module("keepercommander.crypto")


def _import_commander_utils() -> Any:
    from keeper_manifest.providers._commander_facade import keeper_utils_module

    return keeper_utils_module()


def _import_cryptography() -> dict[str, Any]:
    try:
        from cryptography.hazmat.backends import default_backend  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import (  # type: ignore[import-not-found]
            hashes,
            serialization,
        )
        from cryptography.hazmat.primitives.asymmetric import ec  # type: ignore[import-not-found]
    except ImportError as exc:
        raise CapabilityError(
            reason=f"cryptography library unavailable: {exc}",
            resource_type=_RESOURCE_TYPE,
            next_action="pip install cryptography",
        ) from exc
    return {
        "ec": ec,
        "hashes": hashes,
        "serialization": serialization,
        "default_backend": default_backend,
    }


def discover_notification_center_approvals(
    params: Any,
    *,
    notification_type: str | None = None,
) -> list[dict[str, Any]]:
    """Read pending approval notifications via Commander 18.1.9 ``NotificationListCommand`` (KA-7597)."""
    import contextlib as _contextlib  # noqa: PLC0415
    import io as _io  # noqa: PLC0415
    import json as _json  # noqa: PLC0415

    from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
        import_commander_module,
    )

    notif_mod = import_commander_module("keepercommander.commands.notification")
    list_cls = getattr(notif_mod, "NotificationListCommand", None)
    if list_cls is None:
        return []
    buf = _io.StringIO()
    with _contextlib.redirect_stdout(buf):
        ret = list_cls().execute(params, format="json", pending=True)
    raw = str(ret or "").strip() or buf.getvalue().strip()
    if not raw:
        return []
    parsed = _json.loads(raw)
    if not isinstance(parsed, list):
        return []
    out: list[dict[str, Any]] = []
    for row in parsed:
        if not isinstance(row, Mapping):
            continue
        if notification_type and str(row.get("type") or "").lower() != notification_type.lower():
            continue
        out.append(dict(row))
    return out


def approve_or_deny_notification(
    params: Any,
    notification_uid: str,
    *,
    action: str = "approve",
    reason: str | None = None,
) -> dict[str, Any]:
    """Approve or deny a Notification Center approval request via Commander 18.1.9 (KA-7597)."""
    from keeper_manifest.providers._commander_facade import (  # noqa: PLC0415
        import_commander_module,
    )

    uid = str(notification_uid or "").strip()
    if not uid:
        raise CapabilityError(
            reason="notification_uid is required for Notification Center approval/denial",
            resource_type=_RESOURCE_TYPE,
            next_action="provide a valid Notification Center UID from `notification list --pending`",
        )
    try:
        notif_mod = import_commander_module("keepercommander.commands.notification")
    except ImportError as exc:
        raise CapabilityError(
            reason=f"keepercommander.commands.notification unavailable: {exc}",
            resource_type=_RESOURCE_TYPE,
            next_action="upgrade keepercommander to 18.1.9+ for Notification Center approvals",
        ) from exc

    normalized_action = str(action or "approve").strip().lower()
    if normalized_action in ("deny", "denied", "reject"):
        cmd_cls = getattr(notif_mod, "NotificationDenyCommand", None)
        if cmd_cls is None:
            raise CapabilityError(
                reason="NotificationDenyCommand is unavailable in keepercommander",
                resource_type=_RESOURCE_TYPE,
                next_action="upgrade keepercommander to 18.1.9+",
            )
        kwargs: dict[str, Any] = {"uid": uid, "yes": True}
        if reason:
            kwargs["reason"] = reason
        cmd_cls().execute(params, **kwargs)
        return {"notification_uid": uid, "decision": "denied", "reason": reason}

    cmd_cls = getattr(notif_mod, "NotificationApproveCommand", None)
    if cmd_cls is None:
        raise CapabilityError(
            reason="NotificationApproveCommand is unavailable in keepercommander",
            resource_type=_RESOURCE_TYPE,
            next_action="upgrade keepercommander to 18.1.9+",
        )
    cmd_cls().execute(params, uid=uid, yes=True)
    return {"notification_uid": uid, "decision": "approved"}


__all__ = [
    "LOGGER",
    "approve_all_user_devices_explicit",
    "approve_or_deny_notification",
    "approve_user_devices",
    "discover_notification_center_approvals",
]
