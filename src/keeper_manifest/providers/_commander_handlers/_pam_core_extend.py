"""Chunked PAM project extend execution mixin for PamCoreHandler."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.errors import CapabilityError
from keeper_manifest.providers._commander_cli_helpers import _secret_str_unmask_default
from keeper_manifest.providers._commander_handlers._pam_core_helpers import (
    _PAM_EXTEND_USERS_BATCH_SIZE,
    _is_throttle_error,
)
from keeper_manifest.providers.commander_cli import LOGGER


def _runtime_pam_core() -> Any:
    from keeper_manifest.providers._commander_handlers import pam_core

    return pam_core


class _PamCoreExtendMixin:
    """Chunked PAM project extend execution for PamCoreHandler."""

    _run_cmd: Any

    def _run_chunked_pam_project_extend(
        self,
        *,
        base_cmd: list[str],
        trailing_args: list[str],
        users: list[Any],
        resources: list[Any],
        secure_dir: str,
        resource_batch_size: int,
        users_batch_size: int = _PAM_EXTEND_USERS_BATCH_SIZE,
        max_retries: int = 4,
    ) -> None:
        """Execute large ``pam project extend`` payloads in adaptive chunks with throttle retry.

        Phase 1 imports top-level users (50/chunk) so every ``launch_credentials`` /
        ``autofill_credentials`` title resolves cleanly when Phase 2 imports resources
        (``resource_batch_size``/chunk, default 25). Transient 403/429 throttle errors
        back off exponentially (2s, 4s, 8s, 16s).
        """
        chunks: list[tuple[str, dict[str, Any]]] = []
        if users:
            for offset in range(0, len(users), max(1, users_batch_size)):
                chunks.append(
                    (
                        f"users[{offset}:{offset + users_batch_size}]",
                        {
                            "pam_data": {
                                "users": users[offset : offset + users_batch_size],
                                "resources": [],
                            }
                        },
                    )
                )
        for offset in range(0, len(resources), max(1, resource_batch_size)):
            chunks.append(
                (
                    f"resources[{offset}:{offset + resource_batch_size}]",
                    {
                        "pam_data": {
                            "users": [],
                            "resources": resources[offset : offset + resource_batch_size],
                        }
                    },
                )
            )

        with km_fs.OperatorOutputRoot(Path(secure_dir)) as out_root:
            for idx, (label, chunk_payload) in enumerate(chunks, start=1):
                chunk_text = json.dumps(chunk_payload, indent=2, default=_secret_str_unmask_default)
                chunk_path = km_fs.write_text_atomic(
                    out_root,
                    f"extend-chunk-{idx}.json",
                    chunk_text,
                    mode=0o600,
                    label="pam project extend chunk",
                )
                chunk_cmd = [*base_cmd, str(chunk_path), *trailing_args]
                try:
                    attempt = 0
                    while True:
                        try:
                            self._run_cmd(chunk_cmd)
                            break
                        except CapabilityError as exc:
                            if attempt >= max_retries or not _is_throttle_error(exc):
                                if idx > 1:
                                    raise CapabilityError.from_command(
                                        family="pam-environment.v1",
                                        exc=exc,
                                        reason=(
                                            f"chunked pam project extend failed at chunk {idx}/{len(chunks)} "
                                            f"({label}): {exc.reason}"
                                        ),
                                        next_action=(
                                            exc.next_action
                                            or "re-run apply with --adopt to attach markers to records created in earlier chunks"
                                        ),
                                        context={
                                            **exc.context,
                                            "partial_extend_chunks_completed": idx - 1,
                                            "total_extend_chunks": len(chunks),
                                        },
                                    ) from exc
                                raise
                            delay = float(2 ** (attempt + 1))
                            LOGGER.warning(
                                "pam project extend chunk %d/%d (%s) throttled (%s); retrying in %.1fs",
                                idx,
                                len(chunks),
                                label,
                                exc.reason,
                                delay,
                            )
                            _runtime_pam_core().time.sleep(delay)
                            attempt += 1
                finally:
                    try:
                        with km_fs.WorkspaceRoot(
                            chunk_path.parent, label="pam chunk cleanup"
                        ) as cleanup_root:
                            km_fs.unlink_if_exists(
                                cleanup_root, chunk_path.name, label="pam chunk payload"
                            )
                    except FileNotFoundError:
                        pass
