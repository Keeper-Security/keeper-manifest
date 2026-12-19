"""Helpers for the multi-context apply envelope CLI flow."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import click
import yaml

from keeper_manifest.core.models_apply_envelope import (
    APPLY_ENVELOPE_CONTEXTS,
    ApplyEnvelopeContext,
)


@dataclass(frozen=True)
class ContextOverride:
    config_path: Path | None = None
    ksm_record_uid: str | None = None


def parse_context_overrides(raw: tuple[str, ...]) -> dict[str, ContextOverride]:
    overrides: dict[str, ContextOverride] = {}
    for entry in raw:
        if "=" not in entry:
            raise click.UsageError(
                "invalid --context value; expected NAME=VALUE "
                "(example: --context msp=/path/to/commander-config.json)"
            )
        name, value = (part.strip() for part in entry.split("=", 1))
        if not name or not value:
            raise click.UsageError(
                "invalid --context value; expected NAME=VALUE "
                "(example: --context vault=/path/to/commander-config.json)"
            )
        if name not in APPLY_ENVELOPE_CONTEXTS:
            raise click.UsageError(
                f"unknown --context name {name!r}; expected one of {APPLY_ENVELOPE_CONTEXTS}"
            )
        if name in overrides:
            raise click.UsageError(f"duplicate --context value for {name!r}")
        if value.startswith("ksm:"):
            record_uid = value.removeprefix("ksm:").strip()
            if not record_uid:
                raise click.UsageError("ksm context override requires ksm:<record-uid>")
            overrides[name] = ContextOverride(ksm_record_uid=record_uid)
            continue
        config_path = Path(value).expanduser()
        overrides[name] = ContextOverride(config_path=config_path)
    return overrides


def ordered_contexts(contexts: list[ApplyEnvelopeContext]) -> list[ApplyEnvelopeContext]:
    order = {name: idx for idx, name in enumerate(APPLY_ENVELOPE_CONTEXTS)}
    return sorted(contexts, key=lambda ctx: order.get(ctx.name, 99))


_CONTEXT_ISOLATED_ENV_VARS: tuple[str, ...] = (
    "KEEPER_COMMANDER_CONFIG",
    "KEEPER_CONFIG",
    "KEEPER_MANIFEST_LOGIN_HELPER",
    "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
    "KEEPER_EMAIL",
    "KEEPER_PASSWORD",
    "KEEPER_TOTP_SECRET",
    "KEEPER_SERVER",
)


@contextmanager
def apply_context_env(override: ContextOverride | None) -> Iterator[None]:
    if override is None:
        yield
        return
    env_backup = {key: os.environ.get(key) for key in _CONTEXT_ISOLATED_ENV_VARS}
    try:
        if override.config_path is not None:
            for key in (
                "KEEPER_COMMANDER_CONFIG",
                "KEEPER_MANIFEST_LOGIN_HELPER",
                "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
                "KEEPER_EMAIL",
                "KEEPER_PASSWORD",
                "KEEPER_TOTP_SECRET",
                "KEEPER_SERVER",
            ):
                os.environ.pop(key, None)
            os.environ["KEEPER_CONFIG"] = str(override.config_path)
        if override.ksm_record_uid is not None:
            for key in (
                "KEEPER_COMMANDER_CONFIG",
                "KEEPER_CONFIG",
                "KEEPER_EMAIL",
                "KEEPER_PASSWORD",
                "KEEPER_TOTP_SECRET",
                "KEEPER_SERVER",
            ):
                os.environ.pop(key, None)
            os.environ["KEEPER_MANIFEST_LOGIN_HELPER"] = "ksm"
            os.environ["KEEPER_MANIFEST_KSM_CREDS_RECORD_UID"] = override.ksm_record_uid
        yield
    finally:
        for key, value in env_backup.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def materialize_context_manifest(
    envelope_path: Path,
    context: ApplyEnvelopeContext,
) -> Path:
    temp_dir = tempfile.mkdtemp(prefix=f".km-envelope-{context.name}-")
    filename = f"{envelope_path.stem}-{context.name}.yaml"
    manifest_path = Path(temp_dir) / filename
    with manifest_path.open("w", encoding="utf-8") as handle:
        yaml.safe_dump(context.manifest, handle, sort_keys=False, allow_unicode=True)
    os.chmod(manifest_path, 0o600)
    atexit.register(shutil.rmtree, temp_dir, ignore_errors=True)
    return manifest_path
