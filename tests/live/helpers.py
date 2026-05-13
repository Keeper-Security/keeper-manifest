"""Shared helpers for live Commander smoke tests."""

from __future__ import annotations

import contextlib
import hashlib
import io
import time
from collections.abc import Callable
from typing import Any, TypeVar

from keeper_manifest.core.diff import Change
from keeper_manifest.core.planner import Plan
from keeper_manifest.providers.commander_cli import CommanderCliProvider

T = TypeVar("T")


def live_plan(name: str, *changes: Change) -> Plan:
    return Plan(
        manifest_name=name,
        changes=list(changes),
        order=[change.uid_ref or "" for change in changes],
    )


def commander_provider(params: Any, manifest_source: dict[str, Any]) -> CommanderCliProvider:
    provider = CommanderCliProvider(manifest_source=manifest_source)
    provider._keeper_params = params
    provider._keeper_login_attempted = True
    return provider


def capture_stdout(func: Callable[[], T]) -> tuple[str, T]:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        result = func()
    return buffer.getvalue(), result


def unique_name(prefix: str) -> str:
    digest = hashlib.sha256(f"{time.monotonic_ns()}:{prefix}".encode()).hexdigest()[:10]
    return f"{prefix}-{digest}"[:64]


def remove_record_silent(params: Any, record_uid: str | None) -> None:
    if not record_uid:
        return
    with contextlib.suppress(Exception):
        from keepercommander.commands.record import RecordRemoveCommand

        RecordRemoveCommand().execute(params, records=[record_uid], force=True)
