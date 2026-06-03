"""Audit explanation shim API."""

from __future__ import annotations

import warnings
from pathlib import Path
from typing import Any

from keeper_manifest.shim._runtime import _as_path
from keeper_manifest.shim._types import AuditExplanation


def audit_explain(audit_log: str | Path, *, summary: bool = True) -> AuditExplanation:
    """Return a structured explanation of a legacy migration audit chain."""

    from keeper_manifest.cli.audit_chain import explain_audit_log

    audit_log_path = _as_path(audit_log)
    result = explain_audit_log(audit_log_path)
    return AuditExplanation(
        result.path,
        len(result.entries),
        len(result.failures),
        dict(result.operation_counts),
        tuple(result.suspicious_patterns),
        result.time_span if summary else (None, None),
    )


def audit(*args: Any, **kwargs: Any) -> AuditExplanation:
    """DEPRECATED: use :func:`audit_explain`; retained until Keeper Manifest 3.0."""

    warnings.warn(
        "`audit` is deprecated; use `keeper_manifest.shim.audit_explain` (will be removed in Keeper Manifest 3.0)",
        DeprecationWarning,
        stacklevel=2,
    )
    return audit_explain(*args, **kwargs)
