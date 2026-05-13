"""Production library shim for embedding Keeper Manifest behind keeper-migrate commands."""

from __future__ import annotations

import warnings
from typing import Any

from keeper_manifest.shim._adopt import adopt as adopt
from keeper_manifest.shim._audit import audit_explain as audit_explain
from keeper_manifest.shim._bundle import bundle as bundle
from keeper_manifest.shim._commands import diff, report, verify
from keeper_manifest.shim._descriptor import (
    OUTPUT_CONTRACT_VERSIONS_SUPPORTED,
    SHIM_CONTRACT_VERSION,
    SIGNATURE_BACKENDS,
    SUPPORTED_VERBS,
)
from keeper_manifest.shim._discover import discover as discover
from keeper_manifest.shim._drift_watch import (
    DEFAULT_DRIFT_WATCH_INTERVAL_SECONDS as DEFAULT_DRIFT_WATCH_INTERVAL_SECONDS,
)
from keeper_manifest.shim._drift_watch import (
    WatchConfig as WatchConfig,
)
from keeper_manifest.shim._drift_watch import (
    drift_watch as drift_watch,
)
from keeper_manifest.shim._info import shim_info, shim_info_json
from keeper_manifest.shim._plan_apply import apply, plan
from keeper_manifest.shim._rehearse import rehearse_report as rehearse_report
from keeper_manifest.shim._types import (
    ApplyResult,
    AuditExplanation,
    ImportResult,
    ShimCommandResult,
    VerifyResult,
)
from keeper_manifest.shim._types import (
    Bundle as Bundle,
)


def import_from_keepercmd(*args: Any, **kwargs: Any) -> ImportResult:
    """DEPRECATED: use :func:`adopt`; retained until Keeper Manifest 3.0."""

    warnings.warn(
        "`import_from_keepercmd` is deprecated; use `keeper_manifest.shim.adopt` (will be removed in Keeper Manifest 3.0)",
        DeprecationWarning,
        stacklevel=2,
    )
    return adopt(*args, **kwargs)


def audit(*args: Any, **kwargs: Any) -> AuditExplanation:
    """DEPRECATED: use :func:`audit_explain`; retained until Keeper Manifest 3.0."""

    warnings.warn(
        "`audit` is deprecated; use `keeper_manifest.shim.audit_explain` (will be removed in Keeper Manifest 3.0)",
        DeprecationWarning,
        stacklevel=2,
    )
    return audit_explain(*args, **kwargs)


__all__ = [
    "SHIM_CONTRACT_VERSION",
    "OUTPUT_CONTRACT_VERSIONS_SUPPORTED",
    "SIGNATURE_BACKENDS",
    "SUPPORTED_VERBS",
    "ShimCommandResult",
    "ImportResult",
    "ApplyResult",
    "VerifyResult",
    "AuditExplanation",
    "shim_info",
    "shim_info_json",
    "adopt",
    "import_from_keepercmd",
    "plan",
    "apply",
    "diff",
    "report",
    "verify",
    "audit_explain",
    "audit",
]
