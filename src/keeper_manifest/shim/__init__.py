"""Production library shim for embedding Keeper Manifest behind keeper-migrate commands."""

from __future__ import annotations

from keeper_manifest.core.interfaces import VerificationState, VerifiedOutcome
from keeper_manifest.core.planner import PreparedPlan, PreparedStep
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

__all__ = [
    "PreparedPlan",
    "PreparedStep",
    "VerificationState",
    "VerifiedOutcome",
    "discover",
    "bundle",
    "drift_watch",
    "rehearse_report",
    "Bundle",
    "WatchConfig",
    "DEFAULT_DRIFT_WATCH_INTERVAL_SECONDS",
    "OUTPUT_CONTRACT_VERSIONS_SUPPORTED",
    "SHIM_CONTRACT_VERSION",
    "SIGNATURE_BACKENDS",
    "SUPPORTED_VERBS",
    "ApplyResult",
    "AuditExplanation",
    "ImportResult",
    "ShimCommandResult",
    "VerifyResult",
    "adopt",
    "apply",
    "audit_explain",
    "diff",
    "plan",
    "report",
    "shim_info",
    "shim_info_json",
    "verify",
]
