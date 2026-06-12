"""MSP domain: managed service provider company markers and target admin bootstrap."""

from keeper_manifest.core.domains.msp.models_msp import (
    MSP_MARKER_RESOURCE_TYPE,
    ManagedCompanyMarker,
    managed_company_marker,
)
from keeper_manifest.core.domains.msp.models_msp_target_admin_bootstrap import (
    MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY,
    BootstrapUidRef,
    EmailString,
    MspTargetAdminBootstrapManifestV1,
    MspTargetAdminBootstrapRow,
    NonEmptyString,
    load_msp_target_admin_bootstrap_manifest,
)
from keeper_manifest.core.domains.msp.msp_diff import (
    compute_msp_diff,
)
from keeper_manifest.core.domains.msp.msp_target_admin_bootstrap_diff import (
    RESOURCE_TYPE,
    compute_msp_target_admin_bootstrap_diff,
    scrub_password_fields,
    summarise_changes,
)

__all__ = [
    # models_msp
    "MSP_MARKER_RESOURCE_TYPE",
    "ManagedCompanyMarker",
    "managed_company_marker",
    # msp_diff
    "compute_msp_diff",
    # models_msp_target_admin_bootstrap
    "MSP_TARGET_ADMIN_BOOTSTRAP_FAMILY",
    "BootstrapUidRef",
    "EmailString",
    "NonEmptyString",
    "MspTargetAdminBootstrapRow",
    "MspTargetAdminBootstrapManifestV1",
    "load_msp_target_admin_bootstrap_manifest",
    # msp_target_admin_bootstrap_diff
    "RESOURCE_TYPE",
    "compute_msp_target_admin_bootstrap_diff",
    "summarise_changes",
    "scrub_password_fields",
]
