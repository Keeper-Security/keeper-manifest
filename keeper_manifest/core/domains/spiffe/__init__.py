"""SPIFFE domain: workload identity bindings and SPIFFE ID rules for Keeper resources."""

from keeper_manifest.core.models_spiffe import (
    SpiffeBindingManifestV1,
    SpiffeIdentityRule,
    SpiffeMatchMode,
    SpiffeResourceBinding,
)
from keeper_manifest.core.spiffe_diff import (
    compute_spiffe_diff,
)

__all__ = [
    # models_spiffe
    "SpiffeMatchMode",
    "SpiffeResourceBinding",
    "SpiffeIdentityRule",
    "SpiffeBindingManifestV1",
    # spiffe_diff
    "compute_spiffe_diff",
]
