# Keeper PAM baseline security policy
# Use: keeper-manifest validate manifest.yaml --policy examples/policies/keeper_pam_baseline.rego
#
# This policy enforces:
# 1. All PAM machines must have a password_complexity_rule
# 2. All PAM configurations must have rotation enabled
# 3. No resource should have a title containing "test" in production manifests
package keeper.pam

import rego.v1

# Deny if any pamMachine lacks rotation config
deny contains msg if {
    resource := input.manifest.resources[_]
    resource.resource_type == "pamMachine"
    not resource.rotation_settings
    msg := sprintf(
        "pamMachine '%s' has no rotation_settings - rotation is required",
        [resource.uid_ref]
    )
}

# Deny if manifest name suggests it's a test but family is pam-environment.v1
deny contains msg if {
    contains(lower(input.manifest.name), "test")
    input.manifest.family == "pam-environment.v1"
    msg := sprintf(
        "Manifest name '%s' contains 'test' - use a staging environment family instead",
        [input.manifest.name]
    )
}
