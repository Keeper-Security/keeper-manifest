variable "manifest_path" {
  description = "Path to the Keeper Manifest YAML file"
  type        = string
}

variable "keeper_manifest_command" {
  description = "Keeper Manifest command: validate|plan|apply"
  type        = string
  default     = "plan"

  validation {
    condition     = contains(["validate", "plan", "apply"], var.keeper_manifest_command)
    error_message = "keeper_manifest_command must be validate, plan, or apply."
  }
}

variable "auto_approve" {
  description = "Pass --auto-approve to keeper-manifest apply"
  type        = bool
  default     = false
}

variable "allow_delete" {
  description = "Pass --allow-delete to keeper-manifest plan/apply"
  type        = bool
  default     = false
}

variable "provider_name" {
  description = "Keeper Manifest provider: commander|kpr|service|mock"
  type        = string
  default     = "commander"

  validation {
    condition     = can(regex("^(commander|kpr|service|mock)$", var.provider_name))
    error_message = "provider_name must be one of: commander, kpr, service, mock."
  }
}

variable "python_executable" {
  description = "Python 3 interpreter used to invoke the stdlib-only external data bridge script"
  type        = string
  default     = "python3"
}

variable "keeper_manifest_bin" {
  description = "Path or command name for the keeper-manifest CLI binary (Python or Rust)"
  type        = string
  default     = "keeper-manifest"
}

variable "config_path" {
  description = "Optional Keeper Commander / kpr config file path (exported as KEEPER_CONFIG, never stored as a secret)"
  type        = string
  default     = ""
}

variable "folder_uid" {
  description = "Optional Keeper folder UID scope (--folder-uid)"
  type        = string
  default     = ""
}

variable "target_mc" {
  description = "Unsupported on this module (kept empty; nonempty values are rejected by validation and the bridge). Declare target_mc in the manifest YAML or use a target MC-scoped KEEPER_CONFIG."
  type        = string
  default     = ""

  validation {
    condition     = trimspace(var.target_mc) == ""
    error_message = "target_mc is not supported by keeper_pam_environment (keeper-manifest plan/apply does not accept --target-mc). Leave target_mc empty and declare target_mc in the manifest YAML or use a target MC-scoped KEEPER_CONFIG."
  }
}

variable "extra_args" {
  description = "Optional shell-quoted extra CLI arguments forwarded to keeper-manifest"
  type        = string
  default     = ""
}

variable "fail_on_conflict" {
  description = "When true (default), exit 4 conflicts fail data.external; set false to surface via has_conflicts output"
  type        = bool
  default     = true
}

variable "reapply_on_drift" {
  description = "When true, remote drift detected by plan (exit_code == 2) triggers keeper_manifest_apply replacement. Defaults to false so 0-drift plans converge to zero Terraform changes immediately after apply; use drift_remediation_nonce for explicit one-shot drift remediation."
  type        = bool
  default     = false
}

variable "drift_remediation_nonce" {
  description = "Optional operator/CI-supplied token (e.g. plan_digest or timestamp) to explicitly trigger a non-destructive re-apply when remote drift is observed"
  type        = string
  default     = ""
}

variable "destroy_behavior" {
  description = "Behavior on terraform destroy: 'none' (default; leaves remote Keeper objects intact) or 'apply_destroy_manifest' (applies destroy_manifest_path with --allow-delete --auto-approve)"
  type        = string
  default     = "none"

  validation {
    condition     = contains(["none", "apply_destroy_manifest"], var.destroy_behavior)
    error_message = "destroy_behavior must be 'none' or 'apply_destroy_manifest'."
  }
}

variable "destroy_manifest_path" {
  description = "Optional empty/teardown manifest YAML applied during terraform destroy when destroy_behavior == 'apply_destroy_manifest' (must declare/match the same manifest_name as manifest_path)"
  type        = string
  default     = ""
}

# SECURITY: credentials are NOT declared as Terraform variables.
# Set KEEPER_EMAIL / KEEPER_PASSWORD / KEEPER_TOTP_SECRET (or KEEPER_CONFIG) in
# the environment before running `terraform plan` / `terraform apply`. Never pass
# secrets via Terraform variable files (.tfvars) - they would be stored in
# plaintext in the Terraform state file.

# Read plan or validate output (JSON) - runs on every plan
data "external" "keeper_manifest_plan" {
  program = [var.python_executable, "${path.module}/scripts/keeper_manifest_tf_bridge.py"]

  query = {
    manifest_path         = var.manifest_path
    provider              = var.provider_name
    command               = var.keeper_manifest_command == "validate" ? "validate" : "plan"
    keeper_manifest_bin   = var.keeper_manifest_bin
    config_path           = var.config_path
    folder_uid            = var.folder_uid
    target_mc             = var.target_mc
    extra_args            = var.extra_args
    allow_delete          = var.allow_delete ? "true" : "false"
    fail_on_conflict      = var.fail_on_conflict ? "true" : "false"
    destroy_behavior      = var.destroy_behavior
    destroy_manifest_path = var.destroy_manifest_path
  }
}

# Apply when triggered. Destroy teardown is intentionally isolated onto
# `null_resource.keeper_manifest_destroy_hook` so replacing this resource for
# manifest edits or drift remediation NEVER triggers remote resource deletion.
resource "null_resource" "keeper_manifest_apply" {
  count = var.keeper_manifest_command == "apply" ? 1 : 0

  triggers = {
    manifest_hash           = filemd5(var.manifest_path)
    auto_approve            = tostring(var.auto_approve)
    allow_delete            = tostring(var.allow_delete)
    provider_name           = var.provider_name
    folder_uid              = var.folder_uid
    target_mc               = var.target_mc
    keeper_manifest_bin     = var.keeper_manifest_bin
    config_path             = var.config_path
    extra_args              = var.extra_args
    drift_remediation_nonce = var.drift_remediation_nonce
    # Keep plan_digest stable ("stable") by default so 0-drift re-plans immediately
    # report No changes after apply. Opt into reapply_on_drift = true (or pass
    # drift_remediation_nonce) to automatically converge remote drift.
    plan_digest = (
      var.reapply_on_drift && data.external.keeper_manifest_plan.result["exit_code"] == "2"
      ? data.external.keeper_manifest_plan.result["plan_digest"]
      : "stable"
    )
  }

  provisioner "local-exec" {
    # Credentials come exclusively from the caller's environment; they are never
    # interpolated into the command string (avoids Terraform state + log leakage).
    environment = merge(
      {
        KM_BIN            = var.keeper_manifest_bin
        KM_MANIFEST       = var.manifest_path
        KM_PROVIDER       = var.provider_name
        KM_FOLDER_UID     = var.folder_uid
        KM_EXTRA_ARGS     = var.extra_args
        KM_PLAN_EXIT_CODE = data.external.keeper_manifest_plan.result["exit_code"]
        KM_REAPPLY_DRIFT  = var.reapply_on_drift ? "true" : "false"
      },
      var.config_path != "" ? { KEEPER_CONFIG = var.config_path } : {}
    )

    command = <<-EOT
      set -eu
      if [ "$KM_REAPPLY_DRIFT" = "true" ] && [ "$KM_PLAN_EXIT_CODE" = "0" ]; then
        exit 0
      fi
      set -- "$KM_BIN"
      if [ -n "$KM_FOLDER_UID" ]; then
        set -- "$@" --folder-uid "$KM_FOLDER_UID"
      fi
      set -- "$@" apply "$KM_MANIFEST" --provider "$KM_PROVIDER" ${var.auto_approve ? "--auto-approve" : ""} ${var.allow_delete ? "--allow-delete" : ""}
      if [ -n "$KM_EXTRA_ARGS" ]; then
        # shellcheck disable=SC2086
        set -- "$@" $KM_EXTRA_ARGS
      fi
      "$@"
    EOT
  }
}

# Isolated destroy-only teardown resource. Never replaced by manifest edits,
# flag changes, or drift remediation; `when = destroy` fires strictly on true
# `terraform destroy` (or explicit module removal).
resource "null_resource" "keeper_manifest_destroy_hook" {
  count = (
    var.keeper_manifest_command == "apply"
    && var.destroy_behavior == "apply_destroy_manifest"
    && var.destroy_manifest_path != ""
  ) ? 1 : 0

  triggers = {
    keeper_manifest_bin   = var.keeper_manifest_bin
    provider_name         = var.provider_name
    folder_uid            = var.folder_uid
    config_path           = var.config_path
    destroy_behavior      = var.destroy_behavior
    destroy_manifest_path = var.destroy_manifest_path
  }

  lifecycle {
    ignore_changes = [triggers]
  }

  provisioner "local-exec" {
    when = destroy

    environment = merge(
      {
        KM_BIN              = self.triggers.keeper_manifest_bin
        KM_PROVIDER         = self.triggers.provider_name
        KM_FOLDER_UID       = self.triggers.folder_uid
        KM_DESTROY_BEHAVIOR = self.triggers.destroy_behavior
        KM_DESTROY_MANIFEST = self.triggers.destroy_manifest_path
      },
      self.triggers.config_path != "" ? { KEEPER_CONFIG = self.triggers.config_path } : {}
    )

    command = <<-EOT
      set -eu
      if [ "$KM_DESTROY_BEHAVIOR" = "apply_destroy_manifest" ] && [ -n "$KM_DESTROY_MANIFEST" ]; then
        set -- "$KM_BIN"
        if [ -n "$KM_FOLDER_UID" ]; then
          set -- "$@" --folder-uid "$KM_FOLDER_UID"
        fi
        "$@" apply "$KM_DESTROY_MANIFEST" --provider "$KM_PROVIDER" --allow-delete --auto-approve
      fi
    EOT
  }
}

output "plan_summary" {
  description = "Keeper Manifest plan/validate allowlisted status and counts (create/update/delete/conflict/noop/skip/plan_digest; raw child stderr is suppressed)"
  value       = data.external.keeper_manifest_plan.result
}

output "plan_digest" {
  description = "Deterministic SHA-256 digest of the latest keeper-manifest plan (changes only on real planned deltas)"
  value       = data.external.keeper_manifest_plan.result["plan_digest"]
}

output "has_changes" {
  description = "True if plan found changes to apply"
  value       = var.keeper_manifest_command != "validate" && data.external.keeper_manifest_plan.result["exit_code"] == "2"
}

output "has_conflicts" {
  description = "True if plan found conflicts (exit 4; reachable when fail_on_conflict = false)"
  value       = data.external.keeper_manifest_plan.result["exit_code"] == "4"
}
