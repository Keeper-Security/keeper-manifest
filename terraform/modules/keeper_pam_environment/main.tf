variable "manifest_path" {
  description = "Path to the Keeper Manifest manifest YAML file"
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
  description = "Pass --allow-delete to keeper-manifest apply"
  type        = bool
  default     = false
}

variable "provider_name" {
  description = "Keeper Manifest provider: commander|mock"
  type        = string
  default     = "commander"

  validation {
    condition     = can(regex("^(commander|mock)$", var.provider_name))
    error_message = "provider_name must be one of: commander, mock."
  }
}

# SECURITY: credentials are NOT declared as Terraform variables.
# Set KEEPER_EMAIL / KEEPER_PASSWORD / KEEPER_TOTP_SECRET in the environment
# before running `terraform plan` / `terraform apply`.  Never pass secrets via
# Terraform variable files (.tfvars) — they would be stored in plaintext in
# the Terraform state file.

# Read plan output (JSON) — runs on every plan
data "external" "keeper_manifest_plan" {
  program = ["python3", "${path.module}/scripts/keeper_manifest_tf_bridge.py"]

  query = {
    manifest_path = var.manifest_path
    provider      = var.provider_name
  }
}

# Apply when triggered — controlled by null_resource triggers
resource "null_resource" "keeper_manifest_apply" {
  count = var.keeper_manifest_command == "apply" ? 1 : 0

  triggers = {
    manifest_hash = filemd5(var.manifest_path)
    auto_approve  = var.auto_approve
  }

  provisioner "local-exec" {
    # Credentials come exclusively from the caller's environment; they are never
    # interpolated into the command string (avoids Terraform state + log leakage).
    environment = {
      KM_MANIFEST = var.manifest_path
      KM_PROVIDER = var.provider_name
    }

    command = <<-EOT
      keeper-manifest apply "$KM_MANIFEST" --provider "$KM_PROVIDER" ${var.auto_approve ? "--auto-approve" : ""} ${var.allow_delete ? "--allow-delete" : ""}
    EOT
  }
}

output "plan_summary" {
  description = "Keeper Manifest plan summary (create/update/delete/conflict/noop)"
  value       = data.external.keeper_manifest_plan.result
}

output "has_changes" {
  description = "True if plan found changes to apply"
  value       = data.external.keeper_manifest_plan.result["exit_code"] == "2"
}

output "has_conflicts" {
  description = "True if plan found conflicts (exit 4)"
  value       = data.external.keeper_manifest_plan.result["exit_code"] == "4"
}
