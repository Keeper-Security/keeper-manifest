# Example: Declarative Keeper PAM environment via Terraform + Keeper Manifest
module "keeper_pam" {
  source = "../../modules/keeper_pam_environment"

  manifest_path = "${path.module}/manifest.yaml"
  keeper_manifest_command   = "apply"
  auto_approve  = true

  keeper_email       = var.keeper_email
  keeper_password    = var.keeper_password
  keeper_totp_secret = var.keeper_totp_secret
}

variable "keeper_email" { sensitive = true }
variable "keeper_password" { sensitive = true }
variable "keeper_totp_secret" { sensitive = true }

output "plan_summary" {
  value = module.keeper_pam.plan_summary
}
