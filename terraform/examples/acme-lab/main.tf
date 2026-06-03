# Example: Declarative Keeper PAM environment via Terraform + Keeper Manifest
module "keeper_pam" {
  source = "../../modules/keeper_pam_environment"

  manifest_path           = "${path.module}/manifest.yaml"
  keeper_manifest_command = "apply"
  auto_approve            = true
}

output "plan_summary" {
  value = module.keeper_pam.plan_summary
}
