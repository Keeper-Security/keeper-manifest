# Example: Declarative Keeper PAM environment via Terraform + Keeper Manifest
module "keeper_pam" {
  source = "../../modules/keeper_pam_environment"

  manifest_path           = "${path.module}/manifest.yaml"
  keeper_manifest_command = "plan"
  auto_approve            = false
  # switch to "apply" + auto_approve only in CI with a reviewed plan
}

output "plan_summary" {
  value = module.keeper_pam.plan_summary
}
