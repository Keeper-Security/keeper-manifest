"""keeper-manifest migrate — automated credential migration to KSM.

Scans any codebase for hardcoded credentials and migrates them to
Keeper Secrets Manager without manual work.

Supported source types
──────────────────────
  .env / .env.* files             — KEY=VALUE pairs
  Shell scripts (.sh/.bash/.zsh)  — export KEY=VALUE statements
  Python files (.py)              — string literals + os.environ assignments
  Docker Compose                  — environment: blocks
  GitHub Actions workflows        — env: / secrets: blocks
  Kubernetes Secrets              — kind: Secret → keeper-k8s-eso.v1 manifest
  Terraform (.tf / .tfvars)       — sensitive variables
  Generic YAML / JSON / TOML / INI — key-value config files

Workflow
────────
  1. keeper-manifest migrate scan  ./project/
  2. keeper-manifest migrate plan  ./project/  --output ./ksm-migration/
  3. keeper-manifest apply         ./ksm-migration/vault-import.yaml
  4. keeper-manifest migrate apply ./ksm-migration/  [--uid-map uid-map.yaml]
  5. keeper-manifest migrate inject-sdk ./project/  [--language python]
"""

from keeper_manifest.migrate.from_azure import discover_azure_secrets, write_azure_migration
from keeper_manifest.migrate.from_env import discover_env_entries, write_env_migration
from keeper_manifest.migrate.from_gcp import discover_gcp_secrets, write_gcp_migration
from keeper_manifest.migrate.from_kubernetes import discover_k8s_secrets, write_k8s_migration

__all__ = [
    "discover_azure_secrets",
    "discover_env_entries",
    "discover_gcp_secrets",
    "discover_k8s_secrets",
    "write_azure_migration",
    "write_env_migration",
    "write_gcp_migration",
    "write_k8s_migration",
]
