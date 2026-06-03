# Keeper Manifest MSP Workflows

Keeper Manifest MSP workflows model Managed Company lifecycle state while keeping tenant
bootstrap and operator orchestration outside the SDK runtime. Use these notes
for MSP-specific patterns that support a manifest workflow without adding new
Keeper Manifest CLI surfaces.

## Contents

- [Target-admin provisioning](target-admin-provisioning.md) - public operator runbook for child-MC admin bootstrap
- [Target-admin design](target-admin-design.md) - design rationale for create-once bootstrap, no UPDATE, and remediation
