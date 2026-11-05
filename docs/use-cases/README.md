---
title: Use cases
description: Persona-first paths through Keeper Manifest.
---

# Use cases - find your role

Keeper Manifest solves a different problem depending on who you are. Jump to yours.

| You are... | You want to... | Start here |
|---|---|---|
| An **MSP operator** | Manage many child companies + their PAM stacks as code, spot drift per customer | [MSP / managed companies](./msp-managed-companies.md) |
| A **PAM administrator** | Declare gateways, configs, machines, rotation and apply them repeatably | [PAM administrator](./pam-administrator.md) |
| A **platform / DevOps engineer** | Gate Keeper changes behind PRs and CI, like any other IaC | [Platform / DevOps (CI/CD)](./platform-devops-cicd.md) |
| A **security / compliance owner** | Keep secrets out of files, produce audit evidence, prove control | [Security & Compliance](./security-and-compliance.md) |
| A **secrets / KSM owner** | Provision KSM apps, replace hardcoded secrets with references | [Secrets / KSM owner](./secrets-ksm-owner.md) |
| An **AI / agent platform** | Let an assistant read and *plan* changes safely, never apply blindly | [AI assistant integration](./ai-assistant-mcp.md) |

Every page follows the same shape: **what you get → one example → the full workflow →
gotchas**. All first examples use `--provider mock` so you can run them with zero risk.

New to the tool? Read [Concepts](../concepts/mental-model.md) first (5 minutes).
