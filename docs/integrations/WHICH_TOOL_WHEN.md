---
title: Which Tool When
description: Summary and decision matrix for Keeper's IaC, CLI, Terraform, SDK, and declarative automation tools.
---

# Which Tool When: Keeper IaC and Automation Guide

Keeper offers multiple automation surfaces because different teams own different lifecycles: cloud infrastructure, runtime secret delivery, full-tenant Keeper governance, ad-hoc administration, and custom software integration.

Pick the tool that matches the lifecycle you are changing, then name one authoritative writer per object.

```mermaid
flowchart TD
    Start["What are you automating?"] --> Q1{"Cloud infrastructure<br/>in Terraform / OpenTofu?"}
    Q1 -->|Yes| Q2{"Need runtime secrets<br/>or Keeper objects in HCL?"}
    Q2 -->|"Fetch / inject secrets<br/>(no plaintext in .tfstate)"| TFKSM["Terraform: Keeper-Security/secretsmanager<br/>(ephemeral resources in v1.4.0+)"]
    Q2 -->|"Manage Enterprise / PAM / MSP<br/>in HCL via Service Mode"| TFCMD["Terraform: Keeper-Security/commander<br/>(or Keeper-Security/keeper for core org)"]
    Q1 -->|No| Q3{"Declarative GitOps for<br/>the Keeper tenant itself?"}
    Q3 -->|Yes| Q4{"Human/CI apply or<br/>AI-assisted planning?"}
    Q4 -->|"Reviewable YAML plan & apply<br/>with ownership markers"| KM["Keeper Manifest<br/>(validate -> plan -> diff -> apply)"]
    Q4 -->|"Read-only / propose-only<br/>AI assistant workflow"| MCP["Keeper Manifest MCP Server<br/>(17 tools, apply blocked)"]
    Q3 -->|No| Q5{"Embed secrets or vault ops<br/>inside application code?"}
    Q5 -->|"App runtime secret fetch /<br/>zero-knowledge CRUD"| KSMSDK["KSM Developer SDKs & ksm CLI<br/>(Python, Go, Java, .NET, JS/TS, Ruby, Rust, PS)"]
    Q5 -->|"Custom admin tooling,<br/>reporting, or vault workflows"| CMDSDK["Keeper Commander SDK & PowerCommander<br/>(Python, .NET, PowerShell)"]
    Q5 -->|No| CMD["Keeper Commander CLI<br/>(imperative ops, break-glass, exports)"]
```

## Summary of Keeper IaC and automation tools

### 1. Keeper Manifest

**What it is:** A declarative, Zero-Knowledge IaC engine (`validate` -> `plan` -> `diff` -> `apply`) for the Keeper platform itself, backed by Keeper Commander.

- **Surfaces:** `keeper-manifest` CLI, Python library API, `keeper-manifest-drift-watch`, and `keeper-manifest-mcp-server`.
- **Scope:** 58 schema families (36 supported, 16 preview, 6 upstream-gap; lanes: 44 commander, 4 partial, 2 rest_env, 2 shim, 6 upstream_gap; see [Capability status](../capabilities/CAPABILITY_STATUS.md)) spanning Enterprise Password Manager (nodes, roles, enforcements, teams, users, SSO/SCIM, Vault records, Shared Folders, Audit/SIEM), KSM, KeeperPAM, KEPM, and MSP Managed Companies.
- **State and safety:** No external plaintext `.tfstate`. Reconciles YAML directly against the live Keeper tenant using encrypted Vault state and per-object ownership markers (`no marker, no edit`) so hand-built records are left untouched.
- **Terraform / OpenTofu interoperability:** Works directly with Terraform (>= 1.0) and OpenTofu (>= 1.6) without hosting a Commander Service Mode daemon or writing Keeper secrets into `.tfstate` — via `terraform output -json` handoffs, `keeper-terraform.v1` intent-out HCL generation, or the preview `integrations/terraform/` bridge module (`hashicorp/external` + `hashicorp/null` invoking `keeper-manifest plan` and `apply`).
- **Best for:** Version-controlled Keeper tenant governance, repeatable PAM/MSP rollouts, pairing Keeper governance with Terraform/OpenTofu stacks without a Service Mode daemon, safe brownfield adoption (`export --tenant` / `discover` / `import` — Python-only for this RC), continuous drift detection, and GitOps PR review.

### 2. Official Keeper Terraform Providers (three providers)

Keeper publishes three distinct providers on the Terraform Registry. They are not interchangeable:

- **Keeper Secrets Manager provider (`Keeper-Security/secretsmanager`)**
  - **Auth:** KSM Application credential (`KEEPER_CREDENTIAL`), scoped strictly to shared folders granted to that KSM app.
  - **Scope:** Fetching secrets into Terraform runs and CRUD on KSM-scoped Vault and PAM records. Version 1.4.0+ adds 25 `ephemeral` resources (Terraform/OpenTofu >= 1.10) that resolve secrets at plan/apply time without writing secret values to `.tfstate`.
  - **Best for:** Injecting runtime credentials into cloud Terraform stacks and managing KSM-scoped records alongside HCL infrastructure.
- **Keeper Administration provider (`Keeper-Security/keeper`)**
  - **Auth:** Direct Commander config file (`config_type = "commander"`).
  - **Scope:** Core Enterprise org primitives (nodes, roles, teams, privileges, role enforcements).
  - **Best for:** Small, HCL-native enterprise org baselines where teams want direct Commander authentication without running a Service Mode daemon. Verify the latest registry release status before adopting for new deployments.
- **Keeper Commander provider (`Keeper-Security/commander`)**
  - **Auth:** Commander Service Mode REST API (`service_mode_url` + `service_mode_api_key`), which requires hosting and securing a persistent Service Mode daemon with async queue mode (`-q y`).
  - **Scope:** Broad tenant administration in HCL (60 resources and 58 data sources in v1.4.0) across enterprise orgs, Classic and Nested Shared Folders (NSF), records, KSM, KeeperPAM, KEPM, and MSP (`commander_managed_company`).
  - **Best for:** Locked-down Terraform Cloud/Enterprise SaaS runners where Python/`keeper-manifest` cannot run locally, or teams that require one native HCL `resource` block per Keeper object inside Terraform's dependency graph and already operate Commander Service Mode.

> **Using Terraform or OpenTofu with Keeper?** In most setups, pairing Terraform/OpenTofu with **Keeper Manifest** (plus `Keeper-Security/secretsmanager` `ephemeral` resources for secret injection) is simpler and safer than calling Commander CLI via `local-exec` or operating a Commander Service Mode daemon for `Keeper-Security/commander`: no persistent HTTP daemon to secure, real `plan`/`diff`/exit-code (`0`/`2`/`4`/`5`) semantics, Vault ownership markers, and no Keeper secrets stored in `.tfstate`. Reach for `Keeper-Security/commander` when you specifically need a pure-Go provider inside locked-down SaaS Terraform runners or native per-object HCL resource addresses.

See [Keeper Terraform Providers vs. Keeper Manifest](../about/TERRAFORM_INTEROP.md) and [Terraform and OpenTofu integration](TERRAFORM_INTEGRATION.md) for the architectural comparison, preview bridge module, `terraform import` rotation caveats, and handoff recipes.

### 3. Keeper Commander (CLI and Service Mode)

**What it is:** Keeper's official imperative CLI (`keeper`) and optional self-hosted HTTP middleware (**Commander Service Mode**).

- **Commander CLI:** Interactive shell and scriptable single-command execution across the full Keeper API surface (Vault, Enterprise, MSP, KSM, PAM, KEPM, compliance and audit reporting, bulk imports/exports).
- **Commander Service Mode:** Wraps an authenticated Commander session behind a configurable REST API (sync `v1` and async queued `v2` with `-q y`), with API-key auth, IP allowlists, and command allowlists. Used as the transport backend for `Keeper-Security/commander`, chat/workflow bots, and `keeper-manifest --provider service` (limited basic-record subset; see [Commander Service Mode](../capabilities/COMMANDER_SERVICE_MODE.md)).
- **Best for:** One-off admin actions, break-glass incident response, diagnostics, ad-hoc reporting, bulk migrations, and custom shell scripts that do not need a committed desired-state plan.

### 4. Keeper SDKs (two distinct SDK families)

Keeper maintains two separate SDK ecosystems with different trust boundaries:

- **Keeper Secrets Manager (KSM) Developer SDKs and `ksm` CLI**
  - **Languages:** Python, Go, Java/Kotlin, .NET, JavaScript/TypeScript, Ruby, Rust, and PowerShell, plus the standalone `ksm` CLI and native CI/CD / Kubernetes integrations (GitHub Actions, GitLab, Ansible, External Secrets Operator, KSM Kubernetes Webhook).
  - **Auth and scope:** Scoped KSM Application token; read/write limited to records inside folders explicitly shared with the app. Zero-knowledge client-side decryption.
  - **Best for:** Embedding runtime secret retrieval inside microservices, serverless functions, containers, CI/CD jobs, and automation workers without granting enterprise admin privileges.
- **Keeper Commander SDK and PowerCommander**
  - **Languages:** Python (`keepersdk` / `keepercommander`), .NET (`KeeperSdk`), and PowerShell (`PowerCommander`).
  - **Auth and scope:** Full user or enterprise admin Keeper session (including SSO, MFA, and persistent login).
  - **Best for:** Building custom internal portals, HR/ITSM provisioning connectors, bespoke compliance pipelines, Windows/Active Directory PowerShell automation, or programmatic vault tooling when YAML manifests or HCL are too rigid.

### 5. Keeper Manifest MCP Server

**What it is:** A stdio JSON-RPC server (`keeper-manifest-mcp-server` / `keeper-manifest mcp serve`) exposing 17 read-only and propose-only tools with live apply structurally disabled (`APPLY_BLOCKED = True`).

- **Best for:** Letting AI coding and operations assistants inspect manifests, audit non-human identities, check policy refusals, validate/plan changes, and draft migration proposals without giving the model direct write credentials or Commander shell access.
- **Distinction:** Separate trust boundary from Keeper Desktop MCP (interactive user vault) and KSM MCP servers (scoped runtime record CRUD). See [MCP positioning](../about/MCP_POSITIONING.md).

---

## Complete decision matrix

### Matrix A: Architecture and operational characteristics

| Tool | Interface / language | Execution model | Auth & trust boundary | State storage & secret exposure | Drift detection & ownership safety | Best-fit use case |
|---|---|---|---|---|---|---|
| **Keeper Manifest** | YAML / JSON manifests + CLI / Python API | Declarative (`validate` -> `plan` -> `diff` -> `apply`) via Commander | Enterprise/MSP admin session (`commander`), daemon API key (`service`), or offline (`mock`) | Zero-Knowledge Vault state; no `.tfstate`; secrets redacted (`generate: true`, KSM refs, sealed fields) | Live tenant `plan`, `diff`, `drift-watch`; cryptographic ownership markers (`no marker, no edit`) | Full-platform Keeper GitOps across EPM, Vault, KSM, PAM, KEPM, MSP |
| **Terraform: `Keeper-Security/secretsmanager`** | HCL (Terraform / OpenTofu) | Declarative HCL graph (`plan` / `apply`) | Scoped KSM Application credential (`KEEPER_CREDENTIAL`) | `.tfstate` for managed resources; `ephemeral` resources (v1.4.0+) keep fetched secrets out of `.tfstate` | `terraform plan` against `.tfstate`; watch `terraform import` password-regeneration drift | Injecting secrets into cloud Terraform stacks; KSM-scoped record CRUD |
| **Terraform: `Keeper-Security/keeper`** | HCL (Terraform / OpenTofu) | Declarative HCL graph (`plan` / `apply`) | Direct Commander config file | Standard `.tfstate` (local or remote backend) | `terraform plan` against `.tfstate`; no Keeper ownership markers | Small HCL-native enterprise org/role baselines (verify current release health) |
| **Terraform: `Keeper-Security/commander`** | HCL (Terraform / OpenTofu) | Declarative HCL over Commander Service Mode REST API v2 (`-q y`) | Service Mode URL + API key fronting a single Commander admin session | Standard `.tfstate` (protect remote state encryption and RBAC) | `terraform plan` against `.tfstate`; relies on Service Mode queue serialization | HCL-standardized teams managing Keeper enterprise, PAM, EPM, and MSP via Service Mode |
| **Keeper Commander CLI** | Interactive shell & CLI (`keeper`) | Imperative commands and batch scripts | User or Enterprise/MSP admin session (interactive, persistent login, or federated) | Stateless CLI; optional local cache/config | None built-in (point-in-time queries and reports only) | Ad-hoc administration, break-glass incident response, diagnostics, one-off exports |
| **Commander Service Mode** | HTTP(S) REST API (`v1` sync, `v2` async `-q y`) | Imperative command execution over HTTP | Single daemon Keeper session behind API key, TLS, IP and command allowlists | Daemon-held session state; no desired-state store | None (transport middleware, not a reconciler) | Backend for `Keeper-Security/commander`, chatops, ITSM/webhook bridges, or `--provider service` |
| **KSM Developer SDKs & `ksm` CLI** | Python, Go, Java, .NET, JS/TS, Ruby, Rust, PowerShell, CLI | Imperative programmatic calls / runtime injection | Least-privilege KSM App token scoped to shared folders | Stateless in-memory decryption (optional local config/cache) | None (application runtime consumer) | Embedding zero-knowledge secret retrieval in apps, containers, CI/CD, and K8s |
| **Commander SDK & PowerCommander** | Python (`keepersdk`), .NET (`KeeperSdk`), PowerShell | Imperative programmatic libraries & cmdlets | User or Enterprise/MSP admin session | Application-managed state | Custom (developer-implemented) | Custom enterprise apps, bespoke ITSM/HR connectors, Windows/PowerShell admin automation |
| **Keeper Manifest MCP Server** | Stdio JSON-RPC (17 tools) | Read-only and propose-only (`APPLY_BLOCKED = True`) | Scoped manifest directory + read/plan provider; never executes live apply | No state mutations; redacted JSON envelopes | Calls `validate`, `plan`, policy/refusal checks, and NHI audits | Safe AI assistant planning, blast-radius analysis, and PR proposal drafting |

### Matrix B: By Keeper product area — which tool to pick

| What you are managing | Recommended tool | Use another Keeper tool when... | Avoid |
|---|---|---|---|
| **Cloud infrastructure (VPCs, VMs, DBs, IAM)** | Terraform / OpenTofu + `Keeper-Security/secretsmanager` (`ephemeral`) | Use KSM SDKs or K8s ESO if runtime workloads fetch secrets after provisioning. | Using Keeper Manifest to provision cloud compute or networks. |
| **Runtime secrets in apps, containers, CI, or K8s** | KSM Developer SDKs, `ksm` CLI, or native CI/K8s plugins | Use `Keeper-Security/secretsmanager` `ephemeral` resources when Terraform itself consumes the secret, or `keeper-manifest run` for local/agent zero-`.env` execution. | Embedding Commander admin credentials inside runtime apps or containers. |
| **Enterprise Password Manager & Vault (nodes, roles, enforcements, Vault records, Shared Folders, SSO/SCIM, Audit/SIEM)** | Keeper Manifest | Use `Keeper-Security/commander` if your team standardizes exclusively on HCL with Service Mode, or Commander CLI for immediate one-off admin edits. | Putting broad Vault/permission graphs in unencrypted `.tfstate` or letting two writers mutate the same folder/role. |
| **KSM applications, client devices, and folder shares** | Keeper Manifest | Use `Keeper-Security/commander` in HCL-only orgs, or Commander CLI for quick single-app bootstrapping. | Trying to manage KSM app topology with the KSM SDK (KSM SDK is a scoped secret consumer, not an admin control plane). |
| **KeeperPAM (gateways, configs, machines, DBs, RBI, rotation, JIT)** | Keeper Manifest | Use `Keeper-Security/commander` if standardized on HCL + Service Mode, or Commander CLI for live break-glass troubleshooting. | Using `Keeper-Security/secretsmanager` for full PAM lifecycle (it handles PAM record CRUD, not gateways, PAM configs, or rotation orchestration). |
| **Endpoint Privilege Management (KEPM policies)** | Keeper Manifest | Use `Keeper-Security/commander` in HCL-only pipelines, or Commander CLI for quick policy testing. | Manual console-only edits across large fleets without Git review. |
| **MSP Managed Companies & per-MC governance** | Keeper Manifest | Use `Keeper-Security/commander` (`commander_managed_company`) in HCL-only MSP stacks, or Commander CLI for interactive single-MC fixes. | Using `Keeper-Security/keeper` for MSP targeting (no multi-tenant MC targeting). |
| **One-off admin tasks, break-glass response, ad-hoc exports** | Keeper Commander CLI | Use `PowerCommander` on Windows/AD admin workstations. | Writing a full YAML manifest or Terraform module for an urgent one-time revocation. |
| **Custom internal portals, HR/ITSM connectors, bespoke automation** | Commander SDK (`keepersdk` / `KeeperSdk`) or `PowerCommander` | Use KSM Developer SDKs if the custom app only needs scoped runtime secret access, or Commander Service Mode for simple HTTP webhook bridges. | Shelling out to unmanaged scripts with shared admin credentials when a scoped SDK fits. |
| **AI-assisted tenant inspection & change proposals** | Keeper Manifest MCP Server | Use `keeper-manifest --provider mock plan --json <file>` in deterministic CI pipelines. | Giving an AI assistant direct Commander CLI write access or live `apply` credentials. |

---

## Scenario-to-tool quick guide

| If you are trying to... | Use | Why |
|---|---|---|
| Stand up AWS/Azure/GCP networks, VMs, and databases while pulling DB credentials from Keeper without leaking them into `.tfstate` | Terraform / OpenTofu + `Keeper-Security/secretsmanager` (`ephemeral` resources) | Terraform owns the cloud graph; `ephemeral` lookups resolve secrets in memory without writing them to state. |
| Drive Keeper tenant configuration directly alongside a Terraform or OpenTofu workflow without hosting a Commander Service Mode daemon | Terraform / OpenTofu + Keeper Manifest (`terraform output -json`, `keeper-terraform.v1`, or preview `integrations/terraform/` bridge module) | Gives you deterministic `plan`/`diff`, exit codes (`0`/`2`/`4`/`5`), Vault ownership markers, and zero Keeper secrets in `.tfstate` — much simpler than raw Commander `local-exec` scripts or babysitting a Service Mode server. |
| Govern the full Keeper tenant (EPM, Vault folders, KSM apps, KeeperPAM, KEPM, MSP) from Git with PR plans and zero plaintext `.tfstate` | Keeper Manifest | Multi-family dependency ordering, Vault-backed ownership markers (`no marker, no edit`), live drift detection, and secret redaction. |
| Run pure-HCL Keeper resources inside locked-down Terraform Cloud/Enterprise SaaS runners where local CLI/Python execution is not allowed | Terraform + `Keeper-Security/commander` (`-q y` Service Mode) | Uses a pure-Go registry provider over HTTPS to a centralized Commander Service Mode daemon, with one native HCL `resource` block per Keeper object. |
| Fetch API keys or database passwords inside a Python, Go, Java, .NET, Node.js, Ruby, Rust, or Kubernetes workload | KSM Developer SDKs or `ksm` CLI | Least-privilege KSM app boundary, zero-knowledge decryption in-process, zero admin credentials in runtime workloads. |
| Build a custom internal admin app, HR onboarding bridge, or Windows/AD PowerShell automation script | Commander SDK (`keepersdk` / `KeeperSdk`) or `PowerCommander` | Native language bindings with full enterprise and vault control when declarative YAML or HCL does not fit. |
| Troubleshoot a broken gateway, run an emergency revocation, or export an ad-hoc compliance report | Keeper Commander CLI | Fastest imperative loop with zero manifest ceremony. |
| Let an AI assistant inspect Keeper configuration, calculate blast radius, or draft a PR for human approval | Keeper Manifest MCP Server | Enforces read-only / propose-only boundaries (`APPLY_BLOCKED = True`) and redacted output. |

---

## Recommended coexistence pattern

Most mature environments combine tools across clear boundaries rather than forcing one tool to do everything:

1. **Terraform / OpenTofu** provisions cloud infrastructure (VPCs, VMs, databases, PAM Gateway hosts) and uses `Keeper-Security/secretsmanager` `ephemeral` resources when Terraform itself needs a runtime secret.
2. **Keeper Manifest** consumes non-secret infrastructure outputs (hostnames, endpoints, gateway FQDNs) and governs the Keeper tenant declaratively across EPM, Vault sharing, KSM, KeeperPAM, KEPM, and MSP.
3. **KSM Developer SDKs** (or K8s ESO / CI plugins) deliver runtime secrets into running applications and pipelines under least-privilege KSM app credentials.
4. **Keeper Commander CLI** handles interactive diagnostics, emergency break-glass operations, and one-off reporting.
5. **Keeper Manifest MCP Server** sits in front of AI assistants so models can inspect, audit, and propose manifests while humans or CI retain `apply`.

## Overlap families and single-writer rule

`keeper-enterprise.v1`, `keeper-vault.v1`, `keeper-vault-sharing.v1`, `pam-environment.v1`, `msp-environment.v1`, and `keeper-scim.v1` overlap with Commander, Terraform, and Keeper-native identity flows. Pick one authoritative writer per lifecycle domain:

| Family | Keeper Manifest owns | Prefer native UI / Commander / Terraform / IdP when |
|---|---|---|
| `keeper-enterprise.v1` & `keeper-policy.v1` | Reviewable Enterprise Password Manager topology (nodes, roles, enforcements, teams, users) with drift checks and audit-ready plans. | A human admin needs an immediate console/CLI change without GitOps convergence, or the team standardizes exclusively on `Keeper-Security/commander` HCL. |
| `keeper-vault.v1` & `keeper-vault-sharing.v1` | Declarative Vault record structure, Shared Folder trees, team/user access grants, and ownership markers. | End users manage personal credentials or ad-hoc shares in the Keeper Web Vault, or Terraform owns KSM-scoped app records via `Keeper-Security/secretsmanager`. |
| `pam-environment.v1` | Gateways, PAM configurations, machines, databases, directories, RBI, connections, rotation, and workflows as a single dependency graph. | You are performing live break-glass troubleshooting in Commander CLI or managing a small set of PAM records strictly inside an existing HCL stack. |
| `msp-environment.v1` | Managed Company topology as code, repeatable MSP rollout plans, and target-admin bootstrap manifests. | You are troubleshooting a single MC interactively or using a native MSP Console workflow. |
| `keeper-scim.v1` | Structured migration waves, controlled SCIM endpoint provisioning, and evidence around intended pushes. | The corporate IdP is the long-term source of truth for HR churn and ongoing user/group sync. |

### Boundary rule

Do not let two writers mutate the same Keeper object lifecycle at the same time.

If Terraform (`Keeper-Security/secretsmanager`, `Keeper-Security/keeper`, or `Keeper-Security/commander`), Commander scripts, an IdP SCIM integration, and Keeper Manifest all touch a surface, name the authoritative writer first, then make every other tool read-only, import-only, or emergency-only for that surface.

## See also

- [Keeper Terraform Providers vs. Keeper Manifest](../about/TERRAFORM_INTEROP.md)
- [Terraform and OpenTofu integration](TERRAFORM_INTEGRATION.md)
- [Provider modes](../concepts/provider-modes.md)
- [Commander Service Mode limits](../capabilities/COMMANDER_SERVICE_MODE.md)
- [KSM integration](../families/KSM_INTEGRATION.md)
- [MCP positioning](../about/MCP_POSITIONING.md)
- [Capability status](../capabilities/CAPABILITY_STATUS.md)
- [Python library API reference](../reference/LIBRARY_API.md)
