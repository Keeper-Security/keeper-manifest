# AI Agent Threat Research - Keeper Manifest Build Reference

**Sources:** VentureBeat April 2026, OWASP Agentic Top 10 (Dec 2025), OWASP Agentic Skills Top 10,
policyascode.dev MCP Security 2026, Learn-IAM NHI 2026, Protego NHI Report, Aonan Guan
"Comment and Control" (April 2026), Invariant Labs MCP Tool Poisoning (April 2025), Unit 42 Vertex AI.

---

## Threat cluster 1: MCP Tool Poisoning

**What it is:** Malicious instructions hidden in MCP server tool descriptions or responses.
The AI agent reads the metadata (invisible to users) and treats injected directives as
legitimate system commands.

**Evidence:**
- January 2026: automated implicit tool poisoning achieved 84.2% success across 12 LLM agents
- January 2026: 5.5% of public MCP servers contain poisoning payloads
- March 2026: 53% of 5,200+ deployments run on static API keys with no rotation
- CVE-2025-6514: MCP remote RCE (CVSS 9.6)
- Over 24,000 unique secrets exposed in MCP config files on GitHub; 2,100+ confirmed valid

**OWASP recommendation:** Maintain allowlists of approved MCP servers; constrain tool responses
to structured JSON with schema validation; isolate privileged tools in separate agent contexts.

**Keeper Manifest countermeasure:** `mcp-server-allowlist.v1` - see `examples/mcp/acme-mcp-allowlist.yaml`

---

## Threat cluster 2: AI Coding Agent Credential Exfiltration (6 CVEs, 2025-2026)

**What it is:** AI coding agents hold OAuth tokens scoped too broadly, and attackers exfiltrate
them via branch names, PR descriptions, GitHub issues, or container environment variables.

**Evidence:**
- Codex branch-name command injection → GitHub OAuth token (BeyondTrust, Critical P1, Feb 2026)
- Claude Code: CVE-2026-25723 (sandbox escape), CVE-2026-33068 (trust bypass), 50-subcommand deny-rule drop
- Copilot: CVE-2025-53773 (PR injection → auto-approve), Orca RoguePilot (GITHUB_TOKEN theft)
- Vertex AI: P4SA default scopes reached all Cloud Storage + Google Artifact Registry (Unit 42)
- "Comment and Control": 85%+ prompt injection success across Claude Code, Gemini CLI, Copilot Agent

**Keeper Manifest countermeasure:** `nhi-agent.v1` + `ai-token.v1` + `rotation-policy.v1`
 - see `docs/AI_CODING_AGENT_SECURITY.md` and `examples/ai-coding-agents/`

---

## Threat cluster 3: NHI Governance Crisis

**What it is:** Non-human identities (service accounts, AI agents, automation) have overtaken
human identities 40:1 to 500:1, with almost none governed by PAM/IGA tooling.

**Evidence:**
- Average enterprise: 250,000+ unmanaged NHIs (2026 NHI Reality Report)
- 71% of NHIs unrotated; 97% carry excessive privileges
- Compromised NHIs stay active 200+ days (3× human account compromise dwell time)
- 68% of IT security incidents involve machine identities
- 50% of enterprises suffered a breach from unmanaged NHIs
- Gartner Top 6 Cybersecurity Trend 2026: "Identity and Access Management Adapts to AI Agents"
- GitGuardian: 28M+ secrets leaked to public GitHub annually; AI accelerating leaks 5×

**Keeper Manifest countermeasure:** `nhi-agent.v1` with `audit_policy` fields (`max_rotation_age_days`,
`require_expiration`, `max_scope_count`); `rotation-policy.v1`

---

## Threat cluster 4: OWASP Agentic Top 10 (2026)

Published December 2025 by OWASP GenAI Security Project (100+ industry experts).

| Rank | Risk | Keeper Manifest countermeasure |
|---|---|---|
| A1 | Excessive Agency - agents hold capabilities beyond task requirements | `ai-agent.v1` `max_scope_count`, `nhi-agent.v1` `max_scope_count` |
| A2 | Tool Misuse / Confused Deputy - legitimate tools exploited for illegitimate purposes | `keeper-agent-kit.v1` `allowed_commands` + `ai-agent.v1` `allowed_mcp_server_refs` |
| A3 | Memory Poisoning - malicious content injected into agent long-term memory | `ai-agent.v1` `memory_isolation: true` |
| A4 | Goal Hijacking - manipulated inputs cause agents to abandon objectives | `ai-agent.v1` `prompt_injection_guard: true` |
| A5 | Cross-agent Collusion / Cascading Failures | `nhi-agent.v1` scope isolation |

---

## Threat cluster 5: Agentic Skills / Plugin Supply Chain (OWASP AST10)

**What it is:** AI agent skills/plugins (VS Code extensions, Claude tools, AI assistant skills) carry
security flaws that are exploited at runtime.

**Evidence:**
- Snyk ToxicSkills: 3,984 scanned skills, 36.82% with security flaws, 13.4% critical
- OWASP Agentic Skills Top 10 published Q1 2026 (active threats documented)

**Keeper Manifest countermeasure (planned):** `agentic-skill-policy.v1` - declarative allowlist of approved
skills/plugins per agent role (backlog item, see ROADMAP.md)

---

## Threat cluster 6: Token Governance - CAEP/SSF and Workload Identity

**What it is:** Long-lived tokens (average 200+ day dwell on compromised NHIs) need continuous
revocation capability. Workload identity federation replaces long-lived static secrets.

**Evidence:**
- 28M+ secrets leaked annually; AI agents accelerating leaks 5×
- Slow revocation in distributed systems = attacker dwell time measured in months

**Keeper Manifest countermeasure:**
- `nhi-agent.v1` `caep_enabled: true` - marks resource for CAEP session interruption
- `ai-token.v1` `max_age_days` + `rotation_policy_ref`
- `rotation-policy.v1` - mandatory for all NHI credentials

---

## Build backlog (prioritised)

| Priority | Feature | Threat | Status |
|---|---|---|---|
| P0 | `mcp-server-allowlist.v1` new family | MCP Tool Poisoning | **IMPLEMENTED** (this release cycle) |
| P0 | `nhi-agent.v1` audit policy fields | NHI Governance Crisis | **IMPLEMENTED** (this release cycle) |
| P0 | `ai-agent.v1` excessive-agency guard fields | OWASP A1 + A2 | **IMPLEMENTED** (this release cycle) |
| P1 | `agentic-skill-policy.v1` new family | OWASP AST10 skill supply chain | Backlog |
| P1 | `nhi-agent.v1` CAEP session revocation wiring | Token governance / dwell time | Backlog |
| P1 | `ai-token.v1` workload identity federation mode | Long-lived token replacement | Backlog |
| P2 | `mcp-secrets-binding.v1` sha256 pinning | MCP supply chain | Backlog |
| P2 | `agent-memory-policy.v1` | OWASP A3 Memory Poisoning | Backlog |
| P2 | Keeper Manifest scan: find unmanaged NHIs in vault | NHI inventory gap | Backlog |
