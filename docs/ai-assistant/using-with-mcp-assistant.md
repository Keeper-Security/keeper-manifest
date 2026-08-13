---
title: AI assistant
---

# Using with an MCP assistant

Once configured, use natural language. The host calls the right tool automatically.

## Example conversations

***

**"Validate my PAM environment manifest"**

The assistant runs `validate_manifest` and returns any errors with the line number and fix.

***

**"What would change if I applied the vault sharing manifest?"**

The assistant runs `plan_manifest` and returns a plain-English summary of what would be created, updated, or left alone.

***

**"What's the blast radius of this database record?"**

The assistant runs `blast_radius` and returns a list of every application and user that has access to the record. This is useful before rotating or deleting it.

***

**"Propose rotating the production DB password (reason: quarterly review)"**

The assistant runs `propose_rotation` and returns a rotation plan with an unsigned receipt. A human must review and run the actual rotation.

***

**"What families are available for MSP management?"**

The assistant runs `list_families` and `describe_family` to return the available MSP families with their schemas and examples.

***

**"Check this manifest for policy violations"**

The assistant runs `policy_check` and returns any violations found against your configured policies.

## Available tools

| Tool                 | What it does                          |
| -------------------- | ------------------------------------- |
| `validate_manifest`  | Check a manifest for errors           |
| `plan_manifest`      | Preview what would change             |
| `apply_manifest_dry` | Full apply simulation: no mutations   |
| `list_records`       | List vault records (no secret values) |
| `inspect_record`     | Inspect one record (secrets redacted) |
| `blast_radius`       | Who and what depends on a record      |
| `propose_rotation`   | Draft a rotation plan                 |
| `propose_revoke`     | Draft a revocation plan               |
| `propose_offboard`   | Draft a full offboarding plan         |
| `list_families`      | List registered manifest families     |
| `describe_family`    | Get schema and example for a family   |
| `policy_check`       | Run policy checks on a manifest       |
| `list_principals`    | List users and service accounts       |
| `refusal_explain`    | Explain why a manifest was refused    |
