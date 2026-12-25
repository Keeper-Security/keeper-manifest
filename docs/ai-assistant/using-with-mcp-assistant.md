---
title: AI assistant
---

# Using with an MCP assistant

Once configured, use natural language. The host calls the right tool automatically.

## Example conversations

***

**"Validate my PAM environment manifest"**

The assistant runs `validate_manifest` and returns any errors and what to fix.

***

**"What would change if I applied the vault sharing manifest?"**

The assistant runs `plan_manifest` and reports what would be created, updated, or left alone. By default this compares with an empty mock tenant, so everything shows as new. See [Plan against a live tenant](setup.md#plan-against-a-live-tenant).

***

**"What's the blast radius of this database record?"**

The assistant runs `blast_radius` and returns the users, folders, and dependencies that the manifest links to the record. It does not see access granted outside the manifest.

***

**"Propose rotating the production DB password (reason: quarterly review)"**

The assistant runs `propose_rotation` and returns a rotation plan with an unsigned receipt. A human must review and run the actual rotation.

***

**"What families are available for MSP management?"**

The assistant runs `list_families` and `describe_family` to return the available MSP families with their schemas and examples.

***

**"Check this manifest for policy violations"**

The assistant runs `policy_check` and returns any violations of the built-in rules, plus your own policy if you configured one.

## Available tools

Tool names start with `keeper-manifest.`, for example `keeper-manifest.plan_manifest`.

| Tool                 | What it does                          |
| -------------------- | ------------------------------------- |
| `validate_manifest`  | Check a manifest for errors           |
| `plan_manifest`      | Preview what would change             |
| `apply_manifest_dry` | Full apply simulation: no mutations   |
| `list_records`       | List records in a manifest (no secret values) |
| `inspect_record`     | Inspect one record (secrets redacted) |
| `blast_radius`       | Who and what depends on a record      |
| `propose_rotation`   | Draft a rotation plan                 |
| `propose_revoke`     | Draft a revocation plan               |
| `propose_offboard`   | Draft a full offboarding plan         |
| `list_families`      | List registered manifest families     |
| `describe_family`    | Get schema and example for a family   |
| `policy_check`       | Run policy checks on a manifest       |
| `list_principals`    | List principals and their grants      |
| `refusal_explain`    | Explain why a manifest was refused    |
| `nhi_audit`          | Summarize non-human identities        |
| `propose_keeper_ss_migration` | Draft a migration from Keeper Secrets Scanner findings |
| `propose_cyberark_import` | Draft a CyberArk import command  |
