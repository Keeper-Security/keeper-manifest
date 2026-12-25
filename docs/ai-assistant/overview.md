---
title: AI assistant
---

# Overview

Keeper Manifest ships an MCP (Model Context Protocol) server that lets AI assistants read your manifests and check planned changes, without being able to modify anything. It works offline by default. Comparing with your live tenant needs an [explicit opt-in](setup.md#plan-against-a-live-tenant).

## What it does

The MCP server (`keeper-manifest-mcp-server`) gives an AI read-only and propose-only tools. It can inspect manifests, preview plans, look up manifest families, audit non-human identities, and propose governance or migration plans. **Apply is structurally impossible** (`APPLY_BLOCKED = True`): Keeper Commander is never imported in the MCP parent process (`assert_no_apply()`), and `validate`, `plan`, and `apply --dry-run` execute via a child `keeper-manifest` CLI subprocess.

## What the AI can help with

* "What would change if I apply this manifest?"
* "What's the blast radius of this record - who does the manifest give access to?"
* "Check my PAM manifest for errors"
* "Propose a rotation plan for this database password"
* "What manifest families support MSP topology?"

## What the AI cannot do

The AI cannot apply changes, regardless of how the request is phrased. This is by design and cannot be changed through configuration. Applying a change always means running `keeper-manifest apply` outside the assistant, by a person or an approved CI job.

## See also

* [AI Assistant Integration](../use-cases/ai-assistant-mcp.md)
