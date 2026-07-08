---
title: AI assistant
---

# Overview

Keeper Manifest ships an MCP (Model Context Protocol) server that lets AI assistants read and reason about your Keeper tenant, without being able to modify anything.

## What it does

The MCP server exposes 14 read-only tools that an AI can call to inspect manifests, preview plans, and propose operations. Every tool is read-only or propose-only. **Apply is structurally impossible**: Keeper Commander is not even imported in the MCP server process.

## What the AI can help with

* "What would change if I apply this manifest?"
* "What's the blast radius of this record — who has access to it?"
* "Check my PAM manifest for errors"
* "Propose a rotation plan for this database password"
* "What manifest families support MSP topology?"

## What the AI cannot do

The AI cannot apply changes, regardless of how the request is phrased. This is by design and cannot be changed through configuration. Apply always requires a human to run `keeper-manifest apply` from the command line.

## See also

* [AI Assistant Integration](../use-cases/ai-assistant-integration)
