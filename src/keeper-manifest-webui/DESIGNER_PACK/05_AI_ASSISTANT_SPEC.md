
# AI Assistant Spec

This view is split into two real modes from source:
- **Mode A: in-app chat** on the left card.
- **Mode B: connect your own MCP client** on the right card.

Real endpoints:
- `GET /api/assistant/status`
- `POST /api/assistant/chat`

Safety copy to preserve:
- Source markup says: `Read-only: I can validate, plan, diff, explain, inspect, and dry-run, but never live-apply.`
- Keep that boundary visible. Do not soften it into generic helper copy.

## Alignment with Keeper AI Governance (FEAT)

Keeper’s FEAT spec
[MCP and AI Governance in the Vault](https://keeper.atlassian.net/wiki/spaces/FEAT/pages/5000888541)
(Craig Lurey / Chitro Neogy) defines role-policy AI Agent Access, ARAM MCP event
telemetry (tool, session ID, agent, acting user, client app), and an AI
Governance console. This WebUI assistant is philosophically aligned: read/plan
tools only, hard-bounded system prompt, no live apply. When telemetry lands,
emit assistant/tool-call events in that ARAM-compatible shape. Positioning vs
Desktop MCP (AI-388) and public KSM MCP servers:
[`docs/about/MCP_POSITIONING.md`](../../docs/about/MCP_POSITIONING.md).

## Layout intent
- Left card is conversational: status banner, message list, tool-call history, prompt box, send button.
- Right card is operational handoff: Mode A readiness pill, Mode B MCP readiness pill, available tool chips, config code block, copy button.
- The view assumes the active manifest may or may not be set; `#assistantManifestStatus` and `#assistantManifestHint` reflect that state.

## Mode A states to style
1. **Unconfigured banner**
   - Trigger: `configured: false` from `GET /api/assistant/status` or `POST /api/assistant/chat`.
   - Markup: `#assistantConfigBanner`, `#assistantConfigBannerText`.
   - Default copy: `Mode A disabled.` and `Set KEEPER_MANIFEST_WEBUI_LLM_KEY on server to enable in-app chat. Mode B below still works.`

2. **Ready state**
   - Pill: `#assistantConfiguredPill`.
   - JS renders either `Mode A ready · <provider>/<model>` or `Mode A key missing`.

3. **Message list**
   - Host: `#assistantMessages`.
   - Bubble classes: `.assistant-message`, `.assistant-message--user`, `.assistant-message--assistant`, plus `.assistant-message__role` and `.assistant-message__body`.
   - Empty/default assistant message is injected when no thread exists.

4. **Input + send**
   - Input: `#assistantInput`.
   - Action button: `#btnAssistantSend`.
   - Cmd/Ctrl+Enter also sends.

5. **Tool-call history**
   - Host: `#assistantToolCalls`.
   - Actual rendered element is a disclosure block: `<details class="assistant-tool-call">`.
   - Summary line shows `tool` + `result_summary`.
   - Expanded body shows JSON args from `tool_calls[].args`.

## Mode B states to style
1. **MCP readiness pill**
   - `#assistantMcpPill` renders `Mode B MCP ready` or `Mode B MCP unavailable`.
   - Backed by `mcp_available` from `GET /api/assistant/status`.

2. **Tool list**
   - Host: `#assistantToolList`.
   - JS renders one `.assistant-tool-chip` per tool from `status.tools[]`.

3. **Config block + copy**
   - Code block: `#assistantMcpConfig`.
   - Button: `#btnAssistantCopyConfig`.
   - Summary text: `#assistantMcpSummary`.
   - Manifest hint: `#assistantManifestHint`.

## Real response fields used by the frontend
- `configured`
- `provider`
- `model`
- `mcp_available`
- `tools`
- `mcp_client_config`
- `reply`
- `tool_calls[]` where each entry is reduced to:
  - `tool`
  - `args`
  - `result_summary`

## Designer guardrail
- Do not rename `assistant` view ids or endpoint paths.
- Do not hide the read-only boundary.
- Keep the Mode A / Mode B split visually obvious so users do not confuse local chat with external MCP-client setup.
