# Commander 18.1.0 delta — Keeper Manifest recheck

Date: 2026-08-13. Published tag: `v18.1.0`
(`a846abadc5cb479ea84f8790049befc5beaa7b4f`).

This file inventories Commander 18.0.14, 18.0.15, and 18.1.0 surfaces against
Keeper Manifest. It is not a support claim by itself; tier changes still
require schema/model wiring, provider dispatch, readback or a documented
boundary, and regression tests.

## Summary

| Surface | Commander symbols / verbs | Keeper Manifest owner | Verdict | Action |
|---|---|---|---|---|
| Tree JSON shares + KC-1361 owner-share | `tree --format=json`, share permission rows, owner-share rejection | sharing discovery / sharing plan | WIRED | Prior release-tip probe and KC-1361 conflict handling are now covered by the published pin; fallback stays for older installs. |
| NSF PAM action / nsf-get team names | NSF-aware PAM action handling and team-name fixes | PAM/shared-folder normalize | WIRED | Existing NSF fixtures/helpers remain valid; no family-count change. |
| Azure optional secrets | Azure PAM config optional secret handling | `pam-environment.v1` | WIRED | Optional `az_client_id` / `az_client_secret` argv omission already matches Commander behavior. |
| Service JSON 429 | Service-mode JSON error payloads | `service` provider | WIRED | JSON `error` / `result_code` parsing and `next_action` backoff docs already landed. |
| `enterprise-info` verbose objects | user rows can emit `{node_id,node_name}` plus team/role object lists | `keeper-enterprise.v1` discover | WIRED | Parser accepts both 18.0.13 strings and 18.1.0 objects; object `node_id` resolves only when present in the discovered node list. |
| PAM recording list/download | recording list and download commands | none | OUT_OF_SCOPE | No recording manifest family; docs-only inventory. |
| SailPoint app setup | `sailpoint-app-setup` setup helper | future integration lane | PARTIAL_UNBLOCK | Setup-only surface; no receipt/readback lifecycle to own in a manifest. |
| Google Chat app setup | `gchat-app-setup` setup helper | approval gates | PARTIAL_UNBLOCK | Setup-only, same as Slack setup. Approval receipts remain blocked. |
| REST retry + service-config ownership | REST 429 retry and service Docker ownership checks | service provider/docs | WIRED | Provider/docs already treat service errors as capability/provider boundaries. |
| `switch-to-mc` forbid_rsa inherit | MSP behavior change for inherited RSA policy | `msp-environment.v1` | WIRED | Behavior noted; no new manifest family or support-row lift. |
| Rotation plugin security fixes | rotation plugin hardening | docs/security posture | OUT_OF_SCOPE | No manifest schema change; keep operator dependency pin current. |
| KeePass key files | KeePass importer key-file handling | migrate bridges | OUT_OF_SCOPE | Use Commander import then Keeper Manifest discover/import where appropriate. |
| JIT `rotation_on_release` | no complete policy lifecycle/readback writer | `jit-access.v1` | STILL_BLOCKED | Existing conflict boundary remains. |
| NHI / AI agent lifecycle | no lifecycle writer/readback | `nhi-agent.v1`, `ai-agent.v1` | STILL_BLOCKED | Schema/mock rows only. |
| MCP allowlist / binding | no Commander allowlist or binding enforcement verb | MCP policy families | STILL_BLOCKED | Schema/mock rows only. |
| `pam_settings get` JSON | no stable JSON readback for settings drift | PAM extended/settings | STILL_BLOCKED | Existing drift boundary remains. |

## Counts

Canonical support counts remain unchanged: 58 families, 21 Commander-backed,
17 partial Commander, 2 REST/env, 2 CLI-shim, 16 upstream-gap.

## Follow-Up PRs

1. KC-1377 JSON readback review: probe only on release tip; do not wire into
   apply/discover until a tagged surface and fixtures exist.
2. NSF import skeleton review for KC-1357 after tagged docs or dry-run output
   confirms a non-mutating adoption contract.
3. Approval receipt lifecycle: Slack and Google Chat setup helpers do not unlock
   manifest approval gates without issue/verify/consume receipt APIs.
