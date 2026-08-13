# Resource Limits Audit

Scope:

- `keeper-manifest`
- `keeper-manifest-mcp-server`

This audit checks unbounded resource surfaces: file reads, JSON/YAML parsing,
subprocesses, network calls, recursion, and loops over external data. Status
values are `fixed`, `accepted-risk`, or `queued`.

## Findings

| Location | Surface | Current State | Risk | Recommended Limit | Status |
|---|---|---|---|---|---|
| `keeper_manifest/core/manifest.py:181` | Core manifest file reads | Manifest reads use the shared descriptor-based bounded text reader. | TOCTOU between size check and `read_text()` bypasses the intended manifest byte cap without descriptor checks. | `KEEPER_MANIFEST_MAX_MANIFEST_BYTES`, descriptor `fstat()` before read. | fixed |
| `keeper_manifest/cli/audit_chain.py:82` | migration `audit.log` verification reads | Audit logs open through a descriptor with `O_NOFOLLOW` where available, `fstat()` regular-file checks, and capped reads. | Path-check-before-open race or oversized audit artifact bypasses symlink and byte-limit intent without descriptor checks. | `KEEPER_MANIFEST_MAX_ARTIFACT_BYTES`, no symlink, regular file only. | fixed |
| `keeper_manifest/cli/cmd_discover.py:43` | `keeper pam ... list --json` stdout | Discovery parses Commander stdout through bounded JSON helpers and rejects non-list outputs. | Large or deeply nested Commander output wastes memory/CPU before discovery fails without parse guards. | 5 MiB stdout cap, depth 64, env-overridable. | fixed |
| `keeper_manifest/cli/cmd_discover.py:72` | Existing manifest for managed PAM UID exclusion | Managed-manifest reads use bounded YAML parsing. | Oversized or deeply nested operator manifest slows `keeper-manifest discover` without caps. | 20 MiB manifest cap, depth 64, env-overridable. | fixed |
| `webui/server.py:256` and `webui/server.py:623` | WebUI command JSON parsing and manifest reads | Manifest reads use descriptor-based caps; command JSON parsing applies byte/depth limits before decode. | Large workspace manifest or noisy CLI JSON output exhausts WebUI memory without caps. | 1 MiB manifest cap; 10 MiB command JSON cap, depth 64. | fixed |
| `kubernetes/operator/operator.py:80` | Kubernetes operator manifest and Keeper Manifest subprocesses | Operator manifest payloads are capped; plan/apply subprocesses have timeouts; plan stdout JSON is byte/depth-capped. | Large ConfigMap payloads, hung Keeper Manifest commands, or huge plan stdout stalls reconciliation without caps. | 20 MiB manifest cap, 300s timeout, 5 MiB stdout cap, depth 64. | fixed |
| `pulumi/keeper_pam/__init__.py:72` | Pulumi dynamic provider Keeper Manifest subprocesses | Pulumi-backed Keeper Manifest commands have timeouts and bounded JSON stdout parsing. | Pulumi preview/apply hangs indefinitely or parses unbounded child output without caps. | 300s timeout, 5 MiB stdout cap, depth 64. | fixed |
| `keeper_manifest/policy/engine.py:68` | Operator-provided OPA policy evaluation | `opa eval` now uses `POLICY_EVAL_TIMEOUT_SECONDS = 30` and converts timeout to `PolicyResult.error`. | Hang on a slow or blocked OPA policy. | 30s policy timeout, keep stderr truncation. | fixed |
| `keeper-manifest-drift-watch (sibling package):57` | Drift-watch `keeper-manifest plan` subprocess | `keeper-manifest plan` now uses 120s timeout. | Daemon worker hang. | 120s per manifest; queue larger backoff/reporting work if tenants exceed it. | fixed |
| `keeper-manifest-drift-watch (sibling package):260` and `keeper-manifest-drift-watch (sibling package):297` | Drift-watch git and `gh pr create` subprocesses | Git steps now use 60s timeout; PR creation now uses 60s timeout and returns `None` on timeout. | Daemon hang during SCM/API outage. | 60s per external command. | fixed |
| `keeper-manifest-drift-watch (sibling package):229` | ServiceNow response body | Response read is capped at 1 MiB before JSON parse. | OOM from oversized Commander/ticket response. | 1 MiB response cap. | fixed |
| `keeper_manifest/integrations/langchain.py:49`, `keeper_manifest/integrations/langchain.py:82`, `keeper_manifest/integrations/langchain.py:133` | LangChain tool subprocess wrappers | `keeper-manifest validate`, `keeper-manifest plan`, and `keeper-manifest apply` now use 120s timeout and return tool-level timeout text. | Agent-facing tool hang. | 120s per Keeper Manifest wrapper call. | fixed |
| `keeper_manifest/integrations/eso_bridge.py:87` | ESO bridge Commander fallback | `keeper get` now uses 60s timeout and fails closed to `None`. | Webhook request hang. | 60s Commander timeout; add HTTP server request concurrency caps later. | fixed |
| `keeper_manifest/providers/terraform_provider.py:42` and `keeper_manifest/providers/terraform_provider.py:97` | Terraform plan/apply subprocesses | Terraform commands now use 300s timeout and raise `CapabilityError` on timeout. | Apply or plan hang on provider/backend outage. | 300s per Terraform command. | fixed |
| `keeper_manifest/providers/k8s_eso_provider.py:102`, `keeper_manifest/providers/k8s_eso_provider.py:160`, `keeper_manifest/providers/k8s_eso_provider.py:181` | Kubernetes `kubectl` subprocesses | Apply and read-live commands now use 120s timeout; read-live timeout returns empty live state. | Plan/apply hang on API-server outage. | 120s per kubectl command. | fixed |
| `keeper_manifest/providers/_commander_mixins/transport.py:169` and `keeper_manifest/providers/_commander_mixins/transport.py:301` | Commander CLI subprocesses | `service-start` and generic Commander subprocess path now use `KEEPER_SERVICE_TIMEOUT` fallback 300s. | Commander prompt/session hang. | 300s fallback, env-overridable. | fixed |
| `keeper_manifest/cli/_report/runner.py:71` and `keeper_manifest/cli/_report/runner.py:132` | Report-mode Commander subprocesses | Report wrappers now use 60s timeout and raise `CapabilityError` on timeout. | Report command hang. | 60s per report command. | fixed |
| `keeper_manifest/providers/service_client.py:131` | Commander Service Mode HTTP responses | Response read is capped at 1 MiB before JSON parse. | OOM from oversized service response. | 1 MiB response cap; page large results later. | fixed |
| `keeper_manifest/integrations/ticket_gate.py:41` | Jira/ServiceNow ticket API responses | Responses now read through `_read_json_response()` capped at 1 MiB. | OOM from malicious or broken ticket endpoint. | 1 MiB response cap. | fixed |
| `keeper_manifest/providers/_commander_cli_helpers.py:106` | Commander Service Mode FILEDATA payload | FILEDATA JSON is rejected above 5 MiB before parse. | OOM or slow JSON parse from oversized import payload. | 5 MiB service-mode FILEDATA cap; larger imports should use direct CLI paths. | fixed |
| `keeper_manifest/cli/discover.py:167` | `keeper-manifest discover --input` Commander-shaped PAM JSON | Input JSON is now byte-capped before read and depth-checked after parse. | User-controlled JSON file can be oversized or deeply nested. | 5 MiB input cap, depth 64, env-overridable. | fixed |
| `keeper_manifest/cli/main.py:677` | `keeper-manifest spiffe-verify --jwt-file` token file | JWT token file is now byte-capped before read. | User-provided token path can point to an oversized file. | 64 KiB JWT file cap, env-overridable. | fixed |
| `keeper_manifest/cli/main.py:1432` | `keeper-manifest export COMMANDER_JSON` file | Commander export JSON is now byte-capped before read and depth-checked after parse. | User-controlled Commander JSON can be oversized or deeply nested. | 5 MiB file cap, depth 64, env-overridable. | fixed |
| `keeper_manifest/cli/main.py:3688` and `keeper_manifest/auth/helper.py:93` | Commander config JSON | CLI bootstrap and login-helper config reads are now byte-capped and depth-checked. | Local config path/env can point at an oversized JSON file. | 1 MiB config cap, depth 64, env-overridable. | fixed |
| `keeper_manifest/cli/main.py:4527` and `keeper_manifest/core/refusal.py:231` | Refusal-policy manifest reads | CLI and public `RefusalRunner.check_manifest_path()` now byte-cap YAML before parse and depth-check parsed content. | User-controlled policy-check manifest can be oversized or deeply nested. | 20 MiB manifest cap, depth 64, env-overridable. | fixed |
| `keeper_manifest/cli/main.py:4628` | `keeper-manifest panic-revoke --manifest` file | Manifest text is now byte-capped before read. | User-controlled manifest path can point at an oversized file. | 20 MiB manifest cap, env-overridable. | fixed |
| `keeper_manifest/core/schema.py:260`, `keeper_manifest/core/schema.py:263`, and `keeper_manifest/core/schema.py:267` | Legacy sibling schema and `KEEPER_DECLARATIVE_SCHEMA` fallback reads | External fallback schema JSON is now byte-capped and depth-checked. Packaged schemas remain trusted package data. | Env/sibling override can point at an oversized schema file. | 5 MiB schema cap, depth 128, env-overridable. | fixed |
| `keeper_manifest/core/checkpoint.py:72` | Generated partial-apply checkpoint JSON | Existing `.keeper-manifest-checkpoint` files are now byte-capped and depth-checked before parsing; oversized/corrupt checkpoints are treated like corrupt state and a fresh checkpoint is started. | Oversized generated checkpoint beside a manifest can slow apply resume. | 1 MiB checkpoint cap, depth 32, env-overridable. | fixed |
| `keeper_manifest/core/lock.py:88` | Generated `.keeper-manifest-lock` JSON | Existing lock files are now byte-capped and depth-checked before parsing; oversized/corrupt lock files are overwritten as stale local state. | Oversized local lock file can slow lock acquisition. | 64 KiB lock cap, depth 16, env-overridable. | fixed |
| `keeper_manifest/core/lock.py:139` | Manifest bytes used for file-lock identity | Lock manifest hashing now reads through a byte cap and falls back to `unknown` identity if the manifest is unavailable or oversized. | Large manifest path can force an unbounded hash read before manifest parsing rejects it. | 20 MiB manifest-hash cap, env-overridable. | fixed |
| `keeper_manifest/providers/commander_cli.py:68` | Manifest bytes used for Commander checkpoint identity | Commander checkpoint hashing now reads through a byte cap and falls back to `unknown` identity if the manifest is unavailable or oversized. | Apply checkpoint setup can read a huge manifest before the manifest loader reports size failure. | 20 MiB checkpoint-manifest cap, env-overridable. | fixed |
| `keeper_manifest/providers/_commander_cli_helpers.py:120` | Commander Service Mode FILEDATA JSON | FILEDATA payloads now use the shared bounded JSON reader, adding structural-depth checks to the existing byte cap. | Generated import payload below byte cap can still be pathologically nested. | 5 MiB payload cap, depth 64, env-overridable. | fixed |
| `keeper-manifest-mcp-server (sibling package):313` | `keeper_manifest_export` MCP generated temp JSON | Export temp JSON now reads through the shared bounded JSON reader; the JSON temp writer no longer adds an extra newline beyond the validated argument payload. | Direct tool invocation or future call paths can parse a temp artifact without reapplying MCP caps. | Reuse `KEEPER_MANIFEST_MCP_MAX_ARGUMENT_BYTES` and `KEEPER_MANIFEST_MCP_MAX_ARGUMENT_DEPTH`. | fixed |
| `keeper_manifest/core/resource_limits.py:58`; existing consumers in checkpoint, lock, Commander checkpoint, FILEDATA, MCP export, refusal/schema/config reads | Shared bounded file readers | `read_text_limited()` and `read_bytes_limited()` open the file first, `fstat()` the descriptor, and read at most `max_bytes + 1` before returning. | Local TOCTOU between path `stat()` and `read_text()` / `read_bytes()` bypasses intended caps if a file is swapped after the check. | Descriptor-based bounded read for all existing shared helper consumers. | fixed |
| `keeper_manifest/security/minisign.py:130` and `keeper_manifest/security/minisign.py:140` | Strict signed-output verifier reads of `SHA256SUMS.txt` and `SHA256SUMS.txt.minisig` | Minisign verification reads both files through shared bounded helpers before crypto parsing. | A malicious migration run-dir provides very large signature inputs and exhausts local memory before verification fails without caps. | 100 MiB default for `SHA256SUMS.txt`, 16 KiB default for `.minisig`, env-overridable. | fixed |
| `keeper_manifest/security/minisign.py:57` | Minisign Base64 fields | Encoded public-key and signature fields reject impossible lengths before Base64 decoding. | A huge encoded field forces avoidable decode allocation before failing the fixed minisign structure length check without pre-decode bounds. | Pre-decode character bound derived from expected decoded length. | fixed |
| `keeper_manifest/cli/cmd_adopt.py:121` | legacy migration importer artifact opener | `_safe_open()` uses `os.open(..., O_NOFOLLOW)`, `fstat()`, regular-file checks, and descriptor handoff to the file object. | Path-check-before-open race swaps an already-size-checked artifact for a symlink or different file before read without descriptor checks. | Descriptor-based no-symlink open and fstat size check. | fixed |
| `keeper_manifest/cli/cmd_adopt.py:153`, `keeper_manifest/cli/cmd_adopt.py:252`, and `keeper_manifest/cli/cmd_adopt.py:295` | migration run-dir JSON artifacts | `inventory.json` and per-record export JSON used for suspect-marker checks use byte and structural-depth limits. | Deep JSON below the byte cap burns CPU/recursion before contract or suspect checks fail without depth limits. | `KEEPER_MANIFEST_MAX_ARTIFACT_BYTES` plus `KEEPER_MANIFEST_MAX_ARTIFACT_DEPTH=64`. | fixed |
| `keeper_manifest/cli/cmd_adopt.py:452` | `--signature-pubkey FILE` trust-anchor file | Public-key file reads use a dedicated 16 KiB byte cap instead of the generic run-dir artifact cap. | Operator-supplied pubkey path points at a large file and wastes memory before minisign rejects it without a pubkey-specific cap. | `KEEPER_MANIFEST_SIGNATURE_PUBKEY_MAX_BYTES=16384`. | fixed |
| `keeper_manifest/cli/cmd_bundle.py:65` | Compliance-bundle manifest YAML | Bundle manifests use the shared bounded YAML reader with byte and structural-depth limits. | Operator-supplied compliance bundle manifest is oversized or deeply nested before validation without caps. | 1 MiB bundle manifest cap, depth 64, env-overridable. | fixed |
| `keeper_manifest/cli/_report/common.py:63` | Commander report stdout JSON parsing | Report JSON arrays are byte-capped before parsing. | Large live Commander report stdout forces unbounded JSON parsing in report wrappers without caps. | 5 MiB report stdout cap, env-overridable. | fixed |
| `scripts/coverage/commander_coverage.py:213`, `scripts/coverage/commander_coverage.py:243`, and `scripts/coverage/commander_coverage.py:283` | Internal Commander coverage docs/snapshot/source readers | Coverage script now reads `docs/capabilities/COMMANDER.md`, the maintainer capability snapshot, and `keeper_manifest/providers/commander_cli.py` through shared bounded readers; the snapshot also gets a depth check. | Oversized internal docs/generated snapshot/source files can slow coverage reporting. | 5 MiB per file, snapshot depth 64. | fixed |
| `terraform/modules/keeper_pam_environment/scripts/keeper_manifest_tf_bridge.py:15` | Terraform external data source query and `keeper-manifest plan --json` output | Stdin query is capped/depth-checked before JSON parse. `keeper-manifest plan` has a 120s timeout, and stdout JSON is capped/depth-checked before parsing. | Terraform can feed oversized query JSON; a hung or noisy `keeper-manifest plan` can stall CI. | 1 MiB query cap, 5 MiB stdout cap, depth 64, 120s timeout; env-overridable. | fixed |
| `scripts/sync_upstream.py:82`, `scripts/sync_upstream.py:168`, `scripts/sync_upstream.py:641`, `scripts/sync_upstream.py:953` | Capability-sync local files and JSON snapshots | pyproject, baseline, Commander README, package metadata, and committed snapshot reads now use a 5 MiB cap; JSON blocks/snapshots get depth checks; git probes have a 30s timeout. | Oversized local upstream files or stalled git subprocess can hang or OOM the sync job. | 5 MiB file cap, depth 64, 30s git timeout; env-overridable. | fixed |
| `keeper_manifest/integrations/secret_scanner_bridge.py:62` | GitHub secret-scanning webhook payload | Raw webhook payload is size-capped before HMAC/JSON parse and depth-checked after parse. | Webhook endpoint can receive oversized or deeply nested JSON. | 1 MiB payload cap and depth 32; env-overridable. | fixed |
| `keeper_manifest/integrations/eso_bridge.py:69` and `keeper_manifest/integrations/eso_bridge.py:102` | KSM raw record JSON and Commander fallback output | KSM `raw_json` and Commander stdout are capped/depth-checked before field extraction. Commander fallback already had a 60s timeout. | Oversized record JSON can slow or crash the ESO bridge. | 1 MiB record JSON cap, depth 32, existing 60s Commander timeout; env-overridable. | fixed |
| `keeper-manifest-mcp-server/keeper_manifest_mcp_server/mock_provider.py:156` | MCP manifest file read | Manifest file is rejected above 1 MiB before YAML parse. | OOM or slow YAML parse from untrusted manifest path. | 1 MiB manifest cap. | fixed |
| `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/refusal_explain.py:68` | MCP refusal-policy manifest read | Manifest file is rejected above 1 MiB before YAML parse. | OOM or slow YAML parse from untrusted manifest path. | 1 MiB manifest cap. | fixed |
| `keeper-manifest-mcp-server (sibling package):200`; `keeper-manifest-mcp-server/keeper_manifest_mcp_server/server.py` | JSON-RPC stdin line read | Bounded readers reject frames above `KEEPER_MANIFEST_MCP_MAX_FRAME_BYTES` (default 1 MiB) and return structured JSON-RPC/resource-limit errors. | OOM from oversized JSON-RPC frame. | 1 MiB default, env-overridable. | fixed |
| `keeper-manifest-mcp-server (sibling package)`; `keeper-manifest-mcp-server/keeper_manifest_mcp_server/server.py` | MCP request arguments (`manifest_yaml`, `project_json`, tool kwargs) | Per-tool byte and structural-depth caps reject oversized arguments via `KEEPER_MANIFEST_MCP_MAX_ARGUMENT_BYTES` and `KEEPER_MANIFEST_MCP_MAX_ARGUMENT_DEPTH`. | OOM or temp-disk pressure from oversized LLM/operator input. | 1 MiB Keeper Manifest default; 64 KiB keeper-manifest-mcp-server default; depth 32. | fixed |
| `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/keeper_migrate.py:74` | Untrusted MCP `run_dir` path | Default-deny allowlist via `KEEPER_MANIFEST_MCP_ALLOWED_RUN_DIRS`; exact roots and descendants are accepted, sibling/outside paths are rejected before subprocess execution. | Local file disclosure through read-only keeper-migrate introspection. | Require run-dir to resolve under an allowlisted workspace root. | fixed |
| `keeper_manifest/cli/cmd_adopt.py`; `keeper-manifest-mcp-server/keeper_manifest_mcp_server/mock_provider.py:35` | Loops over manifest rows/records/principals | `manifest.csv` rows are capped by `KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS` (default 1,000,000); keeper-manifest-mcp-server manifest records/principals are capped by `KEEPER_MANIFEST_MCP_MAX_MANIFEST_ITEMS` (default 10,000). | CPU spike from huge but under-byte-cap manifests. | 1M CSV rows for legacy migration manifests; 10k MCP manifest rows. | fixed |
| `(extras dropped from initial drop)dx_tools.py:156` | Packaged starter-pattern YAML | Pattern files are package data selected from a fixed allowlist before read. | A compromised package install includes an oversized pattern file, but no operator-controlled path reaches this reader. | Accept as package-integrity risk; revisit only if external pattern paths are added. | accepted-risk |
| `keeper_manifest/core/schema.py:279` | Packaged schema JSON | Packaged schema reads remain direct; external sibling/env fallback schema paths were bounded in R17. | A compromised wheel/source checkout includes oversized packaged schema data. | Accept as package-integrity risk; keep external override caps. | accepted-risk |
| `keeper_manifest/cli/main.py:4494` and `keeper_manifest/cli/main.py:4518` | Live-smoke pin and transcript reads | Reads are operator-local generated artifacts in a live-only command path; transcript is written immediately before the leak scan. | Local evidence file inflation can slow a live smoke run. | Accept as live-operator-local risk for now; cap if live transcript generation becomes tenant-facing automation. | accepted-risk |
| `tests/**` fixture and assertion readers | Test fixture reads and test-generated files | Test readers remain direct unless they exercise production untrusted-input paths; R18 added production-level at-cap/just-over tests for the fixed medium items. | Oversized test fixtures can slow local CI, but do not affect available runtime. | Accept as test-suite risk; keep production helpers under focused regression tests. | accepted-risk |
| Remaining `read_text` / `json.loads` grep hits in `keeper_manifest/` | Mostly packaged data, internal generated files, tests, and already bounded in-memory Commander/service responses | R18 removed the next medium generated-artifact readers. No additional HIGH item was found in the lower-risk sweep. | Residual OOM risk is lower and mostly internal/operator-local. | Continue opportunistic replacement with shared bounded helpers when a path becomes user/MCP-facing. | queued |
| JSON/YAML parse depth across both repos | External document content | Keeper Manifest validates parsed JSON/YAML structural depth with `KEEPER_MANIFEST_MAX_PARSE_DEPTH` (default 64); keeper-manifest-mcp-server validates manifest depth with `KEEPER_MANIFEST_MCP_MAX_MANIFEST_DEPTH` (default 64). Both use `yaml.safe_load` where YAML is accepted. | CPU or recursion pressure from deeply nested documents below size cap. | Add structural depth validation for MCP/agent-facing JSON/YAML inputs. | fixed |

## Notes

Network calls in audited HTTP paths have socket timeouts; response-size caps are enforced where response bodies are read into memory.

`keeper-manifest-mcp-server` keeper-migrate subprocesses retain a 60s `asyncio.wait_for()` guard and a 16 KiB output truncation cap.

## Environment variables

All resource caps below are env-overridable. Defaults are conservative for
untrusted input paths and unlimited only where documented as accepted-risk.

| Variable | Default | Scope |
|---|---:|---|
| `KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_BYTES` | 1,048,576 | Login-helper Commander config |
| `KEEPER_MANIFEST_AUTH_MAX_COMMANDER_CONFIG_DEPTH` | 64 | Login-helper Commander config depth |
| `KEEPER_MANIFEST_BUNDLE_MAX_MANIFEST_BYTES` | 1,048,576 | Compliance bundle manifest YAML |
| `KEEPER_MANIFEST_BUNDLE_MAX_MANIFEST_DEPTH` | 64 | Compliance bundle manifest YAML depth |
| `KEEPER_MANIFEST_CHECKPOINT_MANIFEST_MAX_BYTES` | 20,971,520 | Manifest bytes used by Commander checkpoint hashing |
| `KEEPER_MANIFEST_CHECKPOINT_MAX_BYTES` | 1,048,576 | Partial-apply `.keeper-manifest-checkpoint` reads |
| `KEEPER_MANIFEST_CHECKPOINT_MAX_DEPTH` | 32 | Partial-apply `.keeper-manifest-checkpoint` JSON depth |
| `KEEPER_MANIFEST_CLI_MAX_COMMANDER_JSON_BYTES` | 5,242,880 | `keeper-manifest export COMMANDER_JSON` |
| `KEEPER_MANIFEST_CLI_MAX_CONFIG_BYTES` | 1,048,576 | Commander config read by CLI bootstrap |
| `KEEPER_MANIFEST_CLI_MAX_JSON_DEPTH` | 64 | CLI JSON parse depth for bounded files |
| `KEEPER_MANIFEST_CLI_MAX_JWT_FILE_BYTES` | 65,536 | `keeper-manifest spiffe-verify --jwt-file` |
| `KEEPER_MANIFEST_CLI_MAX_PANIC_MANIFEST_BYTES` | 20,971,520 | `keeper-manifest panic-revoke --manifest` |
| `KEEPER_MANIFEST_CLI_MAX_REFUSAL_MANIFEST_BYTES` | 20,971,520 | `keeper-manifest refusal PATH` |
| `KEEPER_MANIFEST_CLI_MAX_YAML_DEPTH` | 64 | CLI YAML parse depth for bounded files |
| `KEEPER_MANIFEST_DISCOVER_COMMANDER_STDOUT_MAX_BYTES` | 5,242,880 | `keeper-manifest discover` Commander stdout parsing |
| `KEEPER_MANIFEST_DISCOVER_JSON_DEPTH` | 64 | `keeper-manifest discover` Commander stdout and managed-manifest parse depth |
| `KEEPER_MANIFEST_DISCOVER_MANAGED_MANIFEST_MAX_BYTES` | 20,971,520 | `keeper-manifest discover` existing manifest read |
| `KEEPER_MANIFEST_DISCOVER_MAX_INPUT_BYTES` | 5,242,880 | `keeper-manifest discover --input` Commander-shaped JSON |
| `KEEPER_MANIFEST_DISCOVER_MAX_JSON_DEPTH` | 64 | `keeper-manifest discover --input` parsed JSON |
| `KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_BYTES` | 1,048,576 | ESO bridge KSM/Commander record JSON |
| `KEEPER_MANIFEST_ESO_BRIDGE_MAX_RECORD_JSON_DEPTH` | 32 | ESO bridge record JSON depth |
| `KEEPER_MANIFEST_LOCK_MAX_BYTES` | 65,536 | File-based `.keeper-manifest-lock` reads |
| `KEEPER_MANIFEST_LOCK_MAX_DEPTH` | 16 | File-based `.keeper-manifest-lock` JSON depth |
| `KEEPER_MANIFEST_LOCK_MAX_MANIFEST_BYTES` | 20,971,520 | Manifest bytes used by file-lock hashing |
| `KEEPER_MANIFEST_MAX_ARTIFACT_DEPTH` | 64 | legacy migration importer run-dir JSON artifact depth |
| `KEEPER_MANIFEST_MAX_MANIFEST_CSV_ROWS` | 1,000,000 | legacy migration `manifest.csv` row parsing |
| `KEEPER_MANIFEST_MAX_PARSE_DEPTH` | 64 | Keeper Manifest JSON/YAML manifest structural depth |
| `KEEPER_MANIFEST_MCP_ALLOWED_RUN_DIRS` | empty deny-all | keeper-manifest-mcp-server keeper-migrate run-dir access |
| `KEEPER_MANIFEST_MCP_MAX_ARGUMENT_BYTES` | 1,048,576 in Keeper Manifest; 65,536 in keeper-manifest-mcp-server | MCP tool argument payloads |
| `KEEPER_MANIFEST_MCP_MAX_ARGUMENT_DEPTH` | 32 | MCP tool argument nesting |
| `KEEPER_MANIFEST_MCP_MAX_FRAME_BYTES` | 1,048,576 | Keeper Manifest MCP and keeper-manifest-mcp-server JSON-RPC frames |
| `KEEPER_MANIFEST_MCP_MAX_MANIFEST_DEPTH` | 64 | keeper-manifest-mcp-server manifest structural depth |
| `KEEPER_MANIFEST_MCP_MAX_MANIFEST_ITEMS` | 10,000 | keeper-manifest-mcp-server records/principals loops |
| `KEEPER_MANIFEST_MINISIGN_MAX_MINISIG_BYTES` | 16,384 | Strict signed-output `SHA256SUMS.txt.minisig` verifier read |
| `KEEPER_MANIFEST_MINISIGN_MAX_SHA256SUMS_BYTES` | 104,857,600 | Strict signed-output `SHA256SUMS.txt` verifier read |
| `KEEPER_MANIFEST_OPERATOR_COMMAND_TIMEOUT_SECONDS` | 300 | Kubernetes operator `keeper-manifest plan/apply` subprocesses |
| `KEEPER_MANIFEST_OPERATOR_MAX_JSON_DEPTH` | 64 | Kubernetes operator plan JSON stdout depth |
| `KEEPER_MANIFEST_OPERATOR_MAX_MANIFEST_BYTES` | 20,971,520 | Kubernetes operator manifest payload |
| `KEEPER_MANIFEST_OPERATOR_MAX_STDOUT_BYTES` | 5,242,880 | Kubernetes operator plan JSON stdout |
| `KEEPER_MANIFEST_PULUMI_COMMAND_TIMEOUT_SECONDS` | 300 | Pulumi provider Keeper Manifest subprocesses |
| `KEEPER_MANIFEST_PULUMI_MAX_JSON_DEPTH` | 64 | Pulumi provider Keeper Manifest JSON stdout depth |
| `KEEPER_MANIFEST_PULUMI_MAX_STDOUT_BYTES` | 5,242,880 | Pulumi provider Keeper Manifest JSON stdout |
| `KEEPER_MANIFEST_REFUSAL_MAX_MANIFEST_BYTES` | 20,971,520 | `RefusalRunner.check_manifest_path()` |
| `KEEPER_MANIFEST_REFUSAL_MAX_MANIFEST_DEPTH` | 64 | `RefusalRunner.check_manifest_path()` YAML depth |
| `KEEPER_MANIFEST_REPORT_MAX_STDOUT_BYTES` | 5,242,880 | Commander report stdout parsed by Keeper Manifest report wrappers |
| `KEEPER_MANIFEST_SCHEMA_MAX_BYTES` | 5,242,880 | Legacy sibling schema / `KEEPER_DECLARATIVE_SCHEMA` |
| `KEEPER_MANIFEST_SCHEMA_MAX_DEPTH` | 128 | Legacy sibling schema / `KEEPER_DECLARATIVE_SCHEMA` depth |
| `KEEPER_MANIFEST_SECRET_SCANNER_MAX_JSON_DEPTH` | 32 | secret-scanner webhook JSON depth |
| `KEEPER_MANIFEST_SECRET_SCANNER_MAX_WEBHOOK_BYTES` | 1,048,576 | secret-scanner webhook payload |
| `KEEPER_MANIFEST_SERVICE_MODE_FILEDATA_MAX_BYTES` | 5,242,880 | Commander Service Mode FILEDATA JSON |
| `KEEPER_MANIFEST_SERVICE_MODE_FILEDATA_MAX_DEPTH` | 64 | Commander Service Mode FILEDATA JSON depth |
| `KEEPER_MANIFEST_SIGNATURE_PUBKEY_MAX_BYTES` | 16,384 | `--signature-pubkey FILE` trust-anchor read |
| `KEEPER_MANIFEST_SYNC_UPSTREAM_GIT_TIMEOUT_SECONDS` | 30 | sync-upstream git probe subprocesses |
| `KEEPER_MANIFEST_SYNC_UPSTREAM_MAX_FILE_BYTES` | 5,242,880 | sync-upstream pyproject/baseline/README/snapshot reads |
| `KEEPER_MANIFEST_SYNC_UPSTREAM_MAX_JSON_DEPTH` | 64 | sync-upstream JSON block and snapshot parsing |
| `KEEPER_MANIFEST_TF_BRIDGE_MAX_JSON_DEPTH` | 64 | Terraform bridge query/stdout JSON depth |
| `KEEPER_MANIFEST_TF_BRIDGE_MAX_QUERY_BYTES` | 1,048,576 | Terraform external data source stdin query |
| `KEEPER_MANIFEST_TF_BRIDGE_MAX_STDOUT_BYTES` | 5,242,880 | Terraform bridge `keeper-manifest plan --json` stdout parse |
| `KEEPER_MANIFEST_TF_BRIDGE_TIMEOUT_SECONDS` | 120 | Terraform bridge `keeper-manifest plan` subprocess |
| `KEEPER_MANIFEST_WEBUI_COMMAND_JSON_MAX_BYTES` | 10,485,760 | WebUI command JSON parse |
| `KEEPER_MANIFEST_WEBUI_COMMAND_JSON_MAX_DEPTH` | 64 | WebUI command JSON parse depth |
| `KEEPER_MANIFEST_WEBUI_MANIFEST_MAX_BYTES` | 1,048,576 | WebUI `/api/manifest` reads |

## See also

- [Threat model](threat-model.md) for the DoS and untrusted-input risks behind these caps.
- [Observability](../operations/observability.md) for logs and correlation IDs around bounded operations.
- [Fuzz coverage](../quality/fuzz-coverage.md) for parser inputs covered by property tests.
