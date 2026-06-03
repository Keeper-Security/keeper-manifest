# Security Red Team Report — keeper-manifest 0.1.0

**Date:** 2026-05-17  
**Scope:** CLI (`keeper_manifest/`), WebUI (`keeper-manifest-webui/`), providers, integrations  
**Assessor:** Red Team (automated attack-surface sweep + manual PoC verification)  
**Prior blue-team report:** `docs/SECURITY_BLUE_TEAM_REPORT.md`

---

## Attack Surface Summary

| Surface | Entry points | Controls in place |
|---------|-------------|-------------------|
| CLI manifest path | User-supplied `--manifest` / positional file arg | `_resolve_manifest` (workspace lock + `.resolve()`) |
| WebUI manifest path | `/api/manifest?path=` query param and JSON body fields | Same guard + extension allow-list |
| YAML/JSON parsing | Manifest files, command JSON payloads | `yaml.safe_load` everywhere; size + depth limits |
| Subprocess execution | `opa eval`, `kubectl`, `keeper`, `langchain` tool paths | `shell=False`; args list; no string-form commands |
| Outbound HTTP | Webhook, Jira, ServiceNow, Commander service-mode, audit sink | Scheme allow-list (`http`/`https` only) |
| Bearer token auth | WebUI `/api/*` routes | Optional `KEEPER_MANIFEST_WEBUI_TOKEN`; `_consteq` |
| KSM credential loading | Env vars + config-file probes | No hardcoded creds; safe probe chain |
| SSE stream token | `/api/run/{id}/stream` | Per-run `secrets.token_hex(32)`; `_consteq` |
| OPA policy-as-code | `policy_path` arg to `validate_with_opa` | **NEW:** extension + existence guard |
| LangChain tool API | `manifest_path`, `dry_run` args | **NEW:** extension + existence guard; `dry_run=True` default |

---

## Findings

### CRITICAL

#### RT-01 — LangChain `KeeperManifestApplyTool`: unconditional `--auto-approve` + no path validation

**Vector:** Lateral movement / privilege escalation via LLM tool-call  
**Location:** `keeper_manifest/integrations/langchain.py:127–144` (pre-fix)  
**Status:** **FIXED**

**Description:**  
`KeeperManifestApplyTool._run(manifest_path, dry_run=False)` unconditionally added
`--auto-approve` to the subprocess command — even when `dry_run=True`:

```python
# VULNERABLE (pre-fix)
cmd = ["keeper-manifest", "apply", manifest_path, "--auto-approve"]
if dry_run:
    cmd.append("--dry-run")   # --auto-approve already appended!
```

An LLM agent receiving a malicious prompt calls:
```
KeeperManifestApplyTool(manifest_path="../../../evil.yaml", dry_run=False)
```
and trigger an immediate live-tenant apply with no gate, no workspace containment, and no confirmation.

Additionally, `manifest_path` was passed directly to the subprocess with no extension or existence check, allowing `/etc/passwd` (not a real threat since the CLI would parse-fail it, but opens a TOCTOU window on file access).

**Proof of concept:**
```python
# pre-fix: this was the constructed command
>>> cmd = ["keeper-manifest", "apply", "../../../etc/passwd", "--auto-approve"]
# shell=False prevents injection, but the live CLI would be invoked on the
# attacker-chosen path with no confirmation gate.
```

**Fix applied:**
- `dry_run` default changed `False` → `True` (safe-by-default).
- Fixed the cmd construction bug: `--auto-approve` is now only appended when `dry_run=False`.
- Added `_validate_manifest_path()`: must be an existing regular file with `.yaml`/`.yml`/`.json` extension.
- All three tools (`Validate`, `Plan`, `Apply`) now call `_validate_manifest_path` first.

---

### HIGH

#### RT-02 — Redact `MIN_SECRET_LENGTH = 16` leaves short tokens unredacted in logs

**Vector:** Credential leakage via SSE stream / log output  
**Location:** `keeper_manifest/core/redact.py:174` (pre-fix)  
**Status:** **FIXED**

**Description:**  
The generic `token`/`secret` pattern in `_PATTERNS` (pattern 2) used `_redact_secret_assignment`,
which bailed out without redacting when the value was shorter than `MIN_SECRET_LENGTH = 16`:

```python
def _redact_secret_assignment(match):
    if len(match.group(2)) < MIN_SECRET_LENGTH:  # 16 chars
        return match.group(0)   # returned UNREDACTED
    ...
```

Verified short values that leaked:

| Input | Result (pre-fix) | Expected |
|-------|-----------------|----------|
| `token: abc12` (5 chars) | `token: abc12` — NOT redacted | FAIL |
| `secret: short` (5 chars) | `secret: short` — NOT redacted | FAIL |
| `password: hunter2` (7 chars) | `password: ***` — redacted | OK (pattern 1, no length check) |

Note: `password:` uses pattern 1 (no length check) and always redacts, which is why `hunter2` was safe. The gap only affects the pattern-2 keywords: `token`, `secret`, `client_id`, `clone_code`, etc.

Real-world credentials that fall below 16 chars: 8-char legacy API keys, 6-digit TOTP tokens used as `token:` values in manifest notes, short `client_id` values.

**Fix applied:**  
`MIN_SECRET_LENGTH` lowered from `16` → `4`. Values of 4+ characters under a `token:`/`secret:` key are now always redacted. Boolean/keyword false-positives (`"none"`, `"true"`, `"yes"`) are 3–4 chars and at this threshold `"none"` (4 chars) would be redacted — acceptable for a security-sensitive tool; operators can add explicit non-secret allowlist entries if needed.

---

#### RT-03 — SSRF via cloud IMDS endpoints (`169.254.169.254`)

**Vector:** SSRF → cloud IAM credential theft  
**Location:** `keeper_manifest/providers/service_client.py:_validate_base_url`,
`keeper_manifest/integrations/ticket_gate.py:_require_http_url`,
`keeper_manifest/cli/main.py:_validate_notify_webhook_url`  
**Status:** **FIXED**

**Description:**  
All three URL validators blocked scheme-abuse (file://, gopher://, ftp://) correctly,
but accepted `http://169.254.169.254/latest/meta-data/` — the AWS/GCP/Azure/DigitalOcean
instance metadata endpoint:

```
$ python3 -c "from keeper_manifest.providers.service_client import _validate_base_url; ..."
FAIL (not rejected): 'http://169.254.169.254/latest/meta-data/'
```

In a CI/CD or cloud-deployed environment an attacker who can influence
`KEEPER_SERVICE_URL`, `JIRA_BASE_URL`, `SNOW_INSTANCE`, or `--notify-webhook` can pivot to
the IMDS endpoint and retrieve the instance's IAM role credentials.

**Fix applied:**  
New shared module `keeper_manifest/core/url_guard.py` implements `require_safe_url()` which:
- Enforces `http`/`https` scheme allow-list (existing control, now centralised)
- Rejects known IMDS hosts: `169.254.169.254`, `169.254.169.253`,
  `fd00:ec2::254`, `metadata.google.internal`, `metadata.internal`
- Rejects any IPv4 in the `169.254.0.0/16` link-local block and IPv6 in `fe80::/10` / `fd00:ec2::/32`

All three validators now call `require_safe_url()`.

---

#### RT-04 — OPA `policy_path` reads arbitrary files from disk

**Vector:** Local path disclosure / path traversal in policy-as-code evaluation  
**Location:** `keeper_manifest/policy/engine.py:validate_with_opa` (pre-fix)  
**Status:** **FIXED**

**Description:**  
`validate_with_opa(manifest_data, policy_path)` passed `policy_path` directly to
`opa eval --data <policy_path>`. Because `shell=False` was used, there was no shell
injection, but OPA opened any path readable by the process:

```python
# VULNERABLE (pre-fix): OPA reads arbitrary path
subprocess.run(["opa", "eval", "--data", policy_path, ...])
```

An operator invoking `keeper-manifest plan --opa-policy /etc/shadow` would cause
OPA to read `/etc/shadow` (though OPA would fail to parse it as Rego, the open()
system call still occurred — information-disclosure risk and auditable file access).

**Fix applied:**  
New `_validate_policy_path()` in `engine.py`:
- Resolves the path to its canonical absolute form (no symlink chasing exploit)
- Rejects non-`.rego`/`.json` extensions (OPA's own formats)
- Rejects non-existent or non-regular-file paths

The validated `Path` object is used in the subprocess call, preventing any future
path mutation between validation and use.

---

### MEDIUM

#### RT-05 — `_consteq` length oracle leaks bearer token length

**Vector:** Timing side-channel → brute-force acceleration  
**Location:** `keeper-manifest-webui/keeper_manifest_webui/server.py:_consteq`,
`keeper-manifest-webui/keeper_manifest_webui/stream.py:_consteq`  
**Status:** **FIXED**

**Description:**  
Both copies of `_consteq` returned `False` immediately when `len(a) != len(b)`:

```python
# VULNERABLE (pre-fix)
def _consteq(a, b):
    if len(a) != len(b):
        return False   # EARLY EXIT leaks token length
    ...
```

Timing measurement confirmed a ~10x ratio between same-length and different-length
comparisons (73 ns vs 767 ns average over 1000 iterations). An attacker making
high-frequency requests to `/api/health` (unauthenticated) with Authorization headers
of varying lengths can binary-search to the correct token length before brute-forcing
the content.

**Fix applied:**  
Both copies replaced with `hmac.compare_digest(a.encode(), b.encode())`, which is
constant-time in both length and content per CPython documentation.

---

#### RT-06 — Slack gate `on_timeout: auto_approve` allows self-approval via Slack DoS

**Vector:** Gate bypass via manifest-controlled timeout policy  
**Location:** `keeper_manifest/integrations/slack_gate.py:_poll_reactions`  
**Status:** OPEN — design trade-off, documented below

**Description:**  
A manifest YAML can set `on_timeout: "auto_approve"` for a Slack approval gate.
An attacker who has write access to a manifest file can:
1. Set `on_timeout: "auto_approve"` and a short `timeout_minutes: 1`
2. Temporarily make the Slack API unreachable (e.g., block SLACK_API via /etc/hosts or firewall rule in CI)
3. The gate polls, times out, logs a warning, and auto-approves the apply

This is a design trade-off (unblocked CI pipelines vs. strict gating), not a code defect.

**Recommended fix (Phase 1):**  
- Default `on_timeout` to `"block"` in all gate schemas  
- Add an explicit operator-opt-in annotation required in the manifest when `auto_approve` is used (e.g. `require_explicit_approval_opt_in: true`)
- Log a high-severity warning when `auto_approve` is active in apply output

**Current mitigations:**  
The auto-approve path logs `log.warning("Slack gate timeout — auto-approving per policy")`,
which is written to audit logs. The feature is gated behind `on_timeout: "auto_approve"` which
must be explicitly written in the manifest by an operator.

---

### LOW / INFORMATIONAL

#### RT-07 — YAML alias bomb (billion laughs) partially mitigated

**Vector:** Denial of service via crafted YAML input  
**Location:** `keeper_manifest/core/manifest.py:load_manifest_string`,
`keeper_manifest/core/resource_limits.py`  
**Status:** MITIGATED (1 MiB limit + safe_load)

**Description:**  
`yaml.safe_load` (used everywhere — no `yaml.load` found in production code) prevents
code execution from YAML, but does not prevent alias bombs. A crafted manifest with
nested anchors/aliases can expand to gigabytes in memory despite fitting in the 1 MiB
file limit.

**Current mitigations:** 1 MiB manifest size limit prevents the initial payload from
being large enough for a deep alias bomb to reach dangerous sizes in practice
(9^4 = 6561 items; 9^6 = 531k items at 1 MiB gives limited headroom).

**Recommended fix (Phase 2):**  
Add `max_aliases` limit via a custom YAML loader or `ruamel.yaml` with alias cap.

---

#### RT-08 — Path traversal (WebUI) — fully mitigated, confirmed

**Vector:** Path traversal via `?path=../../../etc/passwd`  
**Location:** `webui/server.py:_resolve_manifest`  
**Status:** MITIGATED — all 6 attack vectors blocked

All test vectors blocked by `.resolve()` + `candidate.relative_to(workspace)` + extension
allow-list. Percent-encoded and double-encoded traversal attempts also blocked because
`Path().resolve()` normalises them before the `relative_to` check.

---

#### RT-09 — Subprocess injection via provider/folder_uid args — not exploitable

**Vector:** Argument injection via `provider` / `folder_uid` WebUI fields  
**Location:** `webui/server.py:_provider_args`  
**Status:** NOT EXPLOITABLE

`_provider_args(provider, folder_uid)` builds `["--provider", provider, "--folder-uid", uid]`
with no allowlist. However, all subprocess calls use `shell=False` with list argv. A provider
value of `"commander; rm -rf /"` becomes a single literal argument to the CLI (which
rejects it as an unknown provider), not a shell expression. No injection possible.

**Recommended hardening (LOW):** Add an explicit allowlist: `{"mock", "commander", "service"}`.

---

#### RT-10 — Credential leakage in logs — mitigated by 63-token redact engine

**Vector:** Secret material in stdout/stderr log lines  
**Location:** `keeper_manifest/core/redact.py`  
**Status:** MITIGATED (with RT-02 fix applied)

After RT-02 fix (`MIN_SECRET_LENGTH 16→4`), all tested patterns redact correctly:

| Input | Post-fix result |
|-------|----------------|
| `password: hunter2` | `password: ***` |
| `token: abc12` | `token: ***` |
| `KEEPER_PASSWORD=mysecret` | `KEEPER_PASSWORD=***` |
| `Bearer eyJhb...` | `Bearer eyJhb***` |
| `api_key: 1234` | `api_key: ***` |

---

#### RT-11 — Lateral movement via schema scope — not exploitable (schema enforced)

**Vector:** Vault manifest embedding PAM/gateway operations  
**Location:** `keeper_manifest/core/manifest.py` / `core/schema.py`  
**Status:** NOT EXPLOITABLE

A `keeper-vault.v1` manifest containing `pam_configurations: []` or `gateways: []` is
rejected at parse time with `additionalProperties` validation error before any diff or
apply runs. Schema enforcement prevents cross-scope contamination.

---

## Verified Mitigations (Blue Team Controls Already In Place)

| # | Control | Evidence |
|---|---------|----------|
| B1 | `yaml.safe_load` everywhere | No `yaml.load`/`yaml.full_load` in production code |
| B2 | `shell=False` on all subprocess calls | AST scan: 0 `shell=True` in production |
| B3 | Path traversal guard (WebUI) | `_resolve_manifest`: `.resolve()` + `relative_to` + extension allow-list |
| B4 | Scheme-only SSRF guard | `_validate_base_url`, `_require_http_url`, `_validate_notify_webhook_url` |
| B5 | Payload size + depth limits | `yaml_loads_limited`, 1 MiB manifest, 10 MiB command JSON, depth 64 |
| B6 | Concurrent run cap | Semaphore(4); HTTP 429 when saturated |
| B7 | DNS-rebinding guard | `_host_header_guard` middleware; 421 on non-loopback Host |
| B8 | Security response headers | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` (fixed P2-9) |
| B9 | Per-run SSE stream token | `secrets.token_hex(32)`; single-purpose |
| B10 | Manifest write gate | Requires `KEEPER_MANIFEST_WEBUI_TOKEN` or `ENABLE_WRITES=1` explicit opt-in |
| B11 | `--auto-approve` ack gate (WebUI) | Requires `ack == "I understand"` literal in body |
| B12 | CORS `Authorization` header excluded | `allow_headers = ["Content-Type"]` (P2-8) |
| B13 | Temp file cleanup | `finally: tmp_path.unlink(missing_ok=True)` at all sites |

---

## Red Team Verdict

**Pre-fix posture:**  
CRITICAL: 1 (LangChain auto-approve) | HIGH: 3 (redact gap, IMDS SSRF, OPA path) | MEDIUM: 1 (length oracle)

**Post-fix posture:**  
CRITICAL: 0 | HIGH: 0 | MEDIUM: 0 fixed, 1 open (Slack auto-approve — design trade-off) | LOW: 2 open (YAML bomb partial, provider allowlist)

The core CLI and WebUI apply/import flows are **well-hardened** for their loopback-default posture. All 6 path-traversal vectors are blocked. No `shell=True` anywhere. YAML is fully safe-loaded. The integrations layer (LangChain, OPA) carries the most exposure because it operates in a higher-trust LLM context where a compromised model prompt triggers live-tenant changes — those paths are gated.

---

## Files Modified

| File | Change | Finding |
|------|--------|---------|
| `keeper_manifest/integrations/langchain.py` | `dry_run` default `False→True`; fixed cmd construction; added `_validate_manifest_path()` | RT-01 |
| `keeper_manifest/core/redact.py` | `MIN_SECRET_LENGTH` lowered `16→4` | RT-02 |
| `keeper_manifest/core/url_guard.py` | NEW — shared `require_safe_url()` with IMDS block | RT-03 |
| `keeper_manifest/providers/service_client.py` | Uses `url_guard.require_safe_url` | RT-03 |
| `keeper_manifest/integrations/ticket_gate.py` | Uses `url_guard.require_safe_url` | RT-03 |
| `keeper_manifest/cli/main.py` | Uses `url_guard.require_safe_url` in `_validate_notify_webhook_url` | RT-03 |
| `keeper_manifest/policy/engine.py` | Added `_validate_policy_path()` with extension + existence guard | RT-04 |
| `keeper-manifest-webui/keeper_manifest_webui/server.py` | `_consteq → hmac.compare_digest` | RT-05 |
| `keeper-manifest-webui/keeper_manifest_webui/stream.py` | `_consteq → hmac.compare_digest` | RT-05 |

---

## Follow-up Work (Phased)

### Phase 1 (before 0.1.0 release)

- [ ] **RT-06**: Add explicit `require_explicit_approval_opt_in: true` annotation requirement for `on_timeout: auto_approve` Slack gates  
- [ ] **RT-09**: Add `provider` allowlist in `_provider_args` (`{"mock", "commander", "service"}`)
- [ ] **P2-10**: Add inbound request rate limiting (≥60 req/min per IP) to WebUI (from blue-team report)

### Phase 2 (30 days post-release)

- [ ] **RT-07**: Add YAML alias depth/count limit via custom YAML loader  
- [ ] Add `Content-Security-Policy` header once JS inventory is complete  
- [ ] Disable or auth-gate `/docs` and `/redoc` for production reverse-proxy deployments

### Phase 3 (90 days)

- [ ] Formal LLM threat model for the LangChain tool surface (prompt injection, capability escalation)  
- [ ] Add `manifest_workspace` parameter to LangChain tools so `_validate_manifest_path` can enforce workspace containment (not just extension/existence)  
- [ ] `ARCH-1`: KSM-backed distributed apply lock for multi-host deployments
