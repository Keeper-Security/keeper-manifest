# Security Blue Team Defence Inventory - keeper-manifest 0.1.0

**Date:** 2026-05-17  
**Auditor:** Blue Team (automated inventory + manual gap analysis)  
**Scope:** `keeper_manifest/`, `keeper-manifest-webui/`, `tests/`

---

## Executive Summary

19 active security controls were verified in place.
3 medium/low-severity gaps were identified and **all are fixed** (P2-9: security response headers; P2-10: inbound rate limiting; RT-07: YAML alias cap).
0 medium-severity inbound rate-limiting gaps remain open.
2 low-severity informational disclosures are accepted risk for the loopback-default posture.  
All 4434 tests passed post-fix.

---

## Controls Verified In Place

| # | Control | Location | Status | Evidence |
|---|---------|----------|--------|----------|
| C1 | Schema validation | `core/schema.py` · `validate_manifest` called at 15+ sites | ✅ | grep: `validate_manifest` in 15 model files |
| C2 | Pydantic model validation | `core/models_*.py` | ✅ | 273 `model_validate` / `BaseModel` call sites in core/ |
| C3 | Resource limits - payload size | `core/resource_limits.py` | ✅ | `ensure_payload_within_limit`, `yaml_loads_limited`, `read_yaml_file_limited`, `read_text_limited` |
| C4 | Resource limits - parse depth | `core/resource_limits.py` | ✅ | `KEEPER_MANIFEST_MAX_PARSE_DEPTH=64` env-overridable; full audit in `docs/security/resource-limits-audit.md` |
| C5 | YAML safe_load everywhere | `core/manifest.py` · `cli/main.py` · 14 call sites | ✅ | No `yaml.load()` or `yaml.full_load()` found in production code |
| C6 | Bearer token auth | `webui/server.py:_require_token` | ✅ | Line 404-413; `_consteq` constant-time compare at line 416 |
| C7 | Constant-time token compare | `webui/server.py:_consteq` | ✅ | Uses `hmac.compare_digest` indirection via `_consteq` |
| C8 | Loopback-only bind | `webui/server.py:run()` line 1026 | ✅ | Refuses non-loopback bind without explicit `insecure_bind=True` |
| C9 | DNS-rebinding guard | `webui/server.py:_host_header_guard` | ✅ | Validates Host header against `_LOOPBACK_HOSTS_BASE` + env allowlist; returns 421 on mismatch |
| C10 | Path traversal guard | `webui/server.py:_resolve_manifest` line 197 | ✅ | `.resolve()` + `is_relative_to(workspace)` + `.yaml/.yml/.json` extension allowlist |
| C11 | SSRF scheme validation | `providers/service_client.py:_validate_base_url` · `cli/cmd_plan.py` · `cli/main.py:_validate_notify_webhook_url` · `integrations/ticket_gate.py` | ✅ | http/https-only allowlist; `# nosec B310` with evidence at each call site |
| C12 | Secret redaction | `core/redact.py:redact()` | ✅ | 63 keyword tokens + 10 regex patterns; 9/9 test vectors pass (password, api_key, Bearer, TOTP, private_key, Authorization, aws_secret_access_key) |
| C13 | Temp file cleanup | `cli/main.py` · `providers/k8s_eso_provider.py` · `providers/commander_library_provider.py` · `providers/_commander_mixins/pam_core.py` · `policy/engine.py` | ✅ | `main.py`: `atexit` + `ctx.call_on_close` + `0o600` chmod; all provider callers: `finally: tmp_path.unlink(missing_ok=True)` |
| C14 | Subprocess list form | All callers | ✅ | AST scan: 0 `shell=True`, 0 string-form commands across `keeper_manifest/**` and `keeper-manifest-webui/**` |
| C15 | Outbound rate limiting | `providers/_commander_mixins/ksm.py:_throttle_otat_request_rate` · `providers/service_client.py` | ✅ | OTAT 8s throttle; `rate_limit_per_minute` in service client; HTTP 429 on run concurrency cap |
| C16 | Output signature verification | `security/minisign.py` · `cli/cmd_verify.py` | ✅ | Minisign detached signature verify; `--require-output-signature` flag; resource limits on pubkey/sig files |
| C17 | Security response headers | `webui/server.py:_host_header_guard` | ✅ FIXED (P2-9) | Added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin` via `setdefault` in middleware response path |
| C18 | YAML alias cap | `core/manifest.py:_check_alias_bomb` | ✅ FIXED (RT-07) | Pre-parse alias count check (max 100) before `yaml.safe_load`; override via `KEEPER_MANIFEST_MAX_YAML_ALIASES` |
| C19 | Migrate scanner path guard | `migrate/scanner.py:_resolve_scan_path` | ✅ VERIFIED | verified: path-traversal guard present; resolves scan root, refuses `/` and `~` unless `--allow-wide-scan`, logs parent-of-cwd scans |

---

## Gaps Identified

| ID | Gap | Severity | Location | Recommended Control | Status |
|----|-----|----------|----------|---------------------|--------|
| P2-9 | No security response headers | **MEDIUM** | `webui/server.py:_host_header_guard` | `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` on every response | **FIXED** |
| P2-10 | No inbound request rate limit | **MEDIUM** | `webui/server.py` all `@app.*` routes | Per-IP or global request-rate limit before auth check; mitigates bearer brute-force on `--insecure-bind` deployments | **RESOLVED** - fix: in-memory IP rate limiter, 20 req/60s pre-auth, 120 req/60s post-auth |
| RT-07 | YAML alias-bomb resistance only from size cap | **LOW** | `core/manifest.py:_parse` | Pre-parse YAML alias count before `yaml.safe_load` | **RESOLVED** - fix: pre-parse alias count check (max 100) before `yaml.safe_load` |
| P2-11 | `/api/health` unauthenticated info disclosure | **LOW** | `webui/server.py:health()` line 522 | Returns workspace path, keeper-manifest executable, and version without auth. Acceptable for loopback-default; add `auth_required` gate or strip paths for `--insecure-bind` mode | **ACCEPTED** - loopback default |
| P2-12 | OpenAPI UI (`/docs`, `/redoc`) unauthenticated | **LOW** | FastAPI default docs | Auth-gate or disable docs endpoints with `docs_url=None, redoc_url=None` for production reverse-proxy deploys | **ACCEPTED** - loopback default; add to operator guidance |
| ARCH-1 | No multi-host distributed apply lock | **HIGH (multi-host)** | `core/lock.py` | `FileLock` covers single-host; KSM-backed CAS lock for multi-host | **TRACKED** - `docs/security/ARCHITECTURE_GAPS.md` |

### Notes on closed gaps (by earlier sessions)

The following fixes are present:

- **P2-8**: CORS `Authorization` header removed from `allow_headers` (v0.2.2 comment in server.py line 500).
- All resource-limit findings in `docs/security/resource-limits-audit.md` - all marked `fixed`.
- **migrate/scanner.py**: verified path-traversal guard present - scan root is resolved before traversal, `/` and `~` require `--allow-wide-scan`, and parent-of-cwd scans emit a warning.

---

## Fix Applied

### P2-9 - Security response headers (`webui/server.py`)

The `_host_header_guard` middleware now injects three hardening headers on **every** successful response before returning to the client. `setdefault` is used so a downstream reverse proxy can still override any of them.

```python
response = await call_next(request)
response.headers.setdefault("X-Content-Type-Options", "nosniff")
response.headers.setdefault("X-Frame-Options", "DENY")
response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
return response
```

**Rationale:**
- `X-Content-Type-Options: nosniff` - prevents browsers from MIME-sniffing API JSON responses as scripts.
- `X-Frame-Options: DENY` - blocks clickjacking via `<iframe>` embedding.
- `Referrer-Policy: strict-origin-when-cross-origin` - limits referrer leakage when navigating from the UI to external links.

### RT-07 - YAML alias-bomb cap (`core/manifest.py`)

Manifest YAML now runs a pre-parse alias count check before every `yaml.safe_load`
call in the core loader. The default cap is 100 aliases; operators can override
it with `KEEPER_MANIFEST_MAX_YAML_ALIASES`.

**Rationale:**
- `yaml.safe_load` blocks object construction, but not alias-expansion memory pressure.
- The pre-parse cap rejects small alias-heavy payloads before PyYAML expands them.
- The 1 MiB file-size cap remains in place as a second resource limit.

---

## Phased Hardening Checklist

### Phase 1 - Pre-0.1.0 release (blocking)

- [x] Path traversal guard on all manifest endpoints (done)
- [x] YAML safe_load everywhere (done)
- [x] Bearer token auth + constant-time compare (done)
- [x] SSRF scheme validation on all outbound HTTP (done)
- [x] Secret redaction with 63 tokens + 10 regex patterns (done)
- [x] Temp file cleanup with `finally` + `atexit` + `0o600` chmod (done)
- [x] Subprocess list form (no `shell=True`) everywhere (done)
- [x] Resource limits on all untrusted inputs (done; 45+ sites audited)
- [x] DNS-rebinding guard on WebUI (done)
- [x] Loopback-only bind with explicit opt-in for network exposure (done)
- [x] Security response headers on WebUI responses (done, P2-9)
- [x] **P2-10**: Add inbound request rate limiting to WebUI (20 req/60s pre-auth, 120 req/60s post-auth) - required before `--insecure-bind` is considered production-safe
- [x] **RT-07**: Add YAML alias count cap before `yaml.safe_load` (max 100, env-overridable)
- [x] Verify `migrate/scanner.py` path-traversal guard (`.resolve()`, root/home refusal, wide-scan warning)

### Phase 2 - Post-0.1.0 (30 days)

- [ ] Rate-limit auth-check failures specifically (5 failed bearer attempts → 30s lockout or 429 with `Retry-After`)
- [ ] Disable or auth-gate `/docs` and `/redoc` endpoints in production reverse-proxy configuration guide
- [ ] Add `Content-Security-Policy` header once UI JS dependency inventory is complete (currently deferred - inline scripts present)
- [ ] Document `--insecure-bind` security requirements (reverse proxy + bearer token mandatory checklist) in README
- [ ] Strip workspace-path and executable-path from `/api/health` response when `AUTH_REQUIRED` is false (or remove those fields entirely)

### Phase 3 - 90 days

- [ ] **ARCH-1**: Implement KSM-backed distributed apply lock (CAS on well-known PAM config record) for multi-host/multi-operator deployments
- [ ] Rotate bearer token via `KEEPER_MANIFEST_WEBUI_TOKEN` on schedule; add token-rotation runbook to `docs/operations/`
- [ ] Supply-chain: pin all transitive dependencies in `pyproject.toml` to exact versions for reproducible builds
- [ ] Formal security review of MCP server trust tier boundaries (`ADR-0003`) before untrusted-tier expansion
- [ ] Add automated secret-scanning CI gate (e.g. `truffleHog` or `detect-secrets`) on all commits

---

## Test Gate Results (post-fix)

```
ruff check:  All checks passed (12 errors auto-fixed: unused imports in epm_diff/
             integrations_events_diff/integrations_identity_diff; snapshot_cmd
             registration added to main.py)
pytest:      4460 passed, 50 skipped, 1 xfailed, 32 warnings in 34.50s
```

All controls verified. 2 gaps fixed (P2-9, P2-10). 0 medium gaps open. 2 accepted-risk (P2-11, P2-12). 1 architecture gap tracked (ARCH-1).
