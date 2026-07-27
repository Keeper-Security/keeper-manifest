# Remediation Plan — keeper-manifest (full repo)

Generated: 2026-07-02. Source: full code review (3 deep-review passes + ruff/bandit/radon/pip-audit).
Executor: Claude Haiku (or any small model). Read the rules below before touching anything.

## Executor rules (READ FIRST)

1. Work one task at a time, in phase order. Do not batch unrelated edits in one change.
2. After each task, run its **Verify** command. If it fails, revert and mark the task BLOCKED with a note — do not improvise a different fix.
3. After each phase, run the gate: `python -m pytest tests -x -q -m "not slow and not lab"` and `ruff check keeper_manifest keeper-manifest-webui keeper-manifest-mcp-server keeper-manifest-drift-watch`.
4. Never print, log, commit, or copy any credential value you encounter. Never weaken an existing security check.
5. Tasks marked **HUMAN-ONLY** must not be attempted — flag them to the operator and skip.
6. Line numbers were correct at review time; if a file has shifted, locate the code by the quoted pattern, not the line number.
7. Fix instructions are literal. If a fix instruction doesn't match the code you find, mark BLOCKED — do not guess.

## Baseline metrics (2026-07-02)

| Metric | Value |
|---|---|
| Core package size | 523 files / 102,053 lines (keeper_manifest/) |
| Ruff, project config | 49 errors (all in demo/showcase/scripts) |
| Ruff, extended ruleset | 3,452 findings (regenerate via remediation-appendix/README.md) |
| Bandit | 150 findings: 1 Medium (B310), 149 Low (regenerate via remediation-appendix/README.md) |
| Radon cyclomatic | avg A (4.57); 79 blocks graded D/E/F; worst: `_load_plan_context` CC=289 |
| Radon MI grade C files | 22 (appendix-radon-maintainability.txt) |
| pip-audit (runtime deps) | 0 known vulnerabilities |
| yaml.load / shell=True / eval / pickle / verify=False | 0 occurrences (verified clean) |

## Current metrics (2026-07-27)

| Metric | Value |
|---|---|
| Ruff, project config | 0 errors |
| Ruff, extended ruleset | 30,403 findings (`--select ALL`; regenerate via remediation-appendix/README.md) |
| Bandit | 1,022 findings (15 Medium, 1,007 Low); 108,036 LOC scanned (regenerate via remediation-appendix/README.md) |
| Radon cyclomatic | 85 blocks graded D/E/F |
| Radon MI grade C files | 22 (appendix-radon-maintainability.txt) |

> **Note:** Ruff extended and bandit rows use a different scope than the 2026-07-02
> table above — do not read them as a trend. Radon cc/mi rows are comparable.

---

## PHASE 0 — HUMAN-ONLY (do not attempt as executor)

### H-001 · HIGH · security — Decide fate of on-disk Commander device credential
`scripts/smoke/.commander-config-testuser2.json` contains a real device token, private key, and clone code for `keepersecurity.com`. **Verified: the file is NOT tracked in git and does NOT appear in git history** — it is a local, gitignored file (0600 perms). Risk is limited to disk copies of this staging folder (backups, zips, folder shares).
**Human actions:** (1) confirm the file should live outside the repo tree (e.g. `~/.keeper/`) and move it; (2) if this staging folder has been zipped/shared anywhere, rotate that device registration; (3) confirm `.gitignore` coverage stays intact.
Status: UNVERIFIED — human-only decision; local credential file still present at `scripts/smoke/.commander-config-testuser2.json` (operator must confirm relocation/rotation).

### H-002 · LOW · security — Review lab tenant identifiers in staging tree
`scripts/smoke/profiles/lab.json` (untracked but on disk) and comments in `demo/msp-lab/scripts/with-msp-auth.sh` embed real KSM record/app UIDs and a lab admin email. UIDs are not secrets but aid targeted attacks. Decide whether to scrub before distribution (see SEC-115 for the mechanical part).
Status: OPEN — lab identifiers remain in `scripts/smoke/profiles/lab.json:4-5` (`msawczyn+lab@acme-demo.com`).

---

## PHASE 1 — CRITICAL

### SEC-001 · HIGH · security — Harden ignore rules for local credential configs
File: `scripts/smoke/.gitignore` (the credential file itself is untracked — verified; do NOT delete it, that is H-001's call)
Fix: ensure `scripts/smoke/.gitignore` contains the pattern `.commander-config-*.json`, and add the same pattern plus `*.commander-config.json` to the root `.gitignore` so no future copy can be committed from any directory.
Verify: `git check-ignore scripts/smoke/.commander-config-testuser2.json` exits 0; `git ls-files | grep -ci commander-config` outputs 0.
Status: DONE — root `.gitignore:89-90` and `scripts/smoke/.gitignore:1` ignore commander-config patterns.

### SEC-002 · CRITICAL · security — Stop injecting the WebUI bearer token into unauthenticated HTML
File: `keeper-manifest-webui/keeper_manifest_webui/routers/static.py:32-36, 45-49`
Problem: `/` and `/demo` (unauthenticated) embed `KEEPER_MANIFEST_WEBUI_TOKEN` as `window.__WEBUI_PRESEEDED_TOKEN`, so any client that can load the login page obtains the bearer token.
Fix: delete both blocks that read `os.environ.get("KEEPER_MANIFEST_WEBUI_TOKEN", ...)` and do `html.replace("</head>", snippet ...)`. Also in `keeper-manifest-webui/keeper_manifest_webui/static/app.js` (~lines 194-198) delete the consumer block reading `window.__WEBUI_PRESEEDED_TOKEN` and writing it to sessionStorage.
Verify: `grep -rn "__WEBUI_PRESEEDED_TOKEN" keeper-manifest-webui/` returns nothing; webui tests pass.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/routers/static.py:24-28` serves HTML without token injection; `static/app.js:203` uses sessionStorage only (no `__WEBUI_PRESEEDED_TOKEN`).

---

## PHASE 2 — HIGH

### SEC-003 · HIGH · security — SSRF guard + size cap on SSO metadata fetch
File: `keeper_manifest/providers/_commander_handlers/integrations.py:952-975` (`_resolve_sso_metadata_path`)
Fix: inside the `if parsed.scheme in {"http", "https"}:` branch, before building the `Request`, add module-level import `from keeper_manifest.core.url_guard import require_safe_url` and call `require_safe_url(metadata_url, context="sso metadata_url")`. Replace `data = response.read()` with `data = response.read(5 * 1024 * 1024 + 1)` followed by `if len(data) > 5 * 1024 * 1024: raise CapabilityError(reason="sso metadata exceeds 5 MiB", next_action="host smaller metadata or use a local file path")`.
Verify: `grep -n "require_safe_url" keeper_manifest/providers/_commander_handlers/integrations.py` shows the call; targeted tests pass.
Status: DONE — `keeper_manifest/providers/_commander_handlers/integrations.py:1071-1078` (`require_safe_url` + 5 MiB cap).

### SEC-004 · HIGH · security — Stop silent credential-config autodiscovery failures and test-sniffing
Files: `keeper_manifest/auth/helper.py:399-421` and `keeper_manifest/providers/_commander_mixins/transport.py:1323-1343`
Fix (both files): replace each bare `except Exception:` + `pass` in the config-probe loop with `except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:` + `logger.warning("skipping unreadable Commander config %s: %s", <path var>, exc)` (add `logger = logging.getLogger(__name__)` if absent). Gate the four-filename `~/.keeper/*.json` fallback loop behind `os.environ.get("KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY", "1") not in ("0", "false")`, log at INFO which file was selected, and remove the `"pytest" not in sys.modules` condition (set `KEEPER_MANIFEST_ALLOW_CONFIG_AUTODISCOVERY=0` in the test suite's conftest instead).
Verify: `grep -n "pytest.*sys.modules" keeper_manifest/auth/helper.py keeper_manifest/providers/_commander_mixins/transport.py` returns nothing; auth tests pass.
Status: DONE — `keeper_manifest/auth/_config_probe.py:21-51` (typed exceptions, autodiscovery gate); no `pytest`/`sys.modules` sniffing in auth/transport.

### SEC-005 · HIGH · security — Add Origin-based CSRF rejection to WebUI middleware
File: `keeper-manifest-webui/keeper_manifest_webui/server.py:585-624` (`_host_header_guard`)
Fix: before `call_next`, for `request.method not in ("GET", "HEAD", "OPTIONS")`: read `origin = request.headers.get("origin")`; if truthy, parse `urllib.parse.urlparse(origin).hostname` and return `JSONResponse({"detail": "cross-origin request refused"}, status_code=403)` unless the hostname is in `_LOOPBACK_HOSTS_BASE`, `_host_allowlist_from_env()`, or the configured CORS origins.
Verify: webui tests pass; a unit test posting with `Origin: https://evil.example` to `/api/apply` gets 403.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/server.py:671-737` (`_origin_allowed` CSRF guard).

### COR-001 · HIGH · correctness — GitOps sync dies when a plan detects changes
File: `scripts/gitops/sync.sh:67-68`
Problem: under `set -euo pipefail`, `plan` exit code 2 ("changes detected") aborts the script, making the apply branch unreachable.
Fix: replace the assignment with:
```bash
PLAN_EXIT=0
PLAN_OUTPUT=$(keeper-manifest plan "$MANIFEST" --json 2>&1) || PLAN_EXIT=$?
```
Verify: `bash -n scripts/gitops/sync.sh` passes; `grep -n "PLAN_EXIT=0" scripts/gitops/sync.sh` matches.
Status: DONE — `scripts/gitops/sync.sh:57-58` captures `PLAN_EXIT`.

### COR-002 · HIGH · correctness — MSP MCP wrapper passes slug as stray arg
File: `demo/msp-lab/scripts/with-mcp-view.sh` (slug read at line 14, `exec ... "$@"` at line 32)
Fix: insert `shift` on its own line immediately after the `if [[ -z "$MC_SLUG" ]] ... fi` block (after line 20).
Verify: `bash -n demo/msp-lab/scripts/with-mcp-view.sh`; `grep -n "^shift$" demo/msp-lab/scripts/with-mcp-view.sh` matches.
Status: DONE — `demo/msp-lab/scripts/with-mcp-view.sh:21` (`shift` after slug parse).

### COR-003 · HIGH · correctness — Flux CronJob can never run (no git, no repo volume)
File: `kubernetes/flux/keeper-manifest-sync-cronjob.yaml:26-28`
Fix: in the shell block, replace `cd /git-repo` + `git pull --ff-only` with `apt-get update -qq && apt-get install -y -qq git >/dev/null` followed by `git clone --depth 1 "$GIT_REPO_URL" /git-repo && cd /git-repo`; add env var `GIT_REPO_URL` sourced from a ConfigMap key (`configMapKeyRef: name: keeper-manifest-sync-config, key: git_repo_url`).
Verify: `python3 -c "import yaml,sys; yaml.safe_load(open('kubernetes/flux/keeper-manifest-sync-cronjob.yaml'))"` passes; `grep -n GIT_REPO_URL` matches.
Status: DONE — `kubernetes/flux/keeper-manifest-sync-cronjob.yaml:27-39` (`git clone` + `GIT_REPO_URL`).

### SEC-006 · HIGH · security — Pin the pip install in both k8s sync jobs
Files: `kubernetes/argocd/keeper-manifest-sync-hook.yaml:22`, `kubernetes/flux/keeper-manifest-sync-cronjob.yaml:25`
Problem: `pip install "git+https://...keeper-manifest.git@main"` pulls a mutable branch in a pod holding tenant-admin credentials.
Fix: in both files replace `@main` with `@v0.1.0` and append the comment `# pin to a release tag; prefer a prebuilt image in production`.
Verify: `grep -rn "@main" kubernetes/` returns nothing.
Status: DONE — pinned `@v0.1.0` in `kubernetes/flux/keeper-manifest-sync-cronjob.yaml:26` and `kubernetes/argocd/keeper-manifest-sync-hook.yaml:22`.

---

## PHASE 3 — MEDIUM

### Core package (keeper_manifest/)

### SEC-101 · MEDIUM · security — Isolate plaintext-credential temp files in private dirs (PAM import)
Files: `keeper_manifest/providers/_commander_handlers/pam_core.py:1064`, `keeper_manifest/providers/commander_library_provider.py:219`
Fix (both sites): before the `tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)` call, add `secure_dir = tempfile.mkdtemp(prefix=".km-pam-")` and pass `dir=secure_dir` to `NamedTemporaryFile`; in the corresponding `finally` block, after the existing `unlink(missing_ok=True)`, add `shutil.rmtree(secure_dir, ignore_errors=True)` (add `import shutil` if missing).
Verify: `grep -n "km-pam-" <both files>` matches; PAM tests pass.
Status: DONE — `keeper_manifest/providers/_commander_handlers/pam_core.py:1194` and `keeper_manifest/providers/commander_library_provider.py:221` use `.km-pam-` temp dirs + `shutil.rmtree`.

### SEC-102 · MEDIUM · security — Same isolation for policy-engine temp files
File: `keeper_manifest/policy/engine.py:120, 216-221`
Fix: create `work_dir = tempfile.mkdtemp(prefix=".km-policy-")`, pass `dir=work_dir` to all three `NamedTemporaryFile` calls, and in each `finally` add `shutil.rmtree(work_dir, ignore_errors=True)` after the existing unlinks (add `import shutil`).
Verify: policy tests pass; `grep -n "km-policy-" keeper_manifest/policy/engine.py` matches.
Status: DONE — `keeper_manifest/policy/engine.py:120,219` uses `.km-policy-` work dirs + cleanup.

### SEC-103 · MEDIUM · security — Refuse cleartext api-key transport to remote service hosts
File: `keeper_manifest/providers/service_client.py:33-68` (`_validate_base_url`)
Fix: after the `require_safe_url` call add `parsed = urllib.parse.urlparse(base_url)` and `if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1", "::1"): raise CapabilityError(reason="http:// service-mode URLs are only allowed for localhost; use https:// for remote hosts", next_action="switch KEEPER_SERVICE_URL to https:// or run the service locally")` (add `import urllib.parse`).
Verify: service-client tests pass.
Status: DONE — `keeper_manifest/providers/service_client.py:47-49` refuses remote `http://` service URLs.

### SEC-104 · MEDIUM · security — Close DNS-rebinding gap in the SSRF guard
File: `keeper_manifest/core/url_guard.py:52-69` (`require_safe_url`)
Fix: after the existing literal `is_imds_host(host)` check, if `host` is not an IP literal, do `try: infos = socket.getaddrinfo(host, None)` / `except OSError: infos = []`, then `for info in infos:` raise `ValueError(f"{context} host {host!r} resolves to a link-local/IMDS address (SSRF guard)")` when `is_imds_host(str(info[4][0]))` (add `import socket`).
Verify: url_guard tests pass; add one test resolving a mocked hostname to 169.254.169.254 expecting ValueError.
Status: DONE — `keeper_manifest/core/url_guard.py:109` resolves hostnames via `socket.getaddrinfo` IMDS guard.

### SEC-105 · MEDIUM · security — Refuse group/world-writable login-helper files
File: `keeper_manifest/auth/helper.py:665-694` (`load_helper_from_path`)
Fix: before `spec_from_file_location`, add `stat_result = candidate.stat()` and `if stat_result.st_mode & 0o022: raise CapabilityError(reason=f"login helper {candidate} is group/world-writable; refusing to execute", next_action="chmod go-w the helper file")`.
Verify: auth tests pass.
Status: DONE — `keeper_manifest/auth/helper.py:657-659` refuses group/world-writable login helpers.

### SEC-106 · MEDIUM · security — Harden resolved-credential temp manifest cleanup
File: `keeper_manifest/cli/_credentials.py:84-127`
Fix: apply the SEC-101 pattern: write the resolved manifest into a fresh `tempfile.mkdtemp(prefix=".km-resolved-")` (pass `dir=`), and register `shutil.rmtree(<dir>, ignore_errors=True)` with both `atexit` and the click `ctx.call_on_close` hook instead of only the file unlink.
Verify: CLI credential tests pass.
Status: DONE — `keeper_manifest/cli/_credentials.py:105-131` uses `.km-resolved-` dir + `shutil.rmtree` hooks.

### Scripts / demo / infra

### SEC-107 · MEDIUM · security — Argument-inject-proof the ticket-gate call
File: `scripts/gitops/sync.sh:45-49`
Fix: replace the interpolated `python3 -c '...'` with argv passing: `python3 -c "import sys; from keeper_manifest.integrations.ticket_gate import check_ticket; check_ticket(sys.argv[1], sys.argv[2], sys.argv[3]); print('  gate: PASS')" "$TICKET_GATE" "$TICKET_SYSTEM" "$TICKET_STATUS"`.
Verify: `bash -n scripts/gitops/sync.sh`.
Status: DONE — `scripts/gitops/sync.sh:38` argv-passes ticket-gate values to inline Python.

### COR-101 · MEDIUM · correctness — Null-delimited manifest loop
File: `scripts/gitops/sync.sh:34-35, 55`
Fix: replace `MANIFESTS=$(find ...)` + `for MANIFEST in $MANIFESTS` with `find "$MANIFEST_DIR" \( -name '*.yaml' -o -name '*.yml' -o -name '*.json' \) -print0 | sort -z | while IFS= read -r -d '' MANIFEST; do ... done`; replace the `-z` emptiness check with a processed-file counter.
Verify: `bash -n scripts/gitops/sync.sh`.
Status: DONE — `scripts/gitops/sync.sh:44-84` null-delimited `find … -print0` manifest loop.

### SEC-108 · MEDIUM · security — Verify SSH host keys in rocky scripts
Files: `scripts/rocky/rocky_gw_health.sh:36`, `scripts/rocky/deploy-selfheal.sh:18-19` (3 occurrences)
Fix: replace every `-o StrictHostKeyChecking=no` with `-o StrictHostKeyChecking=accept-new`.
Verify: `grep -rn "StrictHostKeyChecking=no" scripts/` returns nothing.
Status: DONE — `scripts/rocky/rocky_gw_health.sh:37` and `scripts/rocky/deploy-selfheal.sh:18-19` use `StrictHostKeyChecking=accept-new`.

### COR-102 · MEDIUM · correctness — Fail fast on placeholder DNS in self-heal script
File: `scripts/rocky/keeper-gw-selfheal.sh:11`
Fix: after line 11 add:
```bash
if [[ "$VPC_DNS" == "REPLACE_WITH_VPC_DNS" ]]; then
  echo "ERROR: set KEEPER_GW_DOCKER_DNS_PRIMARY before running" >&2; exit 78
fi
```
Verify: `bash -n scripts/rocky/keeper-gw-selfheal.sh`.
Status: DONE — `scripts/rocky/keeper-gw-selfheal.sh:13-15` fails on placeholder VPC DNS.

### SEC-109 · MEDIUM · security — argv-pass values into inline Python (rocky scripts)
Files: `scripts/rocky/keeper-gw-selfheal.sh:29-34`, `scripts/rocky/rocky_gw_health.sh:69-76`
Fix: pass `$DAEMON_JSON`/`$VPC_DNS` via `sys.argv` instead of string interpolation, e.g. `python3 -c "import json,sys; d=json.load(open(sys.argv[1])); dns=d.get('dns',[]); sys.exit(0 if sys.argv[2] in dns and '1.1.1.1' in dns else 1)" "$DAEMON_JSON" "$VPC_DNS"`; in rocky_gw_health.sh pass `$VPC_DNS` as `sys.argv[1]` (JSON already arrives on stdin).
Verify: `bash -n` both files; no shell variable appears inside a `python3 -c` quoted source string (`grep -n 'python3 -c' <files>` and inspect).
Status: DONE — argv-passed inline Python in `scripts/rocky/keeper-gw-selfheal.sh:34` and `scripts/rocky/rocky_gw_health.sh:70`.

### COR-103 · MEDIUM · correctness — apply-all.sh must not mask failures
File: `demo/showcase/apply-all.sh`
Fix: (a) append `|| true` to the three `... | grep -E "create|update|..."` pipelines at lines 48, 55, 97; (b) initialize `FAILURES=0` after line 18; (c) change every `CMD && echo "  APPLIED: X"` (lines 50, 57, 70, 77, 84, 91, 99, 105, 111, 117) to `if CMD; then echo "  APPLIED: X"; else echo "  FAILED: X" >&2; FAILURES=$((FAILURES+1)); fi`; (d) before line 129 add `[[ $FAILURES -eq 0 ]] || { echo "  $FAILURES apply step(s) failed" >&2; exit 1; }`.
Verify: `bash -n demo/showcase/apply-all.sh`.
Status: OPEN — `demo/showcase/apply-all.sh` uses `FAILURES` counters but lacks `FAILURES=0` init, full if/fail tracking on all apply steps, and terminal `exit 1` gate.

### SEC-110 · MEDIUM · security — Tighten demo KSM client defaults
File: `demo/showcase/scripts/generate_mcp_config.py:79-90`
Fix: change `unlock_ip=True` to `unlock_ip=False,` with comment `# set unlock_ip=True only if the workstation IP is dynamic`; keep `access_expire_in_min=None` but add comment `# consider a finite expiry for non-demo tenants`.
Verify: `python3 -m py_compile demo/showcase/scripts/generate_mcp_config.py`.
Status: DONE — `demo/showcase/scripts/generate_mcp_config.py:82` sets `unlock_ip=False`.

### SEC-111 · MEDIUM · security — securityContext + resources on both k8s sync jobs
Files: `kubernetes/argocd/keeper-manifest-sync-hook.yaml:15-24`, `kubernetes/flux/keeper-manifest-sync-cronjob.yaml:18-28`
Fix: under each container add:
```yaml
resources:
  requests: {cpu: 100m, memory: 256Mi}
  limits: {cpu: "1", memory: 512Mi}
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  allowPrivilegeEscalation: false
  capabilities: {drop: [ALL]}
```
Verify: `python3 -c "import yaml; yaml.safe_load(open('<file>'))"` for both files.
Status: DONE — `resources` + `securityContext` in `kubernetes/argocd/keeper-manifest-sync-hook.yaml:25-34` and `kubernetes/flux/keeper-manifest-sync-cronjob.yaml:30-38`.

### SEC-112 · MEDIUM · security — TLS for the ESO webhook provider
File: `kubernetes/eso/cluster-secret-store.yaml:8`
Fix: change the URL scheme from `http://` to `https://` and add comment `# serve the eso-bridge behind TLS (e.g. cert-manager issued cert); do not use plain http for secret payloads`.
Verify: `grep -n "http://" kubernetes/eso/cluster-secret-store.yaml` returns nothing.
Status: DONE — `kubernetes/eso/cluster-secret-store.yaml:9` uses `https://` webhook URL.

### COR-104 · MEDIUM · correctness — CRD dryRun default must match operator intent
File: `kubernetes/operator/crd.yaml:37`
Fix: change `default: false` to `default: true` (operator code at `kubernetes/operator/operator.py:180` already defaults True).
Verify: `grep -n "default: true" kubernetes/operator/crd.yaml` matches at the dryRun property.
Status: DONE — `kubernetes/operator/crd.yaml:37` sets `dryRun` default `true`.

### COR-105 · MEDIUM · correctness — Operator must report failed applies
File: `kubernetes/operator/operator.py:152-159`
Fix: capture the apply subprocess result (`apply_result = subprocess.run([...], env=env, timeout=..., check=False, capture_output=True, text=True)`) and after it add `if apply_result.returncode not in (0, 2): return {"exit_code": apply_result.returncode, "summary": {"error": (apply_result.stderr or "")[:500]}}`.
Verify: `python3 -m py_compile kubernetes/operator/operator.py`.
Status: DONE — `kubernetes/operator/operator.py:154-165` surfaces non-zero apply subprocess failures.

### SEC-113 · MEDIUM · security — Injection-proof the Terraform local-exec
File: `terraform/modules/keeper_pam_environment/main.tf:58-63`
Fix: add `environment = { KM_MANIFEST = var.manifest_path, KM_PROVIDER = var.provider_name }` to the provisioner and change `command` to `keeper-manifest apply "$KM_MANIFEST" --provider "$KM_PROVIDER" ${var.auto_approve ? "--auto-approve" : ""} ${var.allow_delete ? "--allow-delete" : ""}`. Also add a `validation` block on `variable "provider_name"` restricting to `commander|mock`.
Verify: `terraform fmt -check terraform/modules/keeper_pam_environment/` (or visual diff if terraform unavailable).
Status: DONE — `terraform/modules/keeper_pam_environment/main.tf:69-74` env-based local-exec + provider validation blocks.

### Subprojects

### SEC-114 · MEDIUM · security — Default-closed workspace fence for MCP server paths
File: `keeper-manifest-mcp-server/keeper_manifest_mcp_server/paths.py:36-45` (`resolve_safe_manifest_path`)
Fix: when `workspace_root` is falsy, default it to `os.getcwd()` and enforce the same `relative_to` check; allow the old unfenced behavior only when `KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH=1`; document both in the module docstring.
Verify: mcp-server tests pass.
Status: DONE — `keeper-manifest-mcp-server/keeper_manifest_mcp_server/paths.py:42-58` default-closed workspace fence with `KEEPER_MANIFEST_MCP_ALLOW_ANY_PATH` escape hatch.

### COR-106 · MEDIUM · correctness — Fix WebUI CLI subcommand detection for option values
File: `keeper-manifest-webui/keeper_manifest_webui/routers/cli.py:91-97, 127-133`
Fix: define value-taking flags `{"--provider", "--folder-uid", "--target-mc", "--config"}`; while scanning `args`, skip the token following any of those flags; take the first remaining non-`-` token as the subcommand. Apply in both the `keeper-manifest` and `keeper` branches.
Verify: webui cli-router tests pass; `keeper-manifest --provider mock plan x.yaml` classifies subcommand `plan`.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/routers/cli.py:65-80` skips value flags when detecting subcommand.

### COR-107 · MEDIUM · correctness — Resolve `/api/history` manifest through the workspace fence
File: `keeper-manifest-webui/keeper_manifest_webui/routers/metadata.py:120-125`
Fix: replace `if manifest: args += ["--manifest", manifest]` with `if manifest: args += ["--manifest", str(srv._resolve_manifest(manifest))]`; change the `days` parameter to `days: int = Query(default=30, ge=1, le=3650)`.
Verify: webui tests pass.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/routers/metadata.py:126-130` fences manifest + bounds `days`.

### COR-108 · MEDIUM · correctness — Anchor run history to the workspace, not CWD
File: `keeper-manifest-webui/keeper_manifest_webui/stream.py:201, 615, 648`
Fix: add a module helper `_history_dir()` that derives from `keeper_manifest_webui.server._resolve_workspace()` (fallback `os.getcwd()`), returning `<workspace>/.keeper-manifest-webui/history`; use it in `_save_run_history`, `webui_history`, and `webui_history_detail` in place of the literal `Path(".keeper-manifest-webui/history")`.
Verify: `grep -n '".keeper-manifest-webui/history"' keeper-manifest-webui/keeper_manifest_webui/stream.py` returns nothing; tests pass.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/stream.py:192-207` `_history_dir()` anchors history under workspace.

### COR-109 · MEDIUM · correctness — Eliminate SSE double-delivery race
File: `keeper-manifest-webui/keeper_manifest_webui/stream.py:414-422, 582-583`
Fix: remove the `run.queues.append(client_queue)` at line 583 (inside the `stream` endpoint); in `_stream_events`, register the queue **before** the replay loop, snapshot `n = len(run.lines)` at registration, and replay only `run.lines[:n]`.
Verify: webui stream tests pass.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/stream.py:423-429` registers queue before replay snapshot; stream endpoint no longer double-appends (`589-591`).

### COR-110 · MEDIUM · correctness — Lock and bound the WebUI plan cache
File: `keeper-manifest-webui/keeper_manifest_webui/server.py:394-431`
Fix: add `_plan_cache_lock = Lock()` beside the dict; wrap `_cache_get`/`_cache_put` bodies in `with _plan_cache_lock:`; in `_cache_put`, evict entries older than `_PLAN_TTL_SECONDS` and, if `len(_plan_cache) > 128`, pop the oldest.
Verify: webui tests pass.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/server.py:496-526` plan cache lock + TTL/eviction.

### COR-111 · MEDIUM · correctness — Stop per-request os.environ mutation in assistant
File: `keeper-manifest-webui/keeper_manifest_webui/routers/assistant.py:642, 727`
Fix: delete line 727; delete the env write at line 642; in `register_assistant_routes` add `os.environ.setdefault("KEEPER_MANIFEST_WORKSPACE_ROOT", str(_workspace_root()))` once.
Verify: `grep -n 'os.environ\[' keeper-manifest-webui/keeper_manifest_webui/routers/assistant.py` shows no assignment; tests pass.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/routers/assistant.py:735` one-time `setdefault` for workspace root; no per-request `os.environ[…]` writes.

### SEC-116 · MEDIUM · security — Add Content-Security-Policy header
File: `keeper-manifest-webui/keeper_manifest_webui/server.py:620-623`
Fix (only after SEC-002 is done): after the existing header lines add `response.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")`.
Verify: webui tests pass; header present on `/`.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/server.py:764-766` sets `Content-Security-Policy` header.

### SEC-117 · MEDIUM · security — HTTPS-only Slack webhook in drift-watch
File: `keeper-manifest-drift-watch/keeper_manifest_drift_watch/drift_watch.py:132-142, 175`
Fix: change `_ALLOWED_HTTP_SCHEMES` to `frozenset({"https"})`; in `_require_http_url` allow `http` only when the parsed hostname is in `{"localhost", "127.0.0.1", "::1"}`; update the adjacent `nosec B310` comment to match.
Verify: drift-watch tests pass.
Status: DONE — `keeper-manifest-drift-watch/keeper_manifest_drift_watch/drift_watch.py:177` HTTPS-only webhook schemes (localhost http exception).

### COR-112 · MEDIUM · correctness — Restore base branch after drift PR push
File: `keeper-manifest-drift-watch/keeper_manifest_drift_watch/drift_watch.py:247-274` (`_create_and_push_branch`, caller at ~293)
Fix: add parameter `base_branch: str`; after a successful push — and in a cleanup path when any step after the checkout fails — run `subprocess.run(["git", "checkout", base_branch], ...)`. Caller passes `config.pr_base_branch`.
Verify: drift-watch tests pass.
Status: DONE — `keeper-manifest-drift-watch/keeper_manifest_drift_watch/drift_watch.py:336-388` restores `base_branch` after drift PR push.

### MNT-101 · MEDIUM · maintainability — De-duplicate the MCP provider gate
Files: `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_plan.py:19-22, 105-130` and `tools/km_apply_dry.py:19-22, 84-109`
Fix: create `keeper_manifest_mcp_server/providers_gate.py` holding `_SAFE_PROVIDERS`, `_LIVE_PROVIDERS`, `_normalize_provider`, `_allowed_providers`, `_provider_error`, `_resolve_manifest_path` (parameterize extras via `**extra`); import from both tool modules and delete the local copies. Also add `_TIMEOUT = positive_int_env("KEEPER_MANIFEST_MCP_SUBPROCESS_TIMEOUT_SECONDS", 60)` here and use it in the three `subprocess.run` calls in `km_validate.py`, `km_plan.py`, `km_apply_dry.py`.
Verify: mcp-server tests pass; `grep -c "_LIVE_PROVIDERS" tools/km_plan.py` shows import only.
Status: DONE — shared gate in `keeper-manifest-mcp-server/keeper_manifest_mcp_server/providers_gate.py:17` imported by `tools/km_plan.py:14`.

### MNT-102 · MEDIUM · maintainability — De-duplicate WebUI workspace path resolution
Files: `keeper-manifest-webui/keeper_manifest_webui/routers/migrate.py` (8 copies), `routers/manifests.py:26-33`
Fix: add `def _resolve_workspace_dir(rel: str, *, must_exist: bool = True) -> Path:` to `server.py` implementing the resolve/`relative_to`/exists checks with the same HTTPException messages; replace each inline block with a call.
Verify: webui tests pass.
Status: DONE — `keeper-manifest-webui/keeper_manifest_webui/server.py:277` `_resolve_workspace_dir()` reused from routers (e.g. `routers/migrate.py:24`).

---

## PHASE 4 — LOW

### Core package

- **SEC-201** `keeper_manifest/auth/helper.py:432-445` — after `has_pre_auth` is computed add `if config_dict.get("password"): logger.warning("Commander config %s contains a plaintext password; prefer KEEPER_PASSWORD or a KSM record", config_path)`.
- **SEC-202** `keeper_manifest/core/spiffe_runtime.py:123-127` — call `require_safe_url(url, context="SPIRE JWKS URL")` before `requests.get`, converting `ValueError` to `SpiffeRuntimeError` (import from `keeper_manifest.core.url_guard`).
- **MNT-201** `keeper_manifest/providers/_commander_mixins/transport.py:138-140, 359-361, 439-441` — extract the thrice-duplicated `env = os.environ.copy(); if self._password: env["KEEPER_PASSWORD"] = self._password` block into `def _subprocess_env(self) -> dict[str, str]:` and call it at all three sites.
- **COR-201** `keeper_manifest/cli/apply_envelope.py:90-100` — in `materialize_context_manifest`, after `os.chmod(manifest_path, 0o600)`, add `atexit.register(shutil.rmtree, temp_dir, ignore_errors=True)` (imports: `atexit`, `shutil`).
- **COR-202** `keeper_manifest/core/checkpoint.py:83` — make the write atomic: write JSON to `self._path.with_suffix(".tmp")` then `os.replace(tmp, self._path)`.
- **COR-203** `keeper_manifest/core/lock.py:376-385` — move the `/proc/<pid>/stat` read inside `if sys.platform.startswith("linux"):` placed before the `os.name == "nt"` check.
- **MNT-202** `keeper_manifest/auth/helper.py:635` — cache the dynamic class: module-level `_auto_login_ui_class_cache: dict[type, type] = {}`; in `__init__` use `bound = _auto_login_ui_class_cache.setdefault(login_ui_base, type("_AutoLoginUiBound", (_AutoLoginUi, login_ui_base), {}))` then `self.__class__ = bound`.

### Scripts / demo / infra

- **MNT-203** `scripts/check_semver_doc_present.sh:1` — prepend `#!/usr/bin/env bash` and `set -euo pipefail`.
- **COR-204** `scripts/run_mutation_tests.sh:2` — change `set -u` to `set -uo pipefail`.
- **SEC-203** `scripts/spire/bootstrap.sh` — insert `umask 077` after line 2; add `.join_token` and `.test_jwt_svid` to `scripts/spire/.gitignore` (create if absent).
- **MNT-204** `scripts/rocky/keeper-gw-selfheal.sh` + `scripts/rocky/rocky_gw_health.sh` — add top-of-file comment `# NOTE: DNS-fix logic duplicated in <other script> — keep in sync.` to each.
- **SEC-204** `demo/showcase/migrate-demo/app.env:19` and `docker-compose.yml:62` — append `_FAKE_DEMO` to the `PAGERDUTY_ROUTING_KEY` value in both; add `# gitleaks:allow` at end of each secret-bearing line in both files.
- **SEC-115** `demo/msp-lab/scripts/with-msp-auth.sh:36` — change to `export KEEPER_MANIFEST_KSM_CREDS_RECORD_UID="${KEEPER_MANIFEST_KSM_CREDS_RECORD_UID:?set to the MSP admin creds record UID}"`; delete the UID values from comments.
- **COR-205** `demo/msp-lab/scripts/parallel-mc-apply.sh:65, 256` — `DATE_TAG="${DATE_TAG:-$(date +%Y-%m-%d)}"`; change `wait -n ... || wait` to `wait -n || true`.
- **MNT-205** `demo/showcase/scripts/demo-boot.sh:11-26` — wrap the personal-tooling lines (11-15, 24-26) in `if [[ "${KM_DEMO_PERSONAL_TOOLING:-0}" == "1" ]]; then ... fi`.
- **SEC-205** `terraform/examples/acme-lab/main.tf:6-7` — set `keeper_manifest_command = "plan"`, `auto_approve = false`, comment `# switch to "apply" + auto_approve only in CI with a reviewed plan`.
- **MNT-206** `terraform/modules/keeper_pam_environment/main.tf:6-10` — add `validation { condition = contains(["validate", "plan", "apply"], var.keeper_manifest_command) error_message = "keeper_manifest_command must be validate, plan, or apply." }`.
- **MNT-207** `terraform/README.md` — append a "State handling" section: outputs include plan summaries (resource names); store state in an encrypted remote backend (S3 + SSE-KMS, `encrypt = true`); credentials never enter state (env-only).
- **SEC-206** `deploy/Dockerfile` — after the install steps add `RUN useradd -r -u 10001 keeper` and `USER 10001`.
- **MNT-208** `.km_gates.sh` — add `set -euo pipefail` after line 1; replace the hardcoded user path with `export PATH="${KM_GATES_PYBIN:-$HOME/Library/Python/3.14/bin}:/usr/local/bin:/usr/bin:/bin:$PATH"`.
- **COR-206** `install-in-container.sh` — after line 2 add `[[ -f /tmp/sdk/pyproject.toml ]] || { echo "expected repo mounted at /tmp/sdk" >&2; exit 66; }`.

### keeper-manifest-webui

- **MNT-209** `server.py:107-119` — delete the `_PUBLIC_IMPORT_COMPAT` tuple; add re-exported names to an explicit `__all__` (or `# noqa: F401` per import).
- **COR-207** `server.py:186-191` — replace `except ValueError: pass` in `_timeout_for` with `logging.getLogger(__name__).warning("ignoring invalid timeout override %r for %s", override, kind)`.
- **MNT-210** `server.py:200-218` — in the rate limiter, after pruning inside the lock, `if not _rate_store[client_ip]: del _rate_store[client_ip]`.
- **MNT-211** `stream.py:585-591` — delete the `inspect.signature(_stream_events)` branching; call `_stream_events(run, request, client_queue)` directly; remove `import inspect`.
- **MNT-212** `stream.py:124, 131` — remove the legacy `_Run.queue` field and `__post_init__`; make `client_queue` required in `_stream_events`.
- **COR-208** `stream.py:209-210, 259-263, 632-633` — add module logger; replace each `except Exception: pass` with `logger.debug("history maintenance failed", exc_info=True)`.
- **SEC-207** `stream.py:553-577` — document the query-param stream token trade-off in the route docstring; set `run.stream_token = ""` when `run.finished` becomes True in `_pump_process`.
- **MNT-213** `routers/cli.py:63-88` — delete the substring `blocked_keywords` loop; keep the exact `"run" == subcommand` check plus the subcommand allowlists; add comment `# the executable + subcommand allowlist is the security boundary`.
- **SEC-208** `routers/metadata.py:17-26` — when `KEEPER_MANIFEST_WEBUI_TOKEN` is set and the request lacks a valid bearer (reuse `srv._has_valid_bearer`), return only `{"ok": True, "auth_required": True, "version": app.version}` from `/api/health`.
- **SEC-209** `routers/assistant.py:604-624` — filter LLM tool kwargs: `allowed = set(spec.parameters.get("properties", {}).keys()) | {"manifest_path", "provider"}`; `call_args = {k: v for k, v in call_args.items() if k in allowed}` before `spec.func(**call_args)`.
- **SEC-210** `routers/assistant.py:749-756` — log with `logger.exception("assistant chat failed")`; return fixed string `"Assistant request failed: internal error"` instead of `str(exc)`.
- **MNT-214** `server.py:574` — replace hardcoded `"0.2.2"` with `importlib.metadata.version("keeper-manifest-webui")` in try/except `PackageNotFoundError` → `"0.0.0-dev"`.
- **MNT-215** `routers/static.py:25-50` — extract `def _render_index(demo_mode: bool) -> HTMLResponse:`; both routes call it (do after SEC-002).
- **MNT-216** `routers/assistant.py:145-148` — keep the sibling-checkout `sys.path` injection only behind a clearly named dev fallback (e.g. `KEEPER_MANIFEST_DEV_MONOREPO=1`); declare `keeper-manifest-mcp-server` as an optional extra in `keeper-manifest-webui/pyproject.toml`.

### keeper-manifest-mcp-server

- **COR-209** `tools/km_describe_family.py:11, 39-48` — guard example scan with `if examples_dir.is_dir():`; cap reads `yaml_file.read_text(encoding="utf-8")[:65536]`; comment that `example_path` is best-effort and empty when installed as a wheel.
- **MNT-217** `tools/refusal_explain.py:83-89` — delete unused `_primitive()`.
- **MNT-218** `server.py:111` — wrap `app = create_server()` in a memoized `def get_app()`; keep `app = get_app()` for the console script; `main()` calls `get_app().run(...)`.
- **COR-210** `tools/manifest_inspect.py:19, 49` — align limit clamps to `limit = max(1, min(limit, 500))` here and in the assistant-facing schema (`webui/routers/assistant.py:204, 222`); update docstrings.
- **COR-211** `receipt.py:30-47` — add `"plan_sha256": sha256_payload(redact(plan))` to the receipt; compute the top-level hash over `{tool, inputs, plan_sha256, timestamp}` so a verifier needs only receipt + plan.

### keeper-manifest-drift-watch

- **COR-212** `drift_watch.py:175` — use `with urllib.request.urlopen(req, timeout=10):` and move the success log inside.
- **COR-213** `drift_watch.py:369-370` — replace the `%s`-only log with `logger.exception("Unexpected error watching %s", manifest_path)`.
- **MNT-219** `drift_watch.py:34, 78` — delete the never-consumed `DriftResult.plan_json` field and its assignment; update any tests to use `plan_summary`.
- **MNT-220** `drift_watch.py:51, 217-218` — rename `servicenow_api_key` to `servicenow_basic_credentials` (keep deprecated alias property); comment "must be 'user:password' for HTTP Basic auth".
- **COR-214** `drift_watch.py:55-64, 253-266` — add `repo_dir: str | None = None` to `WatchConfig`; pass `cwd=config.repo_dir` to every `subprocess.run` in `_run_keeper_manifest_plan`, `_create_and_push_branch`, `_open_github_pr`.

---

## PHASE 5 — Maintainability refactors (core package)

Do these one function per change, running `python -m pytest tests -q -m "not slow and not lab"` after each. Behavior must be identical; extract-only, no logic edits.

### MNT-301 · `keeper_manifest/cli/plan_context.py:319` — split `_load_plan_context` (881 lines, CC=289)
Extract each contiguous schema-family block into a private `_load_<family>_context(...)` returning the same tuple; `_load_plan_context` becomes a dispatcher. One family per commit.
Status: OPEN — `keeper_manifest/cli/plan_context.py:319` `_load_plan_context` remains monolithic (~1400 lines; not split per family).

### MNT-302 · `keeper_manifest/providers/_commander_handlers/ksm.py:717` — split `apply_ksm_plan` (~715 lines, CC=104) · **P1 / this cycle**
> Priority raised 2026-07-25: NSF wave + KSM App Sharing V2 will churn this file. Start extract before more NSF semantics land. Full completion may span PRs; do not block Wave-2 NSF fixtures on finishing every split.

Extract per-resource-type sections into `_apply_ksm_apps_section`, `_apply_ksm_clients_section`, `_apply_ksm_tokens_section`, `_apply_ksm_shares_section`, each taking `(plan, changes, dry_run, app_uid_by_uid_ref)` and returning `list[ApplyOutcome]`.
Status: OPEN — `keeper_manifest/providers/_commander_handlers/ksm.py:717` `apply_ksm_plan` still ~2264 lines without per-section extractors.

### MNT-303 · `keeper_manifest/providers/_commander_handlers/pam_core.py:937-1535` — split `apply_plan` (CC=119)
Extract lines ~1045-1299 (the `if pam_creates_updates:` body) into `_apply_pam_import_or_extend(self, plan, pam_creates_updates, dry_run, checkpoint) -> list[ApplyOutcome]`; within it extract the reference-existing branch (~1078-1228) into `_build_import_command_and_payload(...) -> tuple[list[str], dict, dict | None, bool]`.
Status: OPEN — partial extract only: `_apply_pam_import_or_extend` at `pam_core.py:1161`; `_build_import_command_and_payload` not present.

### MNT-304 · `keeper_manifest/providers/_commander_handlers/enterprise.py:285, 892` — split `apply_scim_plan` (CC=120) and `apply_enterprise_plan_inner` (CC=140)
Same extraction pattern: one private method per resource-type block. Separately audit the file's 21 `except Exception` handlers: narrow each to `(CapabilityError, OSError, KeyError, ValueError)` or add `logger.debug("swallowed: %s", exc)` where the swallow is intentional.
Status: OPEN — `enterprise.py` `apply_scim_plan` / `apply_enterprise_plan_inner` not split per task spec.

### MNT-305 · Shared credential-config probe
`keeper_manifest/auth/helper.py:386-445` vs `providers/_commander_mixins/transport.py:1305-1360` duplicate the ~40-line "probe KEEPER_CONFIG then four ~/.keeper/*.json defaults" block. Create `keeper_manifest/auth/_config_probe.py` with `def discover_commander_config() -> tuple[str, dict[str, Any]]`; replace both copies. (Do after SEC-004 so the hardening lands once.)
Status: DONE — shared `discover_commander_config()` in `keeper_manifest/auth/_config_probe.py:21` used by auth + transport.

### MNT-306 · Thread-safe pacing globals
`keeper_manifest/providers/_commander_pace.py:40-42` — add module-level `_pace_lock = threading.Lock()`; wrap every read-modify-write of `_last_api_request_monotonic` / `_last_sync_down_monotonic` in `with _pace_lock:`.
Status: DONE — `keeper_manifest/providers/_commander_pace.py:40` `_pace_lock` wraps pacing globals.

### MNT-307 · Single source of truth for sensitive-field names
`keeper_manifest/core/redact.py` (`_SECRET_TOKENS`) and `keeper_manifest/core/sealed.py` (`_SENSITIVE_VAULT_FIELD_TYPES`) are kept in sync manually. Move the shared set into one module (suggest `keeper_manifest/core/redact.py`) and import it from `sealed.py`; leave a comment at the import site.
Status: OPEN — `keeper_manifest/core/sealed.py:63` still maintains separate `_SENSITIVE_VAULT_FIELD_TYPES` (not single shared import from `redact.py`).

### MNT-308 · Remaining CC ≥ E functions (extract-only, same pattern) · **P1 for sharing_diff / vault sharing helpers**
> Priority raised 2026-07-25 for `sharing_diff` / NSF readiness; other CC≥E rows stay backlog.

From `remediation-appendix/appendix-radon-complexity.txt`, the other E/F blocks to split (one per change): `core/manifest.py:420 load_declarative_manifest_string (F/122)`, `cli/cmd_validate.py:53 validate (F/170)`, `providers/_commander_handlers/vault.py:269 apply_vault_plan (F/63)`, `keeper_drive.py:296 (F/66)`, `msp.py:292 (F/51)`, `_commander/enterprise.py:24 (F/60)`, `transport.py:251 _run_cmd (F/48)`, `cli/cmd_plan.py:192 import_ (F/47)`, `core/graph.py:58 build_graph (F/45)`, `enterprise_diff.py:34 (F/44)`, `core/normalize.py:239 (F/43)`, `cli/cmd_adopt.py:1046 (F/43)`, plus the E-graded blocks listed in the appendix. Treat CC < 30 (D grade) as optional.
Status: OPEN — high-complexity functions listed in `remediation-appendix/appendix-radon-complexity.txt` remain (e.g. `_load_plan_context` CC=289).

### MNT-309 · Finish the core/domains migration (tracking task — needs human sign-off on target layout)
`keeper_manifest/core/` holds ~90 `models_*.py`/`*_diff.py` files alongside a newer `core/domains/` hierarchy; concepts have two homes (e.g. `core/models_mcp.py` vs `core/domains/integrations/models_mcp.py`). Executor action: produce an inventory table (old path → domains path → importers count) as `remediation-appendix/domains-migration-inventory.md`; do NOT move files without human approval.
Status: OPEN — no `remediation-appendix/domains-migration-inventory.md` inventory artifact present.

---

## PHASE 6 — Lint remediation (exhaustive)

Full listings: `remediation-appendix/appendix-ruff-default.txt` (project config, 49 errors) and extended ruleset output (3,452 findings; regenerate via remediation-appendix/README.md). Work through in this order:

### LNT-001 — Clear the project-config errors (0)
1. Add to `pyproject.toml` `[tool.ruff.lint.per-file-ignores]`: `"demo/**/*.py" = ["T201"]` (demo scripts legitimately print).
2. Fix the two F401s: remove unused `import json` (`demo/showcase/scripts/generate_mcp_config.py:18`) and unused `import re` (`playwright_vault_audit.py:6`).
3. Fix the two E402s (`playwright_vault_headed.py:43`, `playwright_webui_headed.py:24`): move the import to the top of the file, or if it must follow `sys.path` setup, append `# noqa: E402`.
Verify: `ruff check .` (project config) reports 0 errors.
Status: DONE — `pyproject.toml:201-206` demo `T201` ignore; `python3 -m ruff check .` reports 0 project-config errors.

### LNT-002 — Auto-fixable extended items
Run each and commit separately:
- `ruff check --select RUF100 --fix keeper_manifest keeper-manifest-webui keeper-manifest-mcp-server keeper-manifest-drift-watch scripts demo` (212 stale `# noqa` comments)
- `ruff check --select RUF022 --fix ...same paths...` (61 unsorted `__all__`)
- `ruff check --select SIM105,SIM103,B010 --fix ...same paths...` (46 items)
Verify: full test gate passes after each.
Status: OPEN — `ruff check --select RUF100` still reports 477 stale-noqa findings.

### LNT-003 — B023: loop-variable capture in closures (73 findings — correctness risk)
`ruff check --select B023 keeper_manifest ...`. For each finding, bind the loop variable as a default argument (`lambda x, _v=v: ...` / `def cb(..., _v=v)`). Where the closure is intentionally late-binding (rare), add `# noqa: B023  # intentional late binding`. Do in batches of ≤10 with tests between batches.
Status: OPEN — `ruff check --select B023 keeper_manifest` still reports 16 loop-capture findings.

### LNT-004 — B904: `raise ... from` in exception handlers (13 findings)
Append `from exc` (or `from None` when the cause is deliberately hidden) to each flagged `raise` inside `except ... as exc:` blocks.
Status: UNVERIFIED — bulk `B904` `raise … from` pass not re-run in this audit.

### LNT-005 — PLW1510: `subprocess.run` without explicit `check` (18 findings)
Add `check=False` explicitly where the return code is inspected afterward; add `check=True` only where no code path reads `.returncode` (verify each before choosing).
Status: UNVERIFIED — bulk `PLW1510` explicit `check=` pass not re-run in this audit.

### LNT-006 — PLW0108: unnecessary lambda (183) and PERF401 list-comprehension (65)
Mechanical rewrites per ruff's suggested fix (`ruff check --select PLW0108,PERF401 --fix --unsafe-fixes` on a branch, then run the full test gate; revert any file whose tests fail and fix manually).
Status: UNVERIFIED — mechanical `PLW0108`/`PERF401` autofix sweep not re-run in this audit.

### LNT-007 — TRY004/TRY300/TRY301, SIM114, FURB167, N806/N802/N815 (≈150 combined)
Apply ruff's documented fix per rule. Skip N-rules on names that mirror external API payload fields (add `# noqa` with reason).
Status: UNVERIFIED — remaining stylistic rule batch (~150 items) not re-run in this audit.

### LNT-008 — Rules to ACCEPT (do not "fix"; record in pyproject ignore list with comment)
- `PLC0415` (613): imports inside functions are deliberate lazy-loading of heavy/optional deps here.
- `SLF001` (515): private-member access is intra-package by design (`_commander_*` internals).
- `S603/S607/S310/S108/S105/S110/S112` from the extended run: each already triaged by the security review above; the real ones became SEC-xxx tasks. Add these to the ruff ignore list rather than sprinkling noqa.
- `ARG001/ARG002` (212): mostly handler/interface signatures; fix only where the arg is plainly vestigial.
- `C901/PLR0912/PLR0915/PLR0911/PLR0913`: superseded by Phase 5 refactors.
Executor action: add one `# Extended-lint triage 2026-07-02` block to `[tool.ruff.lint]` `ignore` in `pyproject.toml` listing these codes with a one-line reason each. Do NOT enable `select = ["ALL"]`.
Status: DONE — extended-lint accept list recorded in `pyproject.toml:171-197`.

### LNT-009 — Bandit triage (149 Low findings)
Bandit output (regenerate via remediation-appendix/README.md). The single Medium (B310, urlopen) is fixed by SEC-003. The B105 "hardcoded password string" hits are field-name constants (e.g. `"password"` as a dict key) — confirm each is a field name, then add `# nosec B105  # field name, not a secret` on that line. B603/B607/B404 (subprocess) are the reviewed argv-list calls — no action. B110/B112 (try/except/pass) — fix any that overlap COR/SEC tasks above; annotate the rest with `# nosec` + reason.
Status: UNVERIFIED — bandit appendix nosec triage not re-verified file-by-file in this audit (regenerate via remediation-appendix/README.md).

---

## PHASE 7 — Verification gate (run after all phases, and once per phase)

```bash
# 1. Lint clean under project config
ruff check .
# 2. Unit + integration tests (fast set)
python -m pytest tests -q -m "not slow and not lab"
# 3. Security scan — expect 0 Medium/High
bandit -c pyproject.toml -r keeper_manifest keeper-manifest-webui keeper-manifest-mcp-server keeper-manifest-drift-watch -q
# 4. Types
python -m mypy keeper_manifest
# 5. No secrets newly tracked
git ls-files | grep -iE 'commander-config|\.pem$|\.key$' ; test $? -eq 1
# 6. Shell syntax
find scripts demo deploy -name '*.sh' -exec bash -n {} \;
# 7. Complexity regression check — no F-graded blocks remain in refactored files
python -m radon cc keeper_manifest -n F
```

Success criteria: all seven commands pass; every SEC/COR task done or explicitly BLOCKED with a note; Phase 0 items acknowledged by a human.

---

## Summary of counts

| Phase | Tasks | Severity |
|---|---|---|
| 0 (human) | 2 | 1 high, 1 low |
| 1 | 2 | 1 critical (SEC-002), 1 high (SEC-001) |
| 2 | 7 | high |
| 3 | 28 | medium |
| 4 | 38 | low |
| 5 | 9 refactor groups | maintainability |
| 6 | 9 lint groups (≈3,500 raw items incl. accepted) | lint |

Positive findings preserved (do not regress): zero `yaml.load`/`shell=True`/`eval`/`pickle`/`verify=False`; argv-list subprocesses throughout; deny-list redaction applied at plan/log/tool boundaries; loopback-default WebUI bind with host-header guard and constant-time token compare; pure-Python minisign verification; resource-limited JSON/YAML readers; pip-audit clean.
