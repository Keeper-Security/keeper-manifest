# Security and Efficiency Review - keeper-manifest v0.1.0

Scope: `/Users/martin/Downloads/Cursor tests/keeper-manifest-staging`

Baseline lint:

- Requested command `ruff check keeper_manifest/` could not run because `ruff` is not on `PATH`.
- Fallback command `python3 -m ruff check keeper_manifest/` passed: `All checks passed!`

No production code was changed. This file is the requested review artifact.

## Security Findings

### SEC-001

- File path and line number: `keeper_manifest/core/redact.py:12`, `keeper_manifest/core/redact.py:221`, `keeper_manifest/core/redact.py:271`
- Severity: High
- Description: The core redactor only treats a dict value as secret when the key contains one of `_SECRET_TOKENS`, when the field type is known-secret, or when the string value matches a narrow pattern. `_SECRET_TOKENS` covers passwords, `secret`, `api_key`, `access_key`, `auth_key`, and several key types, but it does not cover common Keeper/Commander session and API names such as `token`, `session_token`, `device_token`, `clone_code`, `refresh_token`, `access_token`, `bearer`, `client_key`, or `client_id`. A dict like `{"session_token": "opaque-value"}` therefore passes through unless the value happens to look like a JWT, assignment, PEM, or base32 seed.
- Recommended fix: Expand `_SECRET_TOKENS` with generic token/session/device/bearer/client-key terms, then add explicit `_NON_SECRET_KEYS` entries for benign names such as `ttl_seconds` or non-secret ids. Add regression tests for `session_token`, `device_token`, `clone_code`, `refresh_token`, `access_token`, `bearer`, and new Enterprise API key fields.

### SEC-002

- File path and line number: `keeper_manifest/cli/main.py:373`, `keeper_manifest/cli/main.py:402`, `keeper_manifest/cli/main.py:412`, `keeper_manifest/cli/main.py:418`, `keeper_manifest/cli/cmd_apply.py:95`
- Severity: High
- Description: Credential refs are resolved into a named temporary manifest containing raw credential values, and that file is written beside the source manifest. The file is mode `0600`, but cleanup is only registered with `atexit`. A crash, `SIGKILL`, host shutdown, or debugger interruption can leave a hidden plaintext secret file in the repository directory.
- Recommended fix: Avoid writing resolved credentials to disk. Plumb the resolved manifest object directly into manifest loading and plan/apply. If a file is unavoidable, write it outside the repository in an OS temp directory, wrap the whole plan/apply path in `try/finally`, unlink immediately after loading, and pass the original manifest directory separately for relative-reference resolution.

### SEC-003

- File path and line number: `keeper_manifest/cli/cmd_apply.py:147`, `keeper_manifest/cli/main.py:1200`, `keeper_manifest/cli/main.py:1247`, `keeper_manifest/providers/_commander_mixins/transport.py:341`
- Severity: High
- Description: `CapabilityError` handling prints `str(exc)` and each `exc.context` value directly. The Commander subprocess adapter stores raw trailing stdout/stderr in context. Commander output can include UIDs, account emails, URLs, auth prompts, command arguments, or token-like values, and the CLI does not run these strings through the core redactor before sending them to stderr.
- Recommended fix: Add one CLI helper for rendering `CapabilityError` that applies `keeper_manifest.core.redact.redact()` and `redact_lines()` to the reason, next action, and context. Prefer storing already-redacted stdout/stderr snippets in `CapabilityError.context`. Add a test where Commander stderr contains `password=...`, `Authorization: Bearer ...`, and `device_token=...`.

### SEC-004

- File path and line number: `keeper_manifest/cli/main.py:2556`, `keeper_manifest/cli/main.py:2566`, `keeper_manifest/cli/main.py:2570`, `keeper_manifest/cli/main.py:2572`, `keeper_manifest/cli/main.py:2573`, `keeper_manifest/cli/main.py:2576`
- Severity: Medium
- Description: `_plan_to_dict()` redacts `manifest_name`, `before`, and `after`, but emits `order`, `uid_ref`, `title`, `keeper_uid`, and `reason` without redaction. JSON plan output is commonly captured by CI logs and automation. Titles and reasons are operator-controlled or provider-derived strings, so a secret-like value in a title, UID ref, Keeper UID, or reason can be exposed even when field diffs are redacted.
- Recommended fix: Apply `redact()` to every string and collection in the JSON envelope, including `order`, `uid_ref`, `title`, `keeper_uid`, and `reason`. Consider hashing or prefix-masking Keeper UIDs when `--json` is used outside verbose mode. Add regression coverage for secret-like title and reason values.

### SEC-005

- File path and line number: `keeper_manifest/cli/main.py:319`, `keeper_manifest/cli/main.py:332`, `keeper_manifest/cli/main.py:336`, `keeper_manifest/cli/main.py:369`, `keeper_manifest/cli/cmd_apply.py:81`
- Severity: Medium
- Description: Plaintext credential scanning is warning-only for non-sealed manifests, and scanner failures are swallowed with a broad `except Exception`. `apply` blocks only when the manifest is sealed and `--ack-sealed` is missing. A non-sealed manifest with plaintext passwords can proceed after a warning, and a parse/scanner bug can make the command proceed with no warning.
- Recommended fix: Return a structured scan result instead of a bool. For `apply`, fail closed when scanning fails or plaintext credential findings exist unless the operator passes an explicit flag such as `--allow-plaintext-credentials` or uses the sealed-manifest `--ack-sealed` path. Keep warning-only behavior for `validate` or `plan` if needed.

### SEC-006

- File path and line number: `keeper_manifest/auth/helper.py:233`, `keeper_manifest/auth/helper.py:259`, `keeper_manifest/providers/_commander_mixins/transport.py:1214`, `keeper_manifest/secrets/ksm.py:107`, `keeper_manifest/secrets/ksm.py:392`, `keeper_manifest/secrets/ksm.py:428`, `keeper_manifest/secrets/ksm.py:496`, `keeper_manifest/cli/cmd_misc.py:482`, `keeper_manifest/cli/cmd_misc.py:532`
- Severity: Low
- Description: Several user-visible errors and success payloads expose full local config paths, Keeper account emails, and KSM record UID prefixes. These are not raw credentials, but they are sensitive operational metadata and can be copied into CI logs, chat transcripts, or issue trackers.
- Recommended fix: Normalize paths to an env-var name, basename, or `<redacted-path>` by default. Hide email addresses and KSM UID prefixes unless `--verbose` is set, or pass all error payloads through a redactor that masks emails and UID-like identifiers. Keep full values available only in local debug logs with explicit opt-in.

### SEC-007

- File path and line number: `keeper_manifest/providers/_commander_mixins/msp.py:141`, `keeper_manifest/providers/_commander_mixins/msp.py:169`, `keeper_manifest/providers/_commander_mixins/msp.py:172`, `keeper_manifest/providers/_commander_mixins/msp.py:177`
- Severity: Medium
- Description: `_with_mc_context()` uses a `finally` block to switch back from a managed company to MSP context, which is the right shape. However, if `SwitchToMspCommand().execute()` fails while unwinding an exception from the managed-company function, Python raises the restore exception and masks the original failure. The code clears only `_msp_mod.current_mc_id`; other Commander MSP globals and the cached Keeper params can remain inconsistent after a failed restore.
- Recommended fix: Capture the original exception, attempt restore, and on restore failure invalidate the provider's cached Keeper params plus all relevant Commander MSP globals. Raise a single redacted `CapabilityError` that says the session restore failed and the provider/process must be discarded. Add a regression test where both `fn()` and `SwitchToMspCommand.execute()` raise.

### SEC-008

- File path and line number: `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_plan.py:17`, `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_plan.py:34`, `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_plan.py:39`, `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_apply_dry.py:17`, `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_apply_dry.py:35`, `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/km_apply_dry.py:46`, `keeper-manifest-mcp-server/keeper_manifest_mcp_server/tools/refusal_explain.py:63`, `keeper-manifest-mcp-server/keeper_manifest_mcp_server/safety.py:17`
- Severity: Medium
- Description: MCP tools accept arbitrary local `manifest_path` strings and arbitrary `provider` strings, check only `Path.exists()`, and then read the file or run the CLI. The server advertises read-only behavior, but `km_plan` and `km_apply_dry` can invoke live `commander` or `service` providers in a child process. The parent-process `assert_no_apply()` does not constrain modules loaded or network calls made by that child. Tool outputs are redacted, but `manifest_path` and provider are returned raw.
- Recommended fix: Resolve paths with `Path.resolve()`, enforce an allowlisted workspace root, reject symlinks escaping that root, restrict suffixes to manifest formats, and enforce a size limit before reading. Change provider input to a strict allowlist, defaulting to `mock`; require an explicit server-side env opt-in for live providers. Omit or redact `manifest_path` in tool outputs.

### SEC-009

- File path and line number: `keeper_manifest/core/models_ai_token.py:49`, `keeper_manifest/core/models_ai_token.py:66`, `keeper_manifest/core/schemas/ai-token/ai-token.v1.schema.json:122`, `keeper_manifest/core/models_gateway_ha.py:23`, `keeper_manifest/core/models_spiffe.py:17`
- Severity: Low
- Description: UID reference validation is inconsistent across families. The PAM schema has a dedicated `uid_ref` pattern, but several newer families model UID refs as plain strings and the generated JSON schema lacks `minLength` or `pattern`. This permits blank, whitespace, control-character, or path-like refs to pass schema validation and later flow into reference resolution or Commander kwargs when these families gain fuller apply support.
- Recommended fix: Define a shared constrained UID-ref type, for example `Annotated[str, Field(min_length=1, pattern=...)]`, and use it across all Pydantic models and generated schemas. Add schema tests for blank refs, whitespace refs, and refs containing path separators or control characters.

### SEC-010

- File path and line number: `keeper_manifest/providers/_commander_mixins/transport.py:1131`, `keeper_manifest/providers/_commander_mixins/transport.py:1138`, `keeper_manifest/providers/_commander_mixins/transport.py:1139`, `keeper_manifest/providers/_commander_mixins/transport.py:1146`
- Severity: Low
- Description: `_with_keeper_session_refresh()` is bounded to a single retry, so it should not loop forever. However, if the second `operation()` raises another retryable session error, the retry path does not invalidate `_keeper_params` before re-raising. A caller that catches the error and reuses the provider can keep using a stale or expired cached session because `_get_keeper_params()` returns the non-`None` cache.
- Recommended fix: Wrap the second operation in a second `try/except`; if it raises a retryable session error, call `_invalidate_keeper_params()` before re-raising. Add a test that simulates two consecutive session-expired errors and verifies the cached params are cleared.

## Efficiency Findings

### EFF-001

- File path and line number: `keeper_manifest/core/schema.py:147`, `keeper_manifest/core/schema.py:330`, `keeper_manifest/core/schema.py:458`
- Severity: Low
- Description: `SCHEMA_RESOURCE_BY_FAMILY` is a module-level registry and `load_schema_for_family()` is cached, so schemas are not loaded from package resources on every validation. The remaining cost is that `validate_manifest()` constructs a new `jsonschema.Draft202012Validator` on every call and sorts all validation errors. That repeats validator compilation work during large test runs, batch imports, and MCP/server workflows.
- Recommended fix: Add a cached `validator_for_family(family)` helper that returns a compiled `Draft202012Validator` for the cached schema. Consider a fail-fast validation mode for hot paths, keeping full sorted errors for CLI diagnostics.

### EFF-002

- File path and line number: `keeper_manifest/providers/_commander_mixins/pam_core.py:195`, `keeper_manifest/providers/_commander_mixins/pam_core.py:208`, `keeper_manifest/providers/_commander_mixins/pam_core.py:227`, `keeper_manifest/providers/_commander_mixins/pam_core.py:529`, `keeper_manifest/providers/_commander_mixins/pam_core.py:552`
- Severity: Medium
- Description: PAM discovery performs one Commander `ls` per folder, then one Commander `get --format json` per discovered record. Rotation enrichment can add one `pam rotation info --record-uid` call per targeted PAM user. For large folders, plan time becomes dominated by Commander round trips and subprocess or in-process command overhead.
- Recommended fix: When an in-process Commander session is available, sync once and build `LiveRecord` objects from Commander caches instead of issuing one `get` per record. If cache-based discovery is not available, batch or parallelize record fetches behind a bounded worker pool and cache rotation readback by record UID for the plan/apply cycle.

### EFF-003

- File path and line number: `keeper_manifest/core/diff.py:719`, `keeper_manifest/core/diff.py:733`, `keeper_manifest/core/diff.py:743`
- Severity: Low
- Description: Vault write-only blank promotion scans every desired field for every live field. The broader diff path indexes live records by UID ref and title, but this nested helper is `O(live_fields * desired_fields)` for records with many typed or custom fields.
- Recommended fix: Precompute a dict keyed by normalized `(field_type, label)` for desired fields before normalizing live fields. Then `_maybe_promote_blank()` can do an `O(1)` lookup per live entry.

### EFF-004

- File path and line number: `keeper_manifest/core/diff.py:106`, `keeper_manifest/core/diff.py:179`, `keeper_manifest/core/diff.py:209`
- Severity: Low
- Description: `compute_diff()` serializes the same manifest with `model_dump(mode="python", exclude_none=True)` multiple times: once through `_desired_objects()`, again for rotation-script warnings, and again for reference-only PAM configuration refs. This is avoidable CPU and allocation overhead for large manifests.
- Recommended fix: Dump the manifest once at the start of `compute_diff()` and pass the resulting dict into `_desired_objects()` and the helper loops that need raw manifest data.

### EFF-005

- File path and line number: `keeper_manifest/providers/_commander_mixins/workflow_epm.py:272`, `keeper_manifest/providers/_commander_mixins/workflow_epm.py:273`, `keeper_manifest/providers/_commander_mixins/workflow_epm.py:383`, `keeper_manifest/providers/_commander_mixins/workflow_epm.py:579`, `keeper_manifest/providers/_commander_mixins/workflow_epm.py:1001`
- Severity: Low
- Description: `_run_commander_verb()` caches imported Commander command classes, and each apply method reuses a local `command_classes` dict. That part is working for each apply method. The remaining repeated work is `_ensure_keepercommander_version_for_apply()`, which runs before every command execution even after the first successful check.
- Recommended fix: Memoize the Keeper Commander version check process-wide or per provider instance. Keep the command-class cache, and consider moving it to provider scope only if repeated cross-family applies in one process become a measured bottleneck.

### EFF-006

- File path and line number: `keeper_manifest/providers/_commander_mixins/transport.py:1145`, `keeper_manifest/providers/_commander_mixins/transport.py:1146`, `keeper_manifest/providers/_commander_mixins/transport.py:1153`
- Severity: Low
- Description: `_get_keeper_params()` returns the cached params immediately when `_keeper_params` is non-`None`. That is efficient for normal use, but it depends on every session-expiry path invalidating the cache. Combined with SEC-010, a retry failure can leave a stale cached params object that is cheap to reuse but expensive to debug.
- Recommended fix: Invalidate the cache on every retryable session failure, including second-attempt failures. Optionally add a lightweight health flag or timestamp so callers can force a re-login after a provider error without constructing a new provider object.

## Reviewed OK

- YAML parsing in `keeper_manifest/core/manifest.py:1022` and `keeper_manifest/core/manifest.py:1037` uses `yaml.safe_load()`, not `yaml.load()`.
- Manifest parsing enforces depth/size controls in the core loader path.
- `_with_keeper_session_refresh()` is bounded to one retry; no infinite retry loop was found.
- MCP output redaction is stronger than the core redactor for token-like key names, but input/path/provider validation still needs tightening.
