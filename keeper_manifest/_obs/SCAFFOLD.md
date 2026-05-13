# SCAFFOLD — `keeper_manifest/_obs/`

## Purpose

Structured-logging primitives. Provides a stderr JSON formatter, a process-wide correlation ID, a `log_event` helper, and a redaction pass that scrubs secrets out of log payloads (keys, free text, structured values).

## Files

| File | LOC | Role |
|---|---:|---|
| `__init__.py` | ~140 | All public symbols: `JSONFormatter`, `configure_json_logging`, `get_logger`, `get_correlation_id`, `set_correlation_id`, `log_event`. Also: secret-key/text patterns and `_REDACTED` sentinel. |

## Public surface

| Symbol | Notes |
|---|---|
| `configure_json_logging(level=None)` | No-op unless `KEEPER_MANIFEST_JSON_LOGS=1`; idempotent. |
| `get_logger(name=None)` | Default logger name `keeper_manifest`. |
| `get_correlation_id()` / `set_correlation_id(value=None)` | Backed by a `ContextVar`; honours `KEEPER_MANIFEST_CORRELATION_ID`. |
| `log_event(logger, event, **fields)` | Single structured event; never log raw secrets. |

## Where to land new work

| Change | Land here |
|---|---|
| New redaction pattern | `_SECRET_KEY_RE` (key-name) or `_SECRET_TEXT_PATTERNS` (free-text); add a regression in `tests/test_obs.py`. |
| New env override | document on the relevant function and update `docs/operations/observability.md`. |
| Structural logging field | extend `JSONFormatter.format` payload; keep keys lowercase snake_case. |

## Hard rules

| Rule | Status | Evidence |
|---|---|---|
| No raw secrets in JSON output | available | `_redact_text`, `_json_safe`, redaction tests. |
| Idempotent handler installation | available | `_keeper_manifest_json_handler` marker. |
| Correlation ID stable per process unless reset | available | `ContextVar` default + env fallback. |

## Sibling pointers

- Parent: [`../SCAFFOLD.md`](../SCAFFOLD.md)
- Operator doc: [`../../docs/operations/observability.md`](../../docs/operations/observability.md)
- Redaction core: [`../core/redact.py`](../core/redact.py)

## Reasoning notes

Logging is opt-in to keep the default Click output quiet. Redaction is layered: structural redaction via `core.redact` for mappings, plus regex passes for free text. Tests assert that known secret formats (Bearer tokens, GH tokens, OpenAI keys, PEM blocks) are scrubbed.
