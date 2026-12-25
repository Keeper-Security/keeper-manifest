"""
Policy-as-Code engine for Keeper Manifest - Cedar and OPA integration.

Private preview - not published to public mirror.
Validates Keeper Manifest manifests against OPA Rego or Cedar policies before apply.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from keeper_manifest.core.redact import (
    extract_structured_secrets,
    redact_command_output,
)

POLICY_EVAL_TIMEOUT_SECONDS = 30

PolicyDecision = Literal["allowed", "refused", "unavailable", "error"]

_BARE_TOKEN_RE = re.compile(
    r"\b(?:(?:sk|rk|pk)-[A-Za-z0-9_-]{16,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b"
)


class PolicyEngine(StrEnum):
    OPA = "opa"
    CEDAR = "cedar"


@dataclass
class PolicyViolation:
    resource_uid_ref: str
    rule: str
    message: str
    severity: str = "error"  # error | warning


@dataclass(init=False)
class PolicyResult:
    passed: bool
    violations: list[PolicyViolation]
    engine: PolicyEngine | str | None
    error: str | None
    # False when no policy evaluation actually completed (missing binary, error, etc.).
    # Callers must check `decision` / `evaluated` before trusting `passed`.
    evaluated: bool
    decision: PolicyDecision
    provenance: dict[str, Any]

    def __init__(
        self,
        passed: bool | None = None,
        violations: list[PolicyViolation] | None = None,
        engine: PolicyEngine | str | None = None,
        error: str | None = None,
        evaluated: bool | None = None,
        decision: PolicyDecision | None = None,
        provenance: dict[str, Any] | None = None,
    ) -> None:
        resolved_violations = list(violations) if violations is not None else []
        if decision is None:
            if evaluated is False:
                resolved_decision: PolicyDecision = "error"
            elif passed is True and not resolved_violations and error is None:
                resolved_decision = "allowed"
            elif error is not None and not resolved_violations:
                resolved_decision = "error"
            else:
                resolved_decision = "refused"
        else:
            resolved_decision = decision

        if evaluated is None:
            resolved_evaluated = resolved_decision in ("allowed", "refused")
        else:
            resolved_evaluated = bool(evaluated)

        self.violations = resolved_violations
        self.engine = engine
        self.error = error
        self.decision = resolved_decision
        self.evaluated = resolved_evaluated
        self.passed = resolved_decision == "allowed" and resolved_evaluated

        engine_label = (
            engine.value
            if isinstance(engine, PolicyEngine)
            else (str(engine) if engine is not None else None)
        )
        base_prov: dict[str, Any] = {
            "engine": engine_label,
            "policy_sha256": None,
            "input_sha256": None,
            "engine_version": None,
        }
        if provenance:
            base_prov.update(provenance)
            if base_prov.get("engine") is None and engine_label is not None:
                base_prov["engine"] = engine_label
        self.provenance = base_prov


def _extract_manifest_secrets(manifest_data: Any) -> set[str]:
    try:
        return extract_structured_secrets(manifest_data)
    except Exception:  # noqa: BLE001
        return set()


def _scrub_text(text: str, extra_secrets: set[str]) -> str:
    scrubbed = redact_command_output(None, text, extra_secrets=extra_secrets)
    return _BARE_TOKEN_RE.sub("<redacted>", scrubbed)


def _compute_file_sha256(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _compute_input_sha256(manifest_data: Any) -> str | None:
    try:
        canonical = json.dumps(
            manifest_data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            default=repr,
        )
    except Exception:  # noqa: BLE001
        return None
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _extract_engine_version(parsed_output: Any, extra_secrets: set[str]) -> str | None:
    if not isinstance(parsed_output, dict):
        return None
    for key in ("engine_version", "version"):
        raw = parsed_output.get(key)
        if isinstance(raw, str) and raw.strip():
            return _scrub_text(raw.strip(), extra_secrets)
    return None


def _build_provenance(
    engine: PolicyEngine | str | None,
    *,
    policy_sha256: str | None = None,
    input_sha256: str | None = None,
    engine_version: str | None = None,
) -> dict[str, Any]:
    engine_label = (
        engine.value
        if isinstance(engine, PolicyEngine)
        else (str(engine) if engine is not None else None)
    )
    return {
        "engine": engine_label,
        "policy_sha256": policy_sha256,
        "input_sha256": input_sha256,
        "engine_version": engine_version,
    }


def _manifest_to_opa_input(manifest_data: dict[str, Any]) -> dict[str, Any]:
    """Convert Keeper Manifest manifest dict to OPA input format."""
    return {"manifest": manifest_data}


_OPA_POLICY_EXTENSIONS = frozenset({".rego", ".json"})
_CEDAR_POLICY_EXTENSIONS = frozenset({".cedar"})


def _is_symlink_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction()) if callable(is_junction) else False


def _validate_regular_non_symlink(raw_path: str, *, label: str, extensions: frozenset[str]) -> Path:
    """Validate that *raw_path* is an existing regular file, not a symlink/junction, with an allowed suffix."""
    if not raw_path or not raw_path.strip():
        raise ValueError(f"{label} must be a non-empty string")
    candidate = Path(raw_path)
    if _is_symlink_or_junction(candidate):
        raise ValueError(f"{label} must not be a symlink or junction: {candidate}")
    try:
        st = os.lstat(candidate)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"{label} not found: {candidate}") from exc
    except OSError as exc:
        raise ValueError(f"{label} is inaccessible: {candidate}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} must be a regular file: {candidate}")
    resolved = candidate.resolve()
    if resolved.suffix.lower() not in extensions:
        allowed = " or ".join(sorted(extensions))
        raise ValueError(
            f"{label} must have a {allowed} extension; got {resolved.suffix!r}. "
            "Passing arbitrary file paths to policy engines is blocked (path-disclosure guard)."
        )
    return resolved


def _strip_none_for_cedar(value: Any) -> Any:
    """Recursively omit ``None`` entries because Cedar JSON entities reject ``null``."""
    if isinstance(value, dict):
        return {k: _strip_none_for_cedar(v) for k, v in value.items() if v is not None}
    if isinstance(value, list):
        return [_strip_none_for_cedar(item) for item in value if item is not None]
    return value


def _validate_opa_policy_path(policy_path: str) -> Path:
    """Reject policy_path values that would let OPA read arbitrary files.

    Gates:
    - Must be a non-empty string
    - Must not be a symlink or junction
    - Must be an existing regular file
    - Extension must be .rego or .json (OPA's own formats)

    Returning the resolved absolute Path ensures the caller always passes a
    canonical path to the subprocess and avoids TOCTOU races on the name.
    """
    return _validate_regular_non_symlink(
        policy_path,
        label="OPA policy_path",
        extensions=_OPA_POLICY_EXTENSIONS,
    )


def _validate_cedar_policy_path(policy_path: str) -> Path:
    """Reject policy_path values that would let Cedar read arbitrary files."""
    return _validate_regular_non_symlink(
        policy_path,
        label="Cedar policy_path",
        extensions=_CEDAR_POLICY_EXTENSIONS,
    )


def _validate_cedar_entities_path(entities_path: str | Path) -> Path:
    """Reject entities_path values that would let Cedar read arbitrary files."""
    return _validate_regular_non_symlink(
        str(entities_path),
        label="Cedar entities_path",
        extensions=frozenset({".json"}),
    )


def _parse_opa_output(
    stdout: str,
    extra_secrets: set[str],
) -> tuple[list[PolicyViolation], str | None]:
    output = json.loads(stdout)
    if not isinstance(output, dict) or "result" not in output:
        raise ValueError("OPA output missing 'result' list")
    results = output["result"]
    if not isinstance(results, list):
        raise ValueError("OPA output 'result' must be a list")

    violations: list[PolicyViolation] = []
    for entry in results:
        if not isinstance(entry, dict) or "expressions" not in entry:
            raise ValueError("OPA result entry missing 'expressions' list")
        expressions = entry["expressions"]
        if not isinstance(expressions, list) or not expressions:
            raise ValueError("OPA result 'expressions' must be a non-empty list")
        for expr in expressions:
            if not isinstance(expr, dict) or "value" not in expr:
                raise ValueError("OPA expression entry missing 'value'")
            val = expr["value"]
            if val is None:
                continue
            if isinstance(val, bool):
                if val:
                    violations.append(
                        PolicyViolation(
                            resource_uid_ref="manifest",
                            rule="deny",
                            message="OPA policy denied the manifest",
                        )
                    )
                continue
            if not isinstance(val, list):
                raise ValueError("OPA expression 'value' must be a list or boolean")
            for msg in val:
                violations.append(
                    PolicyViolation(
                        resource_uid_ref="manifest",
                        rule="deny",
                        message=_scrub_text(str(msg), extra_secrets),
                    )
                )

    engine_version = _extract_engine_version(output, extra_secrets)
    return violations, engine_version


_POLICY_SAFE_ENV = frozenset(
    {"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "SYSTEMROOT", "WINDIR", "PATHEXT"}
)
_OPA_BLOCKED_BUILTINS = frozenset({"http.send", "opa.runtime", "net.lookup_ip_addr"})


def _policy_child_env() -> dict[str, str]:
    """Build a minimal environment for policy engines without caller credentials."""
    return {k: v for k, v in os.environ.items() if k.upper() in _POLICY_SAFE_ENV}


def _write_opa_capabilities(work_dir: str, env: dict[str, str]) -> str:
    """Write the installed OPA capabilities profile without network or runtime builtins."""
    result = subprocess.run(
        ["opa", "capabilities", "--current"],
        capture_output=True,
        text=True,
        timeout=POLICY_EVAL_TIMEOUT_SECONDS,
        check=True,
        env=env,
        cwd=work_dir,
    )
    caps = json.loads(result.stdout)
    if not isinstance(caps, dict):
        raise ValueError("OPA capabilities output must be a JSON object")
    builtins = caps.get("builtins")
    if not isinstance(builtins, list):
        raise ValueError("OPA capabilities output missing 'builtins' list")
    filtered_builtins: list[dict[str, Any]] = []
    for entry in builtins:
        if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
            raise ValueError("OPA capabilities builtin entry must have a string 'name'")
        if entry["name"] not in _OPA_BLOCKED_BUILTINS:
            filtered_builtins.append(entry)
    caps["builtins"] = filtered_builtins
    caps["allow_net"] = []
    path = os.path.join(work_dir, "capabilities.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(caps, handle)
    return path


def _format_opa_error(
    stdout: str | None,
    stderr: str | None,
    returncode: int,
    extra_secrets: set[str],
) -> str:
    """Extract a non-empty, scrubbed OPA error message from stderr or JSON stdout."""
    raw_stderr = (stderr or "").strip()
    detail = raw_stderr
    if not detail:
        raw_stdout = (stdout or "").strip()
        if raw_stdout:
            try:
                parsed = json.loads(raw_stdout)
            except json.JSONDecodeError:
                detail = raw_stdout
            else:
                if isinstance(parsed, dict):
                    errors = parsed.get("errors")
                    if isinstance(errors, list) and errors:
                        parts: list[str] = []
                        for item in errors:
                            if isinstance(item, dict):
                                code = item.get("code")
                                message = item.get("message")
                                if (
                                    isinstance(code, str)
                                    and code.strip()
                                    and isinstance(message, str)
                                    and message.strip()
                                ):
                                    parts.append(f"{code.strip()}: {message.strip()}")
                                elif isinstance(message, str) and message.strip():
                                    parts.append(message.strip())
                                elif isinstance(code, str) and code.strip():
                                    parts.append(code.strip())
                                else:
                                    parts.append(str(item))
                            else:
                                parts.append(str(item))
                        detail = "; ".join(parts)
                    elif isinstance(parsed.get("message"), str) and parsed["message"].strip():
                        detail = parsed["message"].strip()
                    else:
                        detail = raw_stdout
                else:
                    detail = raw_stdout
    scrubbed = _scrub_text(detail, extra_secrets).strip()[:200] if detail else ""
    if not scrubbed:
        return f"exit code {returncode}"
    return scrubbed


def validate_with_opa(
    manifest_data: dict[str, Any],
    policy_path: str,
) -> PolicyResult:
    """
    Validate a Keeper Manifest manifest against an OPA Rego policy.

    Requires: `opa` binary on PATH.
    Policy must define `deny[msg]` rules.
    Returns PolicyResult with 4-state decision and SHA-256 provenance.
    """
    extra_secrets = _extract_manifest_secrets(manifest_data)
    input_sha = _compute_input_sha256(manifest_data)
    try:
        safe_policy = _validate_opa_policy_path(policy_path)
    except (ValueError, FileNotFoundError) as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=PolicyEngine.OPA,
            error=_scrub_text(f"OPA policy_path rejected: {exc}", extra_secrets),
            provenance=_build_provenance(PolicyEngine.OPA, input_sha256=input_sha),
        )

    policy_sha = _compute_file_sha256(safe_policy)
    input_data = _manifest_to_opa_input(manifest_data)
    input_file: str | None = None
    work_dir = tempfile.mkdtemp(prefix=".km-policy-")
    os.chmod(work_dir, 0o700)
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, dir=work_dir) as f:
            input_file = f.name
            json.dump(input_data, f)

        child_env = _policy_child_env()
        try:
            capabilities_file = _write_opa_capabilities(work_dir, child_env)
        except FileNotFoundError:
            raise
        except (subprocess.CalledProcessError, ValueError, KeyError, TypeError, OSError) as exc:
            return PolicyResult(
                passed=False,
                evaluated=False,
                decision="error",
                engine=PolicyEngine.OPA,
                error=f"OPA capabilities could not be restricted: {type(exc).__name__}",
                provenance=_build_provenance(
                    PolicyEngine.OPA,
                    policy_sha256=policy_sha,
                    input_sha256=input_sha,
                ),
            )
        result = subprocess.run(
            [
                "opa",
                "eval",
                "--capabilities",
                capabilities_file,
                "--data",
                str(safe_policy),
                "--input",
                input_file,
                "--format",
                "json",
                "data.keeper.pam.deny",
            ],
            capture_output=True,
            text=True,
            timeout=POLICY_EVAL_TIMEOUT_SECONDS,
            check=False,
            env=child_env,
            cwd=work_dir,
        )
        if result.returncode != 0:
            err_detail = _format_opa_error(
                result.stdout, result.stderr, result.returncode, extra_secrets
            )
            return PolicyResult(
                passed=False,
                evaluated=False,
                decision="error",
                engine=PolicyEngine.OPA,
                error=f"OPA error: {err_detail}",
                provenance=_build_provenance(
                    PolicyEngine.OPA,
                    policy_sha256=policy_sha,
                    input_sha256=input_sha,
                ),
            )
        violations, engine_version = _parse_opa_output(result.stdout, extra_secrets)
        decision: PolicyDecision = "allowed" if len(violations) == 0 else "refused"
        return PolicyResult(
            passed=decision == "allowed",
            evaluated=True,
            decision=decision,
            violations=violations,
            engine=PolicyEngine.OPA,
            provenance=_build_provenance(
                PolicyEngine.OPA,
                policy_sha256=policy_sha,
                input_sha256=input_sha,
                engine_version=engine_version,
            ),
        )
    except subprocess.TimeoutExpired:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=PolicyEngine.OPA,
            error=f"OPA evaluation timed out after {POLICY_EVAL_TIMEOUT_SECONDS}s",
            provenance=_build_provenance(
                PolicyEngine.OPA,
                policy_sha256=policy_sha,
                input_sha256=input_sha,
            ),
        )
    except FileNotFoundError as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="unavailable",
            engine=PolicyEngine.OPA,
            error=_scrub_text(str(exc), extra_secrets),
            provenance=_build_provenance(
                PolicyEngine.OPA,
                policy_sha256=policy_sha,
                input_sha256=input_sha,
                engine_version=None,
            ),
        )
    except (json.JSONDecodeError, ValueError) as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=PolicyEngine.OPA,
            error=_scrub_text(str(exc), extra_secrets),
            provenance=_build_provenance(
                PolicyEngine.OPA,
                policy_sha256=policy_sha,
                input_sha256=input_sha,
            ),
        )
    finally:
        if input_file is not None:
            Path(input_file).unlink(missing_ok=True)
        shutil.rmtree(work_dir, ignore_errors=True)


def validate_with_cedar(
    manifest_data: dict[str, Any],
    policy_path: str,
    *,
    entities_path: str | Path | None = None,
) -> PolicyResult:
    """
    Validate a Keeper Manifest manifest against a Cedar policy.

    Requires: `cedar` CLI on PATH (from AWS Cedar Rust implementation).
    Returns PolicyResult with 4-state decision and SHA-256 provenance.
    """
    extra_secrets = _extract_manifest_secrets(manifest_data)
    input_sha = _compute_input_sha256(manifest_data)
    try:
        safe_policy = _validate_cedar_policy_path(policy_path)
    except (ValueError, FileNotFoundError) as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=PolicyEngine.CEDAR,
            error=_scrub_text(f"Cedar policy_path rejected: {exc}", extra_secrets),
            provenance=_build_provenance(PolicyEngine.CEDAR, input_sha256=input_sha),
        )

    policy_sha = _compute_file_sha256(safe_policy)
    safe_entities_override: Path | None = None
    if entities_path is not None:
        try:
            safe_entities_override = _validate_cedar_entities_path(entities_path)
        except (ValueError, FileNotFoundError) as exc:
            return PolicyResult(
                passed=False,
                evaluated=False,
                decision="error",
                engine=PolicyEngine.CEDAR,
                error=_scrub_text(f"Cedar entities_path rejected: {exc}", extra_secrets),
                provenance=_build_provenance(
                    PolicyEngine.CEDAR,
                    policy_sha256=policy_sha,
                    input_sha256=input_sha,
                ),
            )

    manifest_entity = {
        "uid": {"type": "Manifest", "id": "manifest"},
        "attrs": {"document": _strip_none_for_cedar(manifest_data)},
        "parents": [],
    }
    request = {
        "principal": 'Manifest::"manifest"',
        "action": 'Action::"apply"',
        "resource": 'Manifest::"manifest"',
        "context": {},
    }

    entities_file: str | None = None
    request_file: str | None = None
    work_dir = tempfile.mkdtemp(prefix=".km-policy-")
    os.chmod(work_dir, 0o700)
    try:
        if safe_entities_override is None:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False, dir=work_dir
            ) as f:
                entities_file = f.name
                json.dump([manifest_entity], f)
            entities_arg = entities_file
        else:
            entities_arg = str(safe_entities_override)

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, dir=work_dir) as f:
            request_file = f.name
            json.dump(request, f)

        result = subprocess.run(
            [
                "cedar",
                "authorize",
                "--policies",
                str(safe_policy),
                "--entities",
                entities_arg,
                "--request-json",
                request_file,
                "--error-format",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=POLICY_EVAL_TIMEOUT_SECONDS,
            check=False,
            env=_policy_child_env(),
            cwd=work_dir,
        )
        # Cedar CLI 4.x exits 0 for ALLOW, 2 for DENY, and other non-zero codes on error.
        if result.returncode not in (0, 2):
            raw_error = (result.stderr or "").strip() or (result.stdout or "").strip()
            scrubbed_stderr = _scrub_text(raw_error, extra_secrets)[:200]
            return PolicyResult(
                passed=False,
                evaluated=False,
                decision="error",
                engine=PolicyEngine.CEDAR,
                error=f"Cedar error: {scrubbed_stderr}",
                provenance=_build_provenance(
                    PolicyEngine.CEDAR,
                    policy_sha256=policy_sha,
                    input_sha256=input_sha,
                ),
            )
        cedar_verdict, engine_version, deny_messages = _parse_cedar_output(
            result.stdout, extra_secrets
        )
        if cedar_verdict is None or (result.returncode == 2 and cedar_verdict != "DENY"):
            return PolicyResult(
                passed=False,
                evaluated=False,
                decision="error",
                engine=PolicyEngine.CEDAR,
                error="Cedar output parse failed (no valid decision found)",
                provenance=_build_provenance(
                    PolicyEngine.CEDAR,
                    policy_sha256=policy_sha,
                    input_sha256=input_sha,
                ),
            )
        prov = _build_provenance(
            PolicyEngine.CEDAR,
            policy_sha256=policy_sha,
            input_sha256=input_sha,
            engine_version=engine_version,
        )
        if cedar_verdict == "ALLOW":
            return PolicyResult(
                passed=True,
                evaluated=True,
                decision="allowed",
                engine=PolicyEngine.CEDAR,
                provenance=prov,
            )
        violations = [
            PolicyViolation(
                resource_uid_ref="manifest",
                rule="deny",
                message=msg,
            )
            for msg in (deny_messages or ["Cedar policy denied the request"])
        ]
        return PolicyResult(
            passed=False,
            evaluated=True,
            decision="refused",
            engine=PolicyEngine.CEDAR,
            violations=violations,
            provenance=prov,
        )
    except subprocess.TimeoutExpired:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=PolicyEngine.CEDAR,
            error=f"Cedar evaluation timed out after {POLICY_EVAL_TIMEOUT_SECONDS}s",
            provenance=_build_provenance(
                PolicyEngine.CEDAR,
                policy_sha256=policy_sha,
                input_sha256=input_sha,
            ),
        )
    except FileNotFoundError as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="unavailable",
            engine=PolicyEngine.CEDAR,
            error=_scrub_text(str(exc), extra_secrets),
            provenance=_build_provenance(
                PolicyEngine.CEDAR,
                policy_sha256=policy_sha,
                input_sha256=input_sha,
                engine_version=None,
            ),
        )
    except (json.JSONDecodeError, ValueError) as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=PolicyEngine.CEDAR,
            error=_scrub_text(str(exc), extra_secrets),
            provenance=_build_provenance(
                PolicyEngine.CEDAR,
                policy_sha256=policy_sha,
                input_sha256=input_sha,
            ),
        )
    finally:
        if entities_file is not None:
            Path(entities_file).unlink(missing_ok=True)
        if request_file is not None:
            Path(request_file).unlink(missing_ok=True)
        shutil.rmtree(work_dir, ignore_errors=True)


def _cedar_decision(output: str) -> Literal["ALLOW", "DENY"] | None:
    """Strictly parse a Cedar authorization decision without prose substring matching."""
    text = output.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        upper_verdict = text.upper()
        if upper_verdict == "ALLOW":
            return "ALLOW"
        if upper_verdict == "DENY":
            return "DENY"
        return None

    if not isinstance(parsed, dict):
        return None

    candidates: list[Any] = [
        parsed.get("decision"),
        parsed.get("Decision"),
    ]
    response = parsed.get("response")
    if isinstance(response, dict):
        candidates.append(response.get("decision"))
        candidates.append(response.get("Decision"))

    for raw in candidates:
        if isinstance(raw, str):
            normalized = raw.strip().upper()
            if normalized == "ALLOW":
                return "ALLOW"
            if normalized == "DENY":
                return "DENY"
            return None
    return None


def _parse_cedar_output(
    output: str,
    extra_secrets: set[str],
) -> tuple[Literal["ALLOW", "DENY"] | None, str | None, list[str]]:
    decision = _cedar_decision(output)
    if decision is None:
        return None, None, []
    engine_version: str | None = None
    deny_messages: list[str] = []
    try:
        parsed = json.loads(output.strip())
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        engine_version = _extract_engine_version(parsed, extra_secrets)
        if decision == "DENY":
            diagnostics = parsed.get("diagnostics")
            if isinstance(diagnostics, dict):
                errors = diagnostics.get("errors")
                if isinstance(errors, list):
                    for err_item in errors:
                        if err_item:
                            deny_messages.append(
                                _scrub_text(
                                    f"Cedar policy denied the request ({err_item})",
                                    extra_secrets,
                                )
                            )
    return decision, engine_version, deny_messages


def validate_policy(
    manifest_data: dict[str, Any],
    policy_path: str,
    engine: PolicyEngine | str = PolicyEngine.OPA,
    *,
    entities_path: str | Path | None = None,
) -> PolicyResult:
    """Dispatch to the appropriate policy engine."""
    normalized = engine.value if isinstance(engine, PolicyEngine) else str(engine).strip().lower()
    if normalized == PolicyEngine.OPA.value:
        return validate_with_opa(manifest_data, policy_path)
    if normalized == PolicyEngine.CEDAR.value:
        if entities_path is not None:
            return validate_with_cedar(manifest_data, policy_path, entities_path=entities_path)
        return validate_with_cedar(manifest_data, policy_path)

    extra_secrets = _extract_manifest_secrets(manifest_data)
    return PolicyResult(
        passed=False,
        evaluated=False,
        decision="error",
        engine=str(engine),
        error=_scrub_text(f"Unknown policy engine: {engine}", extra_secrets),
        provenance=_build_provenance(
            str(engine),
            input_sha256=_compute_input_sha256(manifest_data),
        ),
    )
