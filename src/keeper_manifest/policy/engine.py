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
import stat
import subprocess
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

from keeper_manifest.core.boundaries import exec as km_exec
from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.path_guard import (
    is_canonical_os_root_alias,
    is_symlink_or_junction,
)
from keeper_manifest.core.redact import (
    extract_structured_secrets,
    redact_command_output,
)
from keeper_manifest.core.resource_limits import ResourceLimitError, read_bytes_limited

_POLICY_FILE_MAX_BYTES = 10 * 1024 * 1024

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
        raw = read_bytes_limited(
            path,
            max_bytes=_POLICY_FILE_MAX_BYTES,
            label=str(path),
            limit_name="POLICY_FILE_MAX_BYTES",
        )
        return hashlib.sha256(raw).hexdigest()
    except (OSError, ResourceLimitError):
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


def _reject_symlink_ancestors_absolute(candidate: Path, *, label: str) -> None:
    """Reject symlink/junction ancestors of *candidate* before calling ``.resolve()``."""
    expanded = candidate.expanduser()
    probe = expanded if expanded.is_absolute() else (Path.cwd() / expanded)
    probe = Path(os.path.normpath(probe)) if ".." in probe.parts else probe
    for parent in probe.parents:
        if is_symlink_or_junction(parent) and not is_canonical_os_root_alias(parent):
            raise ValueError(f"{label} must not traverse a symlink or junction: {parent}")


def _validate_regular_non_symlink(raw_path: str, *, label: str, extensions: frozenset[str]) -> Path:
    """Validate that *raw_path* is an existing regular file, not a symlink/junction, with an allowed suffix."""
    if not raw_path or not raw_path.strip():
        raise ValueError(f"{label} must be a non-empty string")
    candidate = Path(raw_path)
    _reject_symlink_ancestors_absolute(candidate, label=label)
    if is_symlink_or_junction(candidate):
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


def _read_policy_bytes(path: Path, *, label: str) -> tuple[bytes, str]:
    """Read a policy or entities file once under byte limits and return ``(bytes, sha256)``."""
    raw = read_bytes_limited(
        path,
        max_bytes=_POLICY_FILE_MAX_BYTES,
        label=label,
        limit_name="POLICY_FILE_MAX_BYTES",
    )
    return raw, hashlib.sha256(raw).hexdigest()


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
    if not results:
        raise ValueError("OPA output 'result' is empty (missing or mismatched package/deny rule)")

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
                raise ValueError("OPA expression 'value' must not be null")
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
_OPA_BLOCKED_BUILTINS = frozenset(
    {
        "http.send",
        "opa.runtime",
        "net.lookup_ip_addr",
        "net.lookup_cname",
        "net.lookup_txt",
        "net.lookup_srv",
        "net.lookup_mx",
        "net.lookup_ns",
        "net.lookup_ptr",
    }
)


def _resolve_policy_executable(name: str) -> str:
    """Resolve a policy engine binary via the shared safe executable resolver."""
    from keeper_manifest.core.boundaries.exec import resolve_safe_keeper_executable  # noqa: PLC0415

    suffixes = (
        tuple(ext for ext in os.environ.get("PATHEXT", ".EXE;.CMD;.BAT").split(";") if ext)
        if os.name == "nt"
        else ("",)
    )
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            base = Path(entry or ".")
            for suffix in suffixes:
                candidate = base / f"{name}{suffix}"
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    raise ValueError(
                        f"refusing to execute {name!r} from relative PATH entry: {entry!r}"
                    )
    try:
        return resolve_safe_keeper_executable(name)
    except FileNotFoundError as exc:
        msg = str(exc)
        if "not found in safe PATH" in msg or "not found or not executable" in msg:
            raise FileNotFoundError(f"{name} binary not found on PATH") from exc
        raise ValueError(f"refusing to execute {name!r}: {msg}") from exc


def _policy_child_env() -> dict[str, str]:
    """Build a minimal environment for policy engines without caller credentials."""
    return {k: v for k, v in os.environ.items() if k.upper() in _POLICY_SAFE_ENV}


def _write_opa_capabilities(
    work_dir: str,
    env: dict[str, str],
    *,
    opa_exe: str | None = None,
) -> str:
    """Write the installed OPA capabilities profile without network or runtime builtins."""
    del env  # TrustedToolExec enforces a scrubbed minimal env and private temp cwd.
    resolved_opa = opa_exe if opa_exe is not None else _resolve_policy_executable("opa")
    result = km_exec.TrustedToolExec(timeout=POLICY_EVAL_TIMEOUT_SECONDS).run(
        [resolved_opa, "capabilities", "--current"],
        check=True,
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
        builtin_name = entry["name"]
        if builtin_name not in _OPA_BLOCKED_BUILTINS and not builtin_name.startswith("net.lookup_"):
            filtered_builtins.append(entry)
    caps["builtins"] = filtered_builtins
    caps["allow_net"] = []
    with km_fs.OperatorOutputRoot(Path(work_dir), label="opa-capabilities") as work_root:
        path = km_fs.write_text_atomic(
            work_root, "capabilities.json", json.dumps(caps), mode=0o600, label="opa-capabilities"
        )
    return str(path)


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

    try:
        policy_bytes, policy_sha = _read_policy_bytes(safe_policy, label="OPA policy_path")
    except (OSError, ResourceLimitError) as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=PolicyEngine.OPA,
            error=_scrub_text(f"OPA policy_path unreadable: {exc}", extra_secrets),
            provenance=_build_provenance(PolicyEngine.OPA, input_sha256=input_sha),
        )
    input_data = _manifest_to_opa_input(manifest_data)
    with km_fs.private_temp_root(prefix=".km-policy-") as work_root:
        work_dir = str(work_root.path)
        try:
            staged_policy_file = str(
                km_fs.write_bytes_atomic(
                    work_root,
                    f"policy{safe_policy.suffix.lower()}",
                    policy_bytes,
                    mode=0o600,
                    label="OPA policy",
                )
            )
            input_file = str(
                km_fs.write_text_atomic(
                    work_root,
                    "input.json",
                    json.dumps(input_data),
                    mode=0o600,
                    label="OPA input",
                )
            )

            child_env = _policy_child_env()
            opa_exe = _resolve_policy_executable("opa")
            try:
                capabilities_file = _write_opa_capabilities(work_dir, child_env, opa_exe=opa_exe)
            except FileNotFoundError:
                raise
            except (
                subprocess.CalledProcessError,
                ValueError,
                KeyError,
                TypeError,
                OSError,
            ) as exc:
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
            result = km_exec.TrustedToolExec(timeout=POLICY_EVAL_TIMEOUT_SECONDS).run(
                [
                    opa_exe,
                    "eval",
                    "--capabilities",
                    capabilities_file,
                    "--data",
                    staged_policy_file,
                    "--input",
                    input_file,
                    "--format",
                    "json",
                    "data.keeper.pam.deny",
                ],
                check=False,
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

    try:
        policy_bytes, policy_sha = _read_policy_bytes(safe_policy, label="Cedar policy_path")
    except (OSError, ResourceLimitError) as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            decision="error",
            engine=PolicyEngine.CEDAR,
            error=_scrub_text(f"Cedar policy_path unreadable: {exc}", extra_secrets),
            provenance=_build_provenance(PolicyEngine.CEDAR, input_sha256=input_sha),
        )
    safe_entities_override: Path | None = None
    override_entities_bytes: bytes | None = None
    if entities_path is not None:
        try:
            safe_entities_override = _validate_cedar_entities_path(entities_path)
            override_entities_bytes, _ = _read_policy_bytes(
                safe_entities_override, label="Cedar entities_path"
            )
        except (ValueError, FileNotFoundError, OSError, ResourceLimitError) as exc:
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

    with km_fs.private_temp_root(prefix=".km-policy-") as work_root:
        try:
            staged_policy_file = str(
                km_fs.write_bytes_atomic(
                    work_root,
                    f"policy{safe_policy.suffix.lower()}",
                    policy_bytes,
                    mode=0o600,
                    label="Cedar policy",
                )
            )
            if override_entities_bytes is None:
                entities_arg = str(
                    km_fs.write_text_atomic(
                        work_root,
                        "entities.json",
                        json.dumps([manifest_entity]),
                        mode=0o600,
                        label="Cedar entities",
                    )
                )
            else:
                entities_arg = str(
                    km_fs.write_bytes_atomic(
                        work_root,
                        "entities.json",
                        override_entities_bytes,
                        mode=0o600,
                        label="Cedar entities",
                    )
                )

            request_file = str(
                km_fs.write_text_atomic(
                    work_root,
                    "request.json",
                    json.dumps(request),
                    mode=0o600,
                    label="Cedar request",
                )
            )

            cedar_exe = _resolve_policy_executable("cedar")
            result = km_exec.TrustedToolExec(timeout=POLICY_EVAL_TIMEOUT_SECONDS).run(
                [
                    cedar_exe,
                    "authorize",
                    "--policies",
                    staged_policy_file,
                    "--entities",
                    entities_arg,
                    "--request-json",
                    request_file,
                    "--error-format",
                    "json",
                ],
                check=False,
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

    verdicts: set[Literal["ALLOW", "DENY"]] = set()
    for raw in candidates:
        if raw is None:
            continue
        if not isinstance(raw, str):
            return None
        normalized = raw.strip().upper()
        if normalized == "ALLOW":
            verdicts.add("ALLOW")
        elif normalized == "DENY":
            verdicts.add("DENY")
        else:
            return None
    if len(verdicts) != 1:
        return None
    return next(iter(verdicts))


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
