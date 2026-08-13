"""
Policy-as-Code engine for Keeper Manifest - Cedar and OPA integration.

Private preview - not published to public mirror.
Validates Keeper Manifest manifests against OPA Rego or Cedar policies before apply.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

POLICY_EVAL_TIMEOUT_SECONDS = 30


class PolicyEngine(StrEnum):
    OPA = "opa"
    CEDAR = "cedar"


@dataclass
class PolicyViolation:
    resource_uid_ref: str
    rule: str
    message: str
    severity: str = "error"  # error | warning


@dataclass
class PolicyResult:
    passed: bool
    violations: list[PolicyViolation] = field(default_factory=list)
    engine: PolicyEngine | None = None
    error: str | None = None
    # False when the engine is a stub and no evaluation actually ran.
    # Callers must check this before trusting `passed`.
    evaluated: bool = True


def _manifest_to_opa_input(manifest_data: dict[str, Any]) -> dict[str, Any]:
    """Convert Keeper Manifest manifest dict to OPA input format."""
    return {"manifest": manifest_data}


_OPA_POLICY_EXTENSIONS = frozenset({".rego", ".json"})
_CEDAR_POLICY_EXTENSIONS = frozenset({".cedar"})


def _validate_opa_policy_path(policy_path: str) -> Path:
    """Reject policy_path values that would let OPA read arbitrary files.

    Gates:
    - Must be a non-empty string
    - Must resolve to an existing regular file
    - Extension must be .rego or .json (OPA's own formats)

    Returning the resolved absolute Path ensures the caller always passes a
    canonical path to the subprocess and avoids TOCTOU races on the name.
    """
    if not policy_path or not policy_path.strip():
        raise ValueError("policy_path must be a non-empty string")
    resolved = Path(policy_path).resolve()
    if resolved.suffix.lower() not in _OPA_POLICY_EXTENSIONS:
        raise ValueError(
            f"OPA policy_path must have a .rego or .json extension; got {resolved.suffix!r}. "
            "Passing arbitrary file paths to OPA is blocked (path-disclosure guard)."
        )
    if not resolved.exists():
        raise FileNotFoundError(f"OPA policy not found: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"OPA policy_path must be a regular file: {resolved}")
    return resolved


def _validate_cedar_policy_path(policy_path: str) -> Path:
    """Reject policy_path values that would let Cedar read arbitrary files."""
    if not policy_path or not policy_path.strip():
        raise ValueError("policy_path must be a non-empty string")
    resolved = Path(policy_path).resolve()
    if resolved.suffix.lower() not in _CEDAR_POLICY_EXTENSIONS:
        raise ValueError(
            f"Cedar policy_path must have a .cedar extension; got {resolved.suffix!r}. "
            "Passing arbitrary file paths to Cedar is blocked (path-disclosure guard)."
        )
    if not resolved.exists():
        raise FileNotFoundError(f"Cedar policy not found: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"Cedar policy_path must be a regular file: {resolved}")
    return resolved


def validate_with_opa(
    manifest_data: dict[str, Any],
    policy_path: str,
) -> PolicyResult:
    """
    Validate a Keeper Manifest manifest against an OPA Rego policy.

    Requires: `opa` binary on PATH.
    Policy must define `deny[msg]` rules.
    Returns PolicyResult with all violations.
    """
    try:
        safe_policy = _validate_opa_policy_path(policy_path)
    except (ValueError, FileNotFoundError) as exc:
        return PolicyResult(
            passed=False,
            engine=PolicyEngine.OPA,
            error=f"OPA policy_path rejected: {exc}",
        )

    input_data = _manifest_to_opa_input(manifest_data)
    input_file: str | None = None
    work_dir = tempfile.mkdtemp(prefix=".km-policy-")
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, dir=work_dir) as f:
            input_file = f.name
            json.dump(input_data, f)

        result = subprocess.run(
            [
                "opa",
                "eval",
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
        )
        if result.returncode != 0:
            return PolicyResult(
                passed=False,
                engine=PolicyEngine.OPA,
                error=f"OPA error: {result.stderr[:200]}",
            )
        output = json.loads(result.stdout)
        results = output.get("result", [])
        violations = []
        for r in results:
            expressions = r.get("expressions", [])
            for expr in expressions:
                for msg in expr.get("value") or []:
                    violations.append(
                        PolicyViolation(
                            resource_uid_ref="manifest",
                            rule="deny",
                            message=str(msg),
                        )
                    )
        return PolicyResult(
            passed=len(violations) == 0,
            violations=violations,
            engine=PolicyEngine.OPA,
        )
    except subprocess.TimeoutExpired:
        return PolicyResult(
            passed=False,
            engine=PolicyEngine.OPA,
            error=f"OPA evaluation timed out after {POLICY_EVAL_TIMEOUT_SECONDS}s",
        )
    except (json.JSONDecodeError, FileNotFoundError) as exc:
        return PolicyResult(
            passed=False,
            engine=PolicyEngine.OPA,
            error=str(exc),
        )
    finally:
        if input_file is not None:
            Path(input_file).unlink(missing_ok=True)
        shutil.rmtree(work_dir, ignore_errors=True)


def validate_with_cedar(
    manifest_data: dict[str, Any],
    policy_path: str,
) -> PolicyResult:
    """
    Validate a Keeper Manifest manifest against a Cedar policy.

    Requires: `cedar` CLI on PATH (from AWS Cedar Rust implementation).
    Returns PolicyResult - Cedar integration is a future milestone.
    """
    try:
        safe_policy = _validate_cedar_policy_path(policy_path)
    except (ValueError, FileNotFoundError) as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            engine=PolicyEngine.CEDAR,
            error=f"Cedar policy_path rejected: {exc}",
        )

    manifest_entity = {
        "uid": {"type": "Manifest", "id": "manifest"},
        "attrs": {"document": manifest_data},
    }
    request = {
        "principal": {"type": "Manifest", "id": "manifest"},
        "action": {"type": "Action", "id": "apply"},
        "resource": {"type": "Manifest", "id": "manifest"},
        "context": {},
    }

    entities_file: str | None = None
    request_file: str | None = None
    work_dir = tempfile.mkdtemp(prefix=".km-policy-")
    try:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False, dir=work_dir) as f:
            entities_file = f.name
            json.dump({"entities": [manifest_entity]}, f)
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
                entities_file,
                "--request",
                request_file,
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=POLICY_EVAL_TIMEOUT_SECONDS,
            check=False,
        )
        if result.returncode != 0:
            return PolicyResult(
                passed=False,
                evaluated=False,
                engine=PolicyEngine.CEDAR,
                error=f"Cedar error: {result.stderr[:200]}",
            )
        decision = _cedar_decision(result.stdout)
        if decision is None:
            return PolicyResult(
                passed=False,
                evaluated=False,
                engine=PolicyEngine.CEDAR,
                error="Cedar output parse failed (no decision found)",
            )
        if decision == "ALLOW":
            return PolicyResult(
                passed=True,
                evaluated=True,
                engine=PolicyEngine.CEDAR,
            )
        return PolicyResult(
            passed=False,
            evaluated=True,
            engine=PolicyEngine.CEDAR,
            violations=[
                PolicyViolation(
                    resource_uid_ref="manifest",
                    rule="deny",
                    message="Cedar policy denied the request",
                )
            ],
        )
    except subprocess.TimeoutExpired:
        return PolicyResult(
            passed=False,
            evaluated=False,
            engine=PolicyEngine.CEDAR,
            error=f"Cedar evaluation timed out after {POLICY_EVAL_TIMEOUT_SECONDS}s",
        )
    except FileNotFoundError as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            engine=PolicyEngine.CEDAR,
            error=str(exc),
        )
    except (json.JSONDecodeError, ValueError) as exc:
        return PolicyResult(
            passed=False,
            evaluated=False,
            engine=PolicyEngine.CEDAR,
            error=str(exc),
        )
    finally:
        if entities_file is not None:
            Path(entities_file).unlink(missing_ok=True)
        if request_file is not None:
            Path(request_file).unlink(missing_ok=True)
        shutil.rmtree(work_dir, ignore_errors=True)


def _cedar_decision(output: str) -> str | None:
    text = output.strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        decision = parsed.get("decision")
        if isinstance(decision, str):
            return decision.upper()
        response = parsed.get("response") or {}
        if isinstance(response, dict):
            inner = response.get("decision")
            if isinstance(inner, str):
                return inner.upper()
    upper = text.upper()
    if "ALLOW" in upper:
        return "ALLOW"
    if "DENY" in upper:
        return "DENY"
    return None


def validate_policy(
    manifest_data: dict[str, Any],
    policy_path: str,
    engine: PolicyEngine = PolicyEngine.OPA,
) -> PolicyResult:
    """Dispatch to the appropriate policy engine."""
    if engine == PolicyEngine.OPA:
        return validate_with_opa(manifest_data, policy_path)
    if engine == PolicyEngine.CEDAR:
        return validate_with_cedar(manifest_data, policy_path)
    return PolicyResult(
        passed=False,
        error=f"Unknown policy engine: {engine}",
    )
