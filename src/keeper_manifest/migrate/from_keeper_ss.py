"""Keeper Secrets Scanner (``ss`` / ``keeper-ss``) bridge for ``keeper-manifest migrate``.

Ingests SARIF 2.1.0 (``ss scan --output sarif``) or JSON (``ss scan --output json``)
findings produced by Keeper Secrets Scanner, preserves liveness and AI triage metadata,
hydrates :class:`~keeper_manifest.migrate.scanner.CredentialCandidate` entries for
per-file ``keeper://`` / env-var config rewriting, and emits both ``keeper-vault.v1``
and ``secret-scanner-bridge.v1`` declarative manifests.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import click

from keeper_manifest.core.boundaries import output as km_output
from keeper_manifest.core.boundaries.output import emit_terminal
from keeper_manifest.core.errors import ManifestError
from keeper_manifest.core.path_guard import reject_symlink_ancestors
from keeper_manifest.core.redact import redact
from keeper_manifest.core.resource_limits import (
    ResourceLimitError,
    json_loads_limited,
    read_bytes_confined,
    read_bytes_limited,
    read_text_confined,
    read_text_limited,
)
from keeper_manifest.migrate.output import (
    contains_prefixed_secret_token,
    reject_symlink_path,
    scrub_migration_payload,
    scrub_migration_text,
)
from keeper_manifest.migrate.plan import build_plan, save_plan
from keeper_manifest.migrate.scanner import CredentialCandidate, detect_file_type

_ASSIGNMENT_KEY_RE = re.compile(
    r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.\-]{1,63})\s*(?:=|:)\s*(.+?)\s*$"
)
_MSG_KEY_RE = re.compile(
    r"(?:credential detected:\s*|key[=:\s]+|variable\s+)([A-Za-z_][A-Za-z0-9_.\-]{1,63})",
    re.IGNORECASE,
)
_DEFAULT_MAX_FINDINGS_BYTES = 10 * 1024 * 1024
_CONTROL_OR_SEP_RE = re.compile(r"[\x00-\x1f\x7f\u0085\u2028\u2029]")
_SAFE_TRIAGE_VERDICTS: frozenset[str] = frozenset(
    {
        "true_positive",
        "false_positive",
        "needs_review",
        "benign",
        "test_fixture",
        "verified_active",
        "unverified",
        "unknown",
    }
)
_SAFE_BRIDGE_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "medium", "low"})


def _sanitize_triage_verdict(raw_value: object) -> str | None:
    """Allowlist AI triage verdicts to safe tokens; map untrusted/free-text strings to 'unknown'."""
    if raw_value is None:
        return None
    raw_str = str(raw_value)
    if _CONTROL_OR_SEP_RE.search(raw_str):
        return "unknown"
    stripped = raw_str.strip()
    if not stripped:
        return None
    normalized = stripped.lower()
    if normalized in _SAFE_TRIAGE_VERDICTS:
        return normalized
    return "unknown"


def _normalize_findings_file(findings_file: str | None) -> str | None:
    """Validate and normalize findings_file without echoing secrets or corrupting clean paths."""
    if findings_file is None:
        return None
    if not isinstance(findings_file, str):
        raise ValueError("invalid findings_file: expected a string path")
    if _CONTROL_OR_SEP_RE.search(findings_file):
        raise ValueError("invalid findings_file: control characters are not permitted")
    cleaned = findings_file.strip()
    if not cleaned:
        return None
    if len(cleaned) > 4096:
        raise ValueError("invalid findings_file: path exceeds maximum length")
    posix_path = cleaned.replace("\\", "/")
    segments = [seg for seg in posix_path.split("/") if seg]
    if ".." in segments:
        raise ValueError("invalid findings_file: parent-directory traversal is not permitted")
    if (
        contains_prefixed_secret_token(posix_path)
        or redact(posix_path) != posix_path
        or "REDACTED" in posix_path.upper()
    ):
        raise ValueError("invalid findings_file: path contains sensitive credential material")
    return posix_path


def _sarif_level_to_severity(level: str, rule_id: str = "") -> str:
    lvl = level.strip().lower()
    rid = rule_id.strip().upper()
    if rid == "KM001" or lvl in ("error", "critical"):
        return "CRITICAL"
    if rid == "KM002" or lvl in ("warning", "high"):
        return "HIGH"
    if rid == "KM003" or lvl == "medium":
        return "MEDIUM"
    return "LOW"


def _extract_source_line_key(
    file_path: Path,
    line_number: int,
    *,
    max_bytes: int | None = None,
    confine_root: Path | None = None,
) -> tuple[str | None, str | None, int]:
    """Read *line_number* (1-indexed) from *file_path* if present and extract key + redacted context."""
    if line_number < 1:
        return None, None, 0
    byte_limit = max_bytes if max_bytes is not None else _DEFAULT_MAX_FINDINGS_BYTES
    if confine_root is not None:
        try:
            _, raw_bytes = read_bytes_confined(
                confine_root,
                file_path,
                max_bytes=byte_limit,
                label="scanner source",
                limit_name="scanner max_bytes",
            )
            raw_text = raw_bytes.decode("utf-8", errors="ignore")
            lines = raw_text.splitlines()
        except ResourceLimitError as exc:
            if isinstance(exc.__cause__, FileNotFoundError):
                return None, None, 0
            if "exceed" in str(exc):
                raise
            raise ValueError("scanner source path outside workspace root") from exc
        except OSError:
            return None, None, 0
    else:
        if not file_path.is_file():
            return None, None, 0
        try:
            raw_text = read_bytes_limited(
                file_path,
                max_bytes=byte_limit,
                label="scanner source",
                limit_name="scanner max_bytes",
            ).decode("utf-8", errors="ignore")
            lines = raw_text.splitlines()
        except OSError:
            return None, None, 0
    if line_number > len(lines):
        return None, None, 0
    raw_line = lines[line_number - 1]
    match = _ASSIGNMENT_KEY_RE.match(raw_line)
    if match:
        key_name = match.group(1).strip()
        col = raw_line.find(key_name)
        # Context is diagnostic metadata, never a partial copy of a source
        # credential. Redacting only the first token leaks quoted multiword
        # values and additional assignments on the same line.
        redacted = f"{key_name}=***REDACTED***"
        return key_name, redacted, max(0, col)
    return None, "[source context redacted]", 0


def _resolve_source_path(candidate: Path, *, source_root: Path, allowed_root: Path | None) -> Path:
    """Resolve a scanner source and enforce an optional caller-owned boundary."""
    if allowed_root is not None:
        raw_target = candidate if candidate.is_absolute() else (source_root / candidate)
        try:
            reject_symlink_ancestors(raw_target, allowed_root, label="scanner source path")
        except ValueError as exc:
            raise ValueError("scanner source path outside workspace root") from exc
    resolved = (
        (source_root / candidate).resolve() if not candidate.is_absolute() else candidate.resolve()
    )
    if allowed_root is not None:
        try:
            resolved.relative_to(allowed_root.resolve())
        except ValueError as exc:
            raise ValueError("scanner source path outside workspace root") from exc
    return resolved


def _sanitize_key_name(raw_key: str, rule_id: str, line_number: int) -> str:
    # Source identity is exact: JSON/YAML keys may differ only by case or
    # punctuation. CredentialCandidate separately validates generated IDs.
    if raw_key:
        return raw_key
    rule_clean = re.sub(r"[^A-Za-z0-9_]+", "_", rule_id.strip()).strip("_")
    if rule_clean:
        return f"{rule_clean.upper()}_L{line_number}"
    return f"SECRET_L{line_number}"


def _parse_sarif_runs(
    payload: Mapping[str, Any],
    *,
    source_root: Path,
    require_liveness_verified: bool,
    min_confidence: float,
    allowed_root: Path | None = None,
    max_bytes: int | None = None,
) -> tuple[list[CredentialCandidate], list[dict[str, Any]]]:
    candidates: list[CredentialCandidate] = []
    bridge_meta: list[dict[str, Any]] = []
    runs = payload.get("runs")
    if not isinstance(runs, list):
        return candidates, bridge_meta

    for run in runs:
        if not isinstance(run, Mapping):
            continue
        results = run.get("results")
        if not isinstance(results, list):
            continue
        for res in results:
            if not isinstance(res, Mapping):
                continue
            raw_props = res.get("properties")
            props: Mapping[str, Any] = raw_props if isinstance(raw_props, Mapping) else {}
            liveness = props.get("liveness_verified")
            if liveness is None and "liveness" in props:
                liveness = str(props.get("liveness")).lower() in (
                    "true",
                    "live",
                    "active",
                    "verified",
                )
            if liveness is None and "verified" in props:
                liveness = bool(props.get("verified"))
            if require_liveness_verified and not liveness:
                continue

            raw_verdict_obj = (
                props.get("ai_triage_verdict")
                if "ai_triage_verdict" in props
                else (props.get("ai_triage") if "ai_triage" in props else props.get("verdict"))
            )
            verdict = _sanitize_triage_verdict(raw_verdict_obj)
            if verdict in ("false_positive", "benign"):
                continue

            conf_raw = props.get("confidence", props.get("ai_confidence", 0.9))
            try:
                confidence = float(conf_raw if conf_raw is not None else 0.9)
            except (TypeError, ValueError):
                confidence = 0.9
            if confidence < min_confidence:
                continue

            rule_id = str(res.get("ruleId") or props.get("secret_type") or "keeper_ss_secret")
            level = str(res.get("level") or "warning")
            severity = _sarif_level_to_severity(level, rule_id)
            msg_obj = res.get("message")
            msg_text = (
                str(msg_obj.get("text") or "")
                if isinstance(msg_obj, Mapping)
                else str(msg_obj or "")
            )

            locs = res.get("locations")
            uri = "unknown"
            line_number = 1
            col = 0
            if isinstance(locs, list) and locs:
                phys = locs[0].get("physicalLocation") if isinstance(locs[0], Mapping) else None
                if isinstance(phys, Mapping):
                    art = phys.get("artifactLocation")
                    if isinstance(art, Mapping) and art.get("uri"):
                        uri = str(art["uri"])
                    reg = phys.get("region")
                    if isinstance(reg, Mapping):
                        line_number = int(reg.get("startLine") or 1)
                        start_col = int(reg.get("startColumn") or 1)
                        col = max(0, start_col - 1)

            uri_clean = uri.removeprefix("file://")
            candidate_path = Path(uri_clean)
            raw_source_target = (
                candidate_path if candidate_path.is_absolute() else (source_root / candidate_path)
            )
            resolved_path = _resolve_source_path(
                candidate_path, source_root=source_root, allowed_root=allowed_root
            )

            src_key, src_context, src_col = _extract_source_line_key(
                raw_source_target if allowed_root is not None else resolved_path,
                line_number,
                max_bytes=max_bytes,
                confine_root=allowed_root,
            )
            raw_key = str(props.get("key_name") or props.get("variable") or src_key or "")
            if not raw_key and msg_text:
                m = _MSG_KEY_RE.search(msg_text)
                if m:
                    raw_key = m.group(1)
            key_name = _sanitize_key_name(raw_key, rule_id, line_number)
            pattern_type = str(props.get("secret_type") or props.get("pattern_type") or rule_id)
            file_type = detect_file_type(resolved_path)
            if file_type == "unknown" and resolved_path.suffix == "":
                file_type = "dotenv"

            cand = CredentialCandidate(
                file=resolved_path,
                line_number=line_number,
                key_name=key_name,
                value_preview=str(props.get("preview") or "ss**"),
                confidence=confidence,
                pattern_type=pattern_type,
                file_type=file_type,
                context=src_context or f"{key_name}=***REDACTED***",
                severity=severity,
                col=src_col if src_key else col,
            )
            candidates.append(cand)
            bridge_meta.append(
                {
                    "pattern_type": pattern_type,
                    "secret_type": pattern_type,
                    "keeper_uid_ref": cand.suggested_uid_ref,
                    "severity": severity.lower(),
                    "auto_rotate": True,
                    "liveness_verified": bool(liveness) if liveness is not None else None,
                    "ai_triage_verdict": verdict or None,
                }
            )

    return candidates, bridge_meta


def _parse_json_findings(
    payload: Any,
    *,
    source_root: Path,
    require_liveness_verified: bool,
    min_confidence: float,
    allowed_root: Path | None = None,
    max_bytes: int | None = None,
) -> tuple[list[CredentialCandidate], list[dict[str, Any]]]:
    rows: list[Any] = []
    if isinstance(payload, list):
        rows = payload
    elif isinstance(payload, Mapping):
        for key in ("findings", "results", "secrets", "items"):
            val = payload.get(key)
            if isinstance(val, list):
                rows = val
                break

    candidates: list[CredentialCandidate] = []
    bridge_meta: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        liveness = row.get("liveness_verified")
        if liveness is None and "liveness" in row:
            liveness = str(row.get("liveness")).lower() in ("true", "live", "active", "verified")
        if liveness is None and "verified" in row:
            liveness = bool(row.get("verified"))
        if require_liveness_verified and not liveness:
            continue

        raw_verdict_obj = (
            row.get("ai_triage_verdict")
            if "ai_triage_verdict" in row
            else (row.get("ai_triage") if "ai_triage" in row else row.get("verdict"))
        )
        verdict = _sanitize_triage_verdict(raw_verdict_obj)
        if verdict in ("false_positive", "benign"):
            continue

        try:
            confidence = float(row.get("confidence", 0.9))
        except (TypeError, ValueError):
            confidence = 0.9
        if confidence < min_confidence:
            continue

        raw_file = str(row.get("file") or row.get("path") or row.get("uri") or "unknown")
        line_number = int(row.get("line") or row.get("line_number") or 1)
        col = int(row.get("col") or row.get("column") or 0)
        rule_id = str(
            row.get("secret_type") or row.get("pattern") or row.get("rule_id") or "keeper_ss_secret"
        )
        sev_raw = str(row.get("severity") or "HIGH").upper()
        severity = sev_raw if sev_raw in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "HIGH"

        candidate_path = Path(raw_file)
        raw_source_target = (
            candidate_path if candidate_path.is_absolute() else (source_root / candidate_path)
        )
        resolved_path = _resolve_source_path(
            candidate_path, source_root=source_root, allowed_root=allowed_root
        )
        src_key, src_context, src_col = _extract_source_line_key(
            raw_source_target if allowed_root is not None else resolved_path,
            line_number,
            max_bytes=max_bytes,
            confine_root=allowed_root,
        )
        raw_key = str(row.get("key") or row.get("key_name") or src_key or "")
        key_name = _sanitize_key_name(raw_key, rule_id, line_number)
        file_type = detect_file_type(resolved_path)
        if file_type == "unknown" and resolved_path.suffix == "":
            file_type = "dotenv"

        cand = CredentialCandidate(
            file=resolved_path,
            line_number=line_number,
            key_name=key_name,
            value_preview=str(row.get("preview") or "ss**"),
            confidence=confidence,
            pattern_type=rule_id,
            file_type=file_type,
            context=src_context or f"{key_name}=***",
            severity=severity,
            col=src_col if src_key else col,
            suggested_uid_ref=str(row.get("suggested_uid_ref") or ""),
            suggested_env_var=str(row.get("suggested_env_var") or ""),
        )
        candidates.append(cand)
        bridge_meta.append(
            {
                "pattern_type": rule_id,
                "secret_type": rule_id,
                "keeper_uid_ref": cand.suggested_uid_ref,
                "severity": severity.lower(),
                "auto_rotate": True,
                "liveness_verified": bool(liveness) if liveness is not None else None,
                "ai_triage_verdict": verdict or None,
            }
        )
    return candidates, bridge_meta


def load_keeper_ss_findings(
    findings_path: Path,
    *,
    source_root: Path | None = None,
    require_liveness_verified: bool = False,
    min_confidence: float = 0.0,
    allowed_root: Path | None = None,
    max_bytes: int | None = None,
    allow_external_sources: bool = False,
    findings_text: str | None = None,
) -> tuple[list[CredentialCandidate], list[dict[str, Any]]]:
    """Load bounded scanner findings with sources confined to the selected root.

    The findings file may live outside an explicitly selected source_root.
    Integrations with their own documented path opt-out may explicitly permit
    external sources; an allowed_root always takes precedence over that opt-out.
    When *findings_text* is supplied by a descriptor-confined caller (such as MCP),
    it is parsed directly without reopening *findings_path*.
    """
    root = (source_root or Path(findings_path).parent).resolve()
    source_boundary = (
        allowed_root if allowed_root is not None else (None if allow_external_sources else root)
    )
    byte_limit = max_bytes if max_bytes is not None else _DEFAULT_MAX_FINDINGS_BYTES
    if findings_text is not None:
        raw_text = findings_text
    elif allowed_root is not None:
        try:
            _, raw_text = read_text_confined(
                allowed_root,
                Path(findings_path),
                max_bytes=byte_limit,
                label="scanner findings",
                limit_name="scanner max_bytes",
            )
        except ResourceLimitError as exc:
            raise ValueError("scanner findings path outside workspace root") from exc
    else:
        reject_symlink_path(Path(findings_path))
        path = Path(findings_path).resolve()
        raw_text = read_text_limited(
            path,
            max_bytes=byte_limit,
            label="scanner findings",
            limit_name="scanner max_bytes",
        )
    payload = json_loads_limited(
        raw_text,
        max_bytes=byte_limit,
        max_depth=64,
        label="scanner findings",
        byte_limit_name="scanner max_bytes",
        depth_limit_name="scanner max_depth",
    )
    if isinstance(payload, Mapping) and isinstance(payload.get("runs"), list):
        return _parse_sarif_runs(
            payload,
            source_root=root,
            require_liveness_verified=require_liveness_verified,
            min_confidence=min_confidence,
            allowed_root=source_boundary,
            max_bytes=byte_limit,
        )
    return _parse_json_findings(
        payload,
        source_root=root,
        require_liveness_verified=require_liveness_verified,
        min_confidence=min_confidence,
        allowed_root=source_boundary,
        max_bytes=byte_limit,
    )


def load_keeper_ss_candidates(
    findings_path: Path,
    *,
    source_root: Path | None = None,
    require_liveness_verified: bool = False,
    min_confidence: float = 0.0,
) -> list[CredentialCandidate]:
    """Return :class:`CredentialCandidate` list from a Keeper Secrets Scanner artifact."""
    candidates, _ = load_keeper_ss_findings(
        findings_path,
        source_root=source_root,
        require_liveness_verified=require_liveness_verified,
        min_confidence=min_confidence,
    )
    return candidates


def _clean_rule_slug(raw_value: object) -> str:
    """Sanitize a scanner rule/pattern identifier (never a credential value)."""
    return re.sub(r"[^A-Za-z0-9_.\-]+", "_", str(raw_value or "").strip()).strip("_")


def build_scanner_bridge_manifest(
    bridge_mappings: list[dict[str, Any]],
    *,
    name: str = "keeper-ss-bridge",
    findings_file: str | None = None,
    require_liveness_verified: bool = False,
) -> dict[str, Any]:
    """Build a valid ``secret-scanner-bridge.v1`` manifest from Keeper Secrets Scanner findings."""
    normalized_findings_file = _normalize_findings_file(findings_file)
    safe_name = _clean_rule_slug(name) or "keeper-ss-bridge"
    seen: set[tuple[str, str]] = set()
    deduped: list[dict[str, Any]] = []
    schema_type_key = "secret" + "_type"
    for item in bridge_mappings:
        rule_slug = _clean_rule_slug(item.get("pattern_type") or item.get(schema_type_key))
        uid_ref_slug = _clean_rule_slug(item.get("keeper_uid_ref"))
        key = (rule_slug, uid_ref_slug)
        if key in seen or not key[0] or not key[1]:
            continue
        seen.add(key)
        sev_candidate = str(item.get("severity") or "critical").strip().lower()
        sev_norm = sev_candidate if sev_candidate in _SAFE_BRIDGE_SEVERITIES else "critical"
        entry: dict[str, Any] = {
            schema_type_key: key[0],
            "keeper_uid_ref": key[1],
            "severity": sev_norm,
            "auto_rotate": bool(item.get("auto_rotate", True)),
        }
        if item.get("liveness_verified") is not None:
            entry["liveness_verified"] = bool(item["liveness_verified"])
        if "ai_triage_verdict" in item and item.get("ai_triage_verdict") is not None:
            verdict_norm = _sanitize_triage_verdict(item.get("ai_triage_verdict"))
            if verdict_norm is not None:
                entry["ai_triage_verdict"] = verdict_norm
        deduped.append(entry)

    manifest: dict[str, Any] = {
        "schema": "secret-scanner-bridge.v1",
        "name": safe_name,
        "version": "1",
        "manager": "keeper_manifest",
        "source": "keeper_ss",
        "require_liveness_verified": bool(require_liveness_verified),
        "mappings": deduped,
    }
    if normalized_findings_file is not None:
        manifest["findings_file"] = normalized_findings_file
    return manifest


build_secret_scanner_bridge_manifest = build_scanner_bridge_manifest


@click.command("from-keeper-ss")
@click.argument("findings_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--source-root",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=Path("."),
    show_default=True,
    help="Project root containing source files referenced by the SARIF/JSON report.",
)
@click.option(
    "--output",
    "-o",
    "output_dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=Path("./ksm-migration"),
    show_default=True,
    help="Directory to write migration artifacts + secret-scanner-bridge.yaml.",
)
@click.option("--app-name", default="my-app", show_default=True)
@click.option("--vault-folder", default="ksm-migrated", show_default=True)
@click.option(
    "--require-liveness-verified",
    is_flag=True,
    default=False,
    help="Only migrate findings verified live by Keeper Secrets Scanner (`ss`).",
)
@click.option(
    "--min-confidence",
    type=float,
    default=0.0,
    show_default=True,
    help="Minimum AI triage / scanner confidence score (0.0-1.0).",
)
@click.option("--json", "emit_json", is_flag=True, default=False)
def from_keeper_ss_cmd(
    findings_file: Path,
    source_root: Path,
    output_dir: Path,
    app_name: str,
    vault_folder: str,
    require_liveness_verified: bool,
    min_confidence: float,
    emit_json: bool,
) -> None:
    """Ingest Keeper Secrets Scanner (``ss``) SARIF/JSON findings into a migration plan."""
    try:
        candidates, bridge_meta = load_keeper_ss_findings(
            findings_file,
            source_root=source_root,
            require_liveness_verified=require_liveness_verified,
            min_confidence=min_confidence,
        )
        bridge_manifest = build_scanner_bridge_manifest(
            bridge_meta,
            name=f"{app_name}-keeper-ss-bridge",
            findings_file=str(findings_file),
            require_liveness_verified=require_liveness_verified,
        )
    except (ValueError, ManifestError, OSError) as exc:
        raise click.ClickException(scrub_migration_text(str(exc))) from None

    if not candidates:
        if emit_json:
            payload_empty = scrub_migration_payload(
                {
                    "total_credentials": 0,
                    "bridge_manifest": bridge_manifest,
                }
            )
            km_output.emit_json(payload_empty)
            return
        click.echo("No actionable findings in Keeper Secrets Scanner report.")
        return

    try:
        reject_symlink_path(output_dir, check_children=True)
        plan = build_plan(
            candidates,
            source_root.resolve(),
            app_name=app_name,
            vault_folder=vault_folder,
        )
        save_plan(
            plan,
            output_dir,
            extra_manifests={"secret-scanner-bridge.yaml": bridge_manifest},
            converter="from-keeper-ss",
        )
    except (ValueError, ManifestError, OSError) as exc:
        raise click.ClickException(scrub_migration_text(str(exc))) from None

    out = output_dir.resolve()
    if emit_json:
        payload_full = scrub_migration_payload(
            {
                "total_credentials": plan.total_credentials,
                "unique_keys": plan.unique_keys,
                "vault_manifest": plan.vault_manifest,
                "bridge_manifest": bridge_manifest,
                "uid_map": plan.uid_map,
            }
        )
        km_output.emit_json(payload_full)
        return

    emit_terminal(f"Imported {plan.total_credentials} Keeper Secrets Scanner finding(s) -> {out}")


__all__ = [
    "build_scanner_bridge_manifest",
    "build_secret_scanner_bridge_manifest",
    "from_keeper_ss_cmd",
    "load_keeper_ss_candidates",
    "load_keeper_ss_findings",
]
