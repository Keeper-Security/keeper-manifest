"""Credential scanner for arbitrary codebases.

Detects hardcoded secrets, env-var assignments, and API key patterns
across all common file types.  Values are NEVER stored in full - only
the first 4 characters are kept for identification purposes.

Public API
──────────
  scan_path(path, *, ignore_patterns, min_confidence)
      Recursively scan a file or directory.  Returns list[CredentialCandidate].

  scan_file(path, *, min_confidence)
      Scan a single file.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePath, PureWindowsPath

from keeper_manifest.core.boundaries import fs as km_fs
from keeper_manifest.core.path_guard import is_symlink_or_junction

_MAX_SCAN_FILE_BYTES = 10 * 1024 * 1024
_MAX_KEEPERIGNORE_BYTES = 1 * 1024 * 1024

# ── Key-name heuristics ────────────────────────────────────────────────────────

# Key names that strongly suggest a secret is present.
SENSITIVE_KEY_RE = re.compile(
    r"(?:"
    r"password|passwd|passphrase|pass_phrase|"
    r"secret|token|api[_\-]?key|api[_\-]?secret|"
    r"access[_\-]?key|access[_\-]?token|"
    r"private[_\-]?key|signing[_\-]?key|encryption[_\-]?key|"
    r"auth[_\-]?key|auth[_\-]?token|"
    r"client[_\-]?secret|client[_\-]?id.*secret|"
    r"database[_\-]?password|db[_\-]?pass|db[_\-]?pwd|"
    r"connection[_\-]?string|conn[_\-]?str|dsn|"
    r"jwt[_\-]?secret|hmac[_\-]?key|webhook[_\-]?secret|"
    r"ssh[_\-]?key|rsa[_\-]?key|pem[_\-]?key|"
    r"cert[_\-]?password|keystore[_\-]?pass|"
    r"smtp[_\-]?password|mail[_\-]?pass|"
    r"aws[_\-]?secret|gcp[_\-]?key|azure[_\-]?secret|"
    r"stripe[_\-]?key|twilio[_\-]?auth|sendgrid[_\-]?key|"
    r"github[_\-]?token|gitlab[_\-]?token|slack[_\-]?token|"
    r"npm[_\-]?token|pypi[_\-]?token|"
    r"snowflake[_\-]?account|snowflake[_\-]?password|"
    r"openai[_\-]?key|anthropic[_\-]?key|"
    r"vercel[_\-]?token|linear[_\-]?key|"
    r"age[_\-]?key|tailscale[_\-]?key|"
    r"discord[_\-]?token|telegram[_\-]?token|"
    r"twitch[_\-]?token|docker[_\-]?password|"
    r"registry[_\-]?password|container[_\-]?registry|"
    r"encryption|credential|credential[_\-]?key"
    r")",
    re.IGNORECASE,
)

# Keys that look sensitive but aren't
_SAFE_KEY_NAMES = frozenset(
    {
        "password_policy",
        "password_policy_id",
        "token_expires",
        "token_ttl",
        "token_type",
        "auth_method",
        "auth_type",
        "key_name",
        "key_alias",
        "key_id",
        "secret_path",
        "secret_name",
        "secret_ref",
        "secret_key_ref",
        "credential_ref",
        "password_ksm_ref",
        "password_env_ref",
        "api_key_name",
        "api_version",
        "key_prefix",
        "token_endpoint",
        "signing_algorithm",
        "encryption_algorithm",
    }
)

# ── Value patterns ─────────────────────────────────────────────────────────────

# Known high-confidence secret patterns
_HIGH_CONFIDENCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "pem_private_key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE|ENCRYPTED) KEY-----", re.IGNORECASE),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,}\b")),
    ("aws_secret_key", re.compile(r"\b[A-Za-z0-9/+]{40}\b")),  # 40-char base64
    ("stripe_key", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{20,}\b")),
    ("github_token", re.compile(r"\bghp_[0-9a-zA-Z]{36}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[0-9a-zA-Z\-]{20}\b")),
    ("sendgrid_key", re.compile(r"\bSG\.[0-9a-zA-Z\-_]{22}\.[0-9a-zA-Z\-_]{43}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9a-zA-Z\-]{10,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("generic_bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.]{20,}\b")),
    ("hashicorp_vault_token", re.compile(r"\b(?:hvs\.|s\.)[A-Za-z0-9]{20,}\b")),
    ("doppler_service_token", re.compile(r"\bdp\.st\.[A-Za-z0-9]{40,}\b")),
    ("databricks_token", re.compile(r"\bdapi[a-fA-F0-9]{32}\b")),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_\-]{40,}\b")),
    ("docker_hub_token", re.compile(r"\bdckr_pat_[A-Za-z0-9_\-]{40,}\b")),
    ("azure_sas_token", re.compile(r"(?:SharedAccessSignature|sig=)[A-Za-z0-9%+/=]{40,}")),
    ("gcp_api_key", re.compile(r"\bAIza[A-Za-z0-9_\-]{35}\b")),
    ("twitch_oauth", re.compile(r"\boauth:[A-Za-z0-9]{30}\b")),
    (
        "discord_bot_token",
        re.compile(r"\b[MN][A-Za-z0-9_\-]{23}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}\b"),
    ),
    ("telegram_bot_token", re.compile(r"\b[0-9]{8,10}:[A-Za-z0-9_\-]{35}\b")),
    (
        "snowflake_account_key",
        # `.*` here backtracked quadratically on an attacker-supplied long line
        # (measured ~150 ms at 27 KB, hours at the 10 MiB file cap). Bound the gap
        # and keep it on one line: a credential assignment never spans 200 chars of
        # unrelated text, so this loses no real detections.
        re.compile(
            r"(?i)snowflake[^\n]{0,200}?password\s*[=:]\s*['\"]?[A-Za-z0-9!@#$%^&*]{12,}['\"]?"
        ),
    ),
    ("age_secret_key", re.compile(r"\bAGE-SECRET-KEY-[A-Z0-9]{59}\b")),
    ("tailscale_key", re.compile(r"\btskey-[A-Za-z0-9\-]{40,}\b")),
    ("vercel_token", re.compile(r"\b[A-Za-z0-9]{24}\b")),
    ("linear_api_key", re.compile(r"\blin_api_[A-Za-z0-9]{40,}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{40,}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{40,}\b")),
    (
        "heroku_api_key",
        re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
    ),
    ("twilio_auth_token", re.compile(r"\b[0-9a-f]{32}\b")),
    (
        "azure_conn_string",
        re.compile(
            r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{80,}"
        ),
    ),
    ("gcp_service_account", re.compile(r'"type"\s*:\s*"service_account"')),
    (
        "generic_api_key_pattern",
        re.compile(r"(?i)\bapi[_\-]?key\s*[=:]\s*['\"]?[A-Za-z0-9_\-\.]{20,}['\"]?"),
    ),
]

# Minimum length for a value to be considered potentially secret
_MIN_VALUE_LENGTH = 8
SCANNER_VERSION = "0.1.0"
_ENV_REF_VALUE_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")
_TEMPLATE_PLACEHOLDER_RE = re.compile(r"^<[A-Z_]+>$")
_LOG = logging.getLogger(__name__)

# Values that are obviously not secrets despite matching key-name heuristics
_BENIGN_VALUES = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "yes",
        "no",
        "on",
        "off",
        "localhost",
        "127.0.0.1",
        "0.0.0.0",  # nosec B104 - string literal in benign-values list, not a socket bind
        "::1",
        "changeme",
        "replace_me",
        "todo",
        "fixme",
        "example",
        "your-password-here",
        "your-secret-here",
        "",
        "placeholder",
        "undefined",
        "tbd",
    }
)


# ── File type detection ───────────────────────────────────────────────────────


def detect_file_type(path: Path | PurePath | str) -> str:
    """Return a canonical file-type string for routing to the right transformer."""
    raw = os.fspath(path)
    win_path = PureWindowsPath(raw)
    name = win_path.name.lower()
    suffix = win_path.suffix.lower()
    dir_parts = tuple(part.lower() for part in win_path.parts[:-1])

    # .env files (all variants)
    if name in (".env", ".envrc") or name.startswith(".env."):
        return "dotenv"
    # Docker Compose
    if name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        return "docker_compose"
    # GitHub Actions
    if suffix in (".yml", ".yaml") and any(
        dir_parts[i : i + 2] == (".github", "workflows") for i in range(len(dir_parts) - 1)
    ):
        return "github_actions"
    # Kubernetes (best-effort: kind: Secret check happens in scanner)
    fs_path = path if isinstance(path, Path) else (Path(path) if isinstance(path, str) else None)
    if fs_path is not None and suffix in (".yml", ".yaml") and _looks_like_k8s(fs_path):
        return "kubernetes_secret"
    # Terraform
    if suffix in (".tf", ".tfvars"):
        return "terraform"
    # Shell
    if suffix in (".sh", ".bash", ".zsh", ".fish") or name in ("bashrc", "zshrc", "profile"):
        return "shell"
    # Python
    if suffix == ".py":
        return "python"
    # Node.js
    if suffix in (".js", ".ts", ".mjs", ".cjs"):
        return "javascript"
    # Generic structured config
    if suffix in (".yaml", ".yml"):
        return "yaml"
    if suffix == ".json":
        return "json"
    if suffix in (".toml",):
        return "toml"
    if suffix in (".ini", ".cfg", ".conf", ".config"):
        return "ini"
    if suffix in (".properties",):
        return "properties"
    return "unknown"


def _looks_like_k8s(path: Path) -> bool:
    try:
        if is_symlink_or_junction(path):
            return False
        with km_fs.WorkspaceRoot(path.parent, label="migration scan probe root") as wr:
            raw = km_fs.read_bytes(
                wr,
                path.name,
                max_bytes=_MAX_SCAN_FILE_BYTES,
                label="migration scan file",
                limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
            )
        content = raw[:512].decode("utf-8", errors="ignore")
        return "kind: Secret" in content or "kind:Secret" in content
    except Exception:  # noqa: BLE001 - intentional broad catch: unreadable file probe
        return False


def _is_low_signal_path(path: Path) -> bool:
    """Return True for example/test/fixture paths that often contain fake secrets."""
    normalized = "/" + path.as_posix().lower().lstrip("/")
    return any(
        marker in normalized
        for marker in (
            "/tests/",
            "/test_",
            "/fixtures/",
            "/examples/",
        )
    )


def _remediation_for(pattern_type: str, key_name: str, file_type: str, env_var: str) -> str:
    provider_tokens = {
        "stripe_key",
        "sendgrid_key",
        "github_token",
        "gitlab_token",
        "slack_token",
        "npm_token",
        "generic_bearer",
        "hashicorp_vault_token",
        "doppler_service_token",
        "databricks_token",
        "heroku_api_key",
        "twilio_auth_token",
        "azure_conn_string",
        "gcp_service_account",
        "pypi_token",
        "docker_hub_token",
        "azure_sas_token",
        "gcp_api_key",
        "twitch_oauth",
        "discord_bot_token",
        "telegram_bot_token",
        "snowflake_account_key",
        "age_secret_key",
        "tailscale_key",
        "vercel_token",
        "linear_api_key",
        "openai_api_key",
        "anthropic_api_key",
        "generic_api_key_pattern",
        "jwt_token",
    }
    if pattern_type == "env_var" or file_type == "dotenv":
        return f"Replace with `${{{env_var}}}` and inject via keeper-manifest run"
    if pattern_type == "pem_private_key":
        return "Store in KSM as a `keyPair` record type, inject via keeper-manifest run"
    if pattern_type in {"aws_access_key", "aws_secret_key"}:
        return "Rotate key, store new values in KSM `login` record"
    if pattern_type in provider_tokens:
        return "Store in KSM `login` record, revoke the exposed key"
    return "Store in KSM, update code to use keeper-manifest run or KSM SDK"


# ── Core data model ───────────────────────────────────────────────────────────


@dataclass
class CredentialCandidate:
    """A single credential value detected in a source file."""

    file: Path
    line_number: int
    key_name: str  # variable / field name
    value_preview: str  # first 4 chars + "***" - NEVER the full value
    confidence: float  # 0.0 - 1.0
    pattern_type: str  # "env_var", "hardcoded", "pem_key", "aws_key", etc.
    file_type: str  # "dotenv", "shell", "python", "yaml", etc.
    context: str  # surrounding line with value redacted
    severity: str  # "CRITICAL", "HIGH", "MEDIUM"
    col: int = 0  # 0-indexed column of the key start
    remediation: str = ""

    # Suggested naming for the KSM record and env var
    suggested_uid_ref: str = ""  # e.g. "vault.migrated.database-password"
    suggested_title: str = ""  # e.g. "My App / Database Password"
    suggested_env_var: str = ""  # e.g. "DATABASE_PASSWORD"
    _explicit_uid_ref: bool = field(default=False, init=False, repr=False, compare=False)
    _explicit_env_var: bool = field(default=False, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if any(character in self.key_name for character in ("\n", "\r", "\x00")):
            raise ValueError("source key contains unsupported control characters")
        had_uid_ref = bool(self.suggested_uid_ref)
        had_env_var = bool(self.suggested_env_var)
        if not had_uid_ref:
            slug = re.sub(r"[^a-z0-9]+", "-", self.key_name.lower()).strip("-") or "secret"
            base_ref = f"vault.migrated.{slug}"
            if len(base_ref) > 128:
                suffix = hashlib.sha256(self.key_name.encode("utf-8")).hexdigest()[:12]
                prefix = base_ref[: 128 - 1 - len(suffix)].rstrip("._:-") or "vault.migrated"
                base_ref = f"{prefix}.{suffix}"
            self.suggested_uid_ref = base_ref
        if not self.suggested_title:
            title_name = re.sub(r"[_\-]+", " ", self.key_name).title()
            self.suggested_title = f"Migrated / {title_name}"
        if not had_env_var:
            self.suggested_env_var = re.sub(r"[^A-Za-z0-9_]", "_", self.key_name.upper())
            if not self.suggested_env_var or self.suggested_env_var[0].isdigit():
                self.suggested_env_var = "_" + self.suggested_env_var
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.suggested_env_var) is None:
            raise ValueError("suggested environment variable name is not a valid identifier")
        if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", self.suggested_uid_ref) is None:
            raise ValueError("suggested uid reference is not a safe identifier")
        self._explicit_uid_ref = had_uid_ref
        self._explicit_env_var = had_env_var
        if not self.remediation:
            self.remediation = _remediation_for(
                self.pattern_type,
                self.key_name,
                self.file_type,
                self.suggested_env_var,
            )


# ── Per-type scanning logic ───────────────────────────────────────────────────


class _FileScanner:
    """Stateless helper - scan one file and yield CredentialCandidates."""

    def __init__(
        self,
        path: Path,
        file_type: str,
        min_confidence: float,
        context_path: Path | None = None,
        pinned_root: km_fs.WorkspaceRoot | None = None,
        root_dir: Path | None = None,
    ) -> None:
        self.path = path
        self.file_type = file_type
        self.min_confidence = min_confidence
        self.context_path = context_path if context_path is not None else path
        self.pinned_root = pinned_root
        self.root_dir = root_dir
        self.results: list[CredentialCandidate] = []

    def scan(self) -> list[CredentialCandidate]:
        try:
            if is_symlink_or_junction(self.path):
                return []
            if self.pinned_root is not None and self.root_dir is not None:
                rel = self.path.relative_to(self.root_dir)
                raw = km_fs.read_bytes(
                    self.pinned_root,
                    rel,
                    max_bytes=_MAX_SCAN_FILE_BYTES,
                    label="migration scan file",
                    limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
                )
            else:
                with km_fs.WorkspaceRoot(self.path.parent, label="migration scan file root") as wr:
                    raw = km_fs.read_bytes(
                        wr,
                        self.path.name,
                        max_bytes=_MAX_SCAN_FILE_BYTES,
                        label="migration scan file",
                        limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
                    )
            text = raw.decode("utf-8", errors="ignore")
        except Exception:  # noqa: BLE001 - intentional broad catch: unreadable file probe
            return []

        lines = text.splitlines()
        for i, line in enumerate(lines, start=1):
            # Defence in depth against pattern backtracking on hostile input: a
            # credential assignment fits well inside this bound, whereas a single
            # multi-megabyte line exists only to burn CPU. Truncate rather than skip
            # so a long minified line is still scanned at its start.
            self._scan_line(line[:_MAX_SCAN_LINE_CHARS], i)
        return self.results

    def _scan_line(self, line: str, lineno: int) -> None:
        stripped = line.strip()
        # Skip comments and empty lines (-- must be followed by space to be a SQL comment)
        if not stripped:
            return
        if stripped.startswith(("#", "//", "/*", "*", ";")):
            return
        if stripped.startswith("-- ") or stripped == "--":  # SQL comment only
            return

        collected: list[tuple[CredentialCandidate, str, tuple[int, int]]] = []
        covered_spans: list[tuple[int, int]] = []

        def _overlaps(span: tuple[int, int]) -> bool:
            return any(not (span[1] <= s[0] or span[0] >= s[1]) for s in covered_spans)

        for fn in (
            self._find_env_assignments,
            self._find_dict_keys,
            self._find_yaml_key,
            self._find_ini_key,
            self._find_high_confidence_patterns,
        ):
            for cand, raw_secret, span in fn(line, lineno):
                if _overlaps(span):
                    continue
                covered_spans.append(span)
                collected.append((cand, raw_secret, span))

        if not collected:
            return

        # Redact EVERY detected secret on this line before storing context on any candidate.
        redacted_line = line
        for cand, _secret, span in collected:
            if cand.pattern_type == "pem_private_key":
                header = line[span[0] : span[1]]
                redacted_line = f"{header} ***REDACTED***"
                break
        else:
            secrets_by_len = sorted(
                {secret for _cand, secret, _span in collected if secret},
                key=len,
                reverse=True,
            )
            for secret in secrets_by_len:
                preview = (secret[:4] + "***") if len(secret) > 4 else "***"
                redacted_line = redacted_line.replace(secret, preview)
        clean_context = redacted_line.strip()

        for cand, _secret, _span in sorted(collected, key=lambda item: item[0].col):
            cand.context = clean_context
            if cand.confidence >= self.min_confidence:
                self.results.append(cand)

    # ── Strategies ────────────────────────────────────────────────────────────

    # Matches: KEY=VALUE or export KEY=VALUE or KEY="VALUE" without clipping dotted/dashed keys
    _ENV_RE = re.compile(
        r"(?<![A-Za-z0-9_.\-])(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*)"
        r"""(?:"([^"\\]{4,}(?:\\.[^"\\]*)*)"|'([^']{4,})'|([^\s#'";]{4,}))"""
    )

    def _find_env_assignments(
        self, line: str, lineno: int
    ) -> list[tuple[CredentialCandidate, str, tuple[int, int]]]:
        found: list[tuple[CredentialCandidate, str, tuple[int, int]]] = []
        for m in self._ENV_RE.finditer(line):
            key = m.group(1)
            value = m.group(2) or m.group(3) or m.group(4) or ""
            cand = self._evaluate(key, value, lineno, "env_var", line, col=m.start(1))
            if cand is not None:
                found.append((cand, value.strip(), (m.start(1), m.end())))
        return found

    # Matches: "key": "value" (JSON / Python dict)
    _DICT_RE = re.compile(
        r"""['"]([\w_\-]+)['"]\s*:\s*(?:"([^"\\]{4,}(?:\\.[^"\\]*)*)"|'([^']{4,})')"""
    )

    def _find_dict_keys(
        self, line: str, lineno: int
    ) -> list[tuple[CredentialCandidate, str, tuple[int, int]]]:
        found: list[tuple[CredentialCandidate, str, tuple[int, int]]] = []
        for m in self._DICT_RE.finditer(line):
            key = m.group(1)
            value = m.group(2) or m.group(3) or ""
            cand = self._evaluate(key, value, lineno, "dict_value", line, col=m.start(1))
            if cand is not None:
                found.append((cand, value.strip(), (m.start(1), m.end())))
        return found

    # Matches: key: value (YAML)
    _YAML_RE = re.compile(r"^(\s*)([\w_\-]+)\s*:\s+(.{4,})$")

    def _find_yaml_key(
        self, line: str, lineno: int
    ) -> list[tuple[CredentialCandidate, str, tuple[int, int]]]:
        m = self._YAML_RE.match(line)
        if not m:
            return []
        key = m.group(2)
        raw_val = m.group(3).strip().strip("\"'")
        if raw_val.startswith(("{", "[", "|", ">")):
            return []
        cand = self._evaluate(key, raw_val, lineno, "yaml_value", line, col=m.start(2))
        if cand is None:
            return []
        return [(cand, raw_val.strip(), (m.start(2), m.end()))]

    # Matches: key = value (INI / properties)
    _INI_RE = re.compile(r"^([A-Za-z_][\w_\.\-]*)\s*=\s*(.{4,})$")

    def _find_ini_key(
        self, line: str, lineno: int
    ) -> list[tuple[CredentialCandidate, str, tuple[int, int]]]:
        m = self._INI_RE.match(line)
        if not m:
            return []
        key = m.group(1)
        value = m.group(2).strip().strip("\"'")
        cand = self._evaluate(key, value, lineno, "ini_value", line, col=m.start(1))
        if cand is None:
            return []
        return [(cand, value.strip(), (m.start(1), m.end()))]

    _HIGH_CONF_INLINE_RE = re.compile(r"""(?:"|')([A-Za-z0-9+/=_\-\.]{20,})(?:"|')""")

    def _find_high_confidence_patterns(
        self, line: str, lineno: int
    ) -> list[tuple[CredentialCandidate, str, tuple[int, int]]]:
        """Detect known API-key / token patterns regardless of key name."""
        found: list[tuple[CredentialCandidate, str, tuple[int, int]]] = []
        used_spans: list[tuple[int, int]] = []
        for pattern_name, pattern in _HIGH_CONFIDENCE_PATTERNS:
            if pattern_name == "vercel_token" and "vercel" not in line.lower():
                continue
            for m in pattern.finditer(line):
                span = (m.start(), m.end())
                if any(not (span[1] <= s[0] or span[0] >= s[1]) for s in used_spans):
                    continue
                if pattern_name == "pem_private_key":
                    cand = CredentialCandidate(
                        file=self.path,
                        line_number=lineno,
                        key_name="private_key",
                        value_preview="-----***",
                        confidence=0.99,
                        pattern_type=pattern_name,
                        file_type=self.file_type,
                        context=f"{m.group(0)} ***REDACTED***",
                        severity="CRITICAL",
                        col=m.start(),
                    )
                    used_spans.append(span)
                    found.append((cand, "", span))
                    continue

                matched_value = m.group(0)
                value = matched_value
                for qm in self._HIGH_CONF_INLINE_RE.finditer(line):
                    if qm.start() <= m.start() and qm.end() >= m.end() and len(qm.group(1)) >= 8:
                        value = qm.group(1)
                        span = (qm.start(), qm.end())
                        break

                prefix = line[: span[0]]
                key_matches = list(re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|:)\s*$", prefix))
                if key_matches:
                    km = key_matches[-1]
                    key = km.group(1)
                    col = km.start(1)
                    span = (col, span[1])
                else:
                    key = (
                        f"{pattern_name.upper()}_{m.start() + 1}"
                        if len(found) > 0
                        else pattern_name.upper()
                    )
                    col = m.start()

                candidate = self._evaluate(key, value, lineno, pattern_name, line, col=col)
                if candidate:
                    boosted = replace(
                        candidate,
                        confidence=min(1.0, candidate.confidence + 0.2),
                        severity="CRITICAL",
                        pattern_type=pattern_name,
                        remediation=_remediation_for(
                            pattern_name,
                            candidate.key_name,
                            candidate.file_type,
                            candidate.suggested_env_var,
                        ),
                    )
                    boosted._explicit_uid_ref = False
                    boosted._explicit_env_var = False
                    used_spans.append(span)
                    found.append((boosted, value.strip(), span))
        return found

    # ── Evaluation ────────────────────────────────────────────────────────────

    def _evaluate(
        self,
        key: str,
        value: str,
        lineno: int,
        pattern_type: str,
        raw_line: str,
        *,
        col: int = 0,
    ) -> CredentialCandidate | None:
        key_lower = key.lower().replace("-", "_")

        # Skip if key is explicitly safe
        if key_lower in _SAFE_KEY_NAMES:
            return None

        # Skip boring keys
        if not SENSITIVE_KEY_RE.search(key_lower):
            # Still check if value is a known high-confidence pattern
            is_high_conf = any(
                _high_confidence_matches(name, p, value, raw_line)
                for name, p in _HIGH_CONFIDENCE_PATTERNS
            )
            if not is_high_conf:
                return None
            confidence = 0.7
            severity = "HIGH"
        else:
            confidence = 0.8
            severity = "HIGH"

        # Check value
        value = value.strip()
        if not value or len(value) < _MIN_VALUE_LENGTH:
            return None
        if value.lower() in _BENIGN_VALUES:
            return None
        if _ENV_REF_VALUE_RE.match(value):
            return None
        if _TEMPLATE_PLACEHOLDER_RE.match(value):
            return None
        # Skip placeholder-looking values
        if re.match(r"^\$\{?[A-Z_]+\}?$", value):  # ${ENV_VAR} or $ENV_VAR
            return None
        if value.startswith(("{{", "%(", "env:", "ksm:", "vault:")):
            return None
        if re.match(r"^vault\.migrated\.", value):
            return None

        # Check for known high-confidence patterns
        effective_pattern_type = pattern_type
        for high_pattern_name, pat in _HIGH_CONFIDENCE_PATTERNS:
            if _high_confidence_matches(high_pattern_name, pat, value, raw_line):
                confidence = min(1.0, confidence + 0.15)
                severity = "CRITICAL"
                effective_pattern_type = high_pattern_name
                break

        if _is_low_signal_path(self.context_path):
            confidence = max(0.0, confidence - 0.3)

        # Build context with value redacted
        preview = (value[:4] + "***") if len(value) > 4 else "***"
        context = raw_line.replace(value, preview)

        return CredentialCandidate(
            file=self.path,
            line_number=lineno,
            key_name=key,
            value_preview=preview,
            confidence=confidence,
            pattern_type=effective_pattern_type,
            file_type=self.file_type,
            context=context.strip(),
            severity=severity,
            col=col,
        )


# ── Public API ────────────────────────────────────────────────────────────────

# Files and directories to ignore by default
DEFAULT_IGNORE_PATTERNS: tuple[str, ...] = (
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    "*.pyc",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    ".yarn",
    "vendor",
    ".vendor",
    "*.min.js",
    "*.bundle.js",
    ".venv",
    "venv",
    "env",
    ".env.example",
    ".env.sample",
    "dist",
    "build",
    "target",
    ".tox",
    "*.lock",
    "poetry.lock",
    "package-lock.json",
    "yarn.lock",
    # Already-migrated artifacts
    "ksm-migration",
    "ksm-env.sh",
    "ksm_init.py",
)

# Extensions to skip entirely (binary / generated)
_SKIP_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".svg",
        ".ico",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".zip",
        ".tar",
        ".gz",
        ".bz2",
        ".xz",
        ".7z",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".whl",
        ".egg",
        ".class",
        ".jar",
        ".war",
        ".mp3",
        ".mp4",
        ".avi",
        ".mov",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".pyc",
        ".pyd",
        ".pyo",
    }
)

# Max file size to scan (10 MB)
_MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024
# Per-line ceiling for pattern matching. Files are capped at 10 MiB but had no line
# bound, so one enormous line could be fed to every pattern in the list.
_MAX_SCAN_LINE_CHARS = 4096


def _is_relative_to(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _resolve_scan_path(path: Path | str, *, allow_wide_scan: bool) -> Path:
    # path-traversal guard: collapse symlinks and parent references before scanning.
    scan_root = Path(path).resolve()
    if not scan_root.is_dir():
        return scan_root

    home = Path.home().resolve()
    if not allow_wide_scan and (scan_root.parent == scan_root or scan_root == home):
        raise ValueError(f"refusing wide scan of {scan_root}; pass --allow-wide-scan to override")

    cwd = Path.cwd().resolve()
    if scan_root != cwd and _is_relative_to(cwd, scan_root):
        _LOG.warning(
            "migrate.scanner.wide_scan",
            extra={"scan_root": str(scan_root), "cwd": str(cwd)},
        )
    return scan_root


def _high_confidence_matches(
    pattern_name: str,
    pattern: re.Pattern[str],
    value: str,
    raw_line: str,
) -> bool:
    if pattern_name == "vercel_token" and "vercel" not in raw_line.lower():
        return False
    return bool(pattern.search(value) or pattern.search(raw_line))


def _load_keeperignore(root: Path) -> tuple[str, ...]:
    """Load patterns from .keeperignore file in root, if it exists."""
    keeperignore = root / ".keeperignore"
    if is_symlink_or_junction(keeperignore) or not keeperignore.is_file():
        return ()
    try:
        with km_fs.WorkspaceRoot(root, label="migration ignore root") as wr:
            raw = km_fs.read_bytes(
                wr,
                ".keeperignore",
                max_bytes=_MAX_KEEPERIGNORE_BYTES,
                label=".keeperignore",
                limit_name="KEEPER_MANIFEST_MIGRATE_MAX_FILE_BYTES",
            )
    except Exception:  # noqa: BLE001 - intentional broad catch: ignore unreadable/oversized ignore file
        return ()
    patterns: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            patterns.append(line)
    return tuple(patterns)


def scan_path(
    path: Path | str,
    *,
    ignore_patterns: tuple[str, ...] = DEFAULT_IGNORE_PATTERNS,
    min_confidence: float = 0.6,
    allow_wide_scan: bool = False,
) -> list[CredentialCandidate]:
    """Recursively scan *path* for credentials.

    Args:
        path: File or directory to scan.
        ignore_patterns: Glob-style patterns to skip.
        min_confidence: Minimum confidence score (0-1) to include in results.
        allow_wide_scan: Permit scanning the filesystem root or home directory.

    Returns:
        List of :class:`CredentialCandidate`, sorted by (file, line_number).
    """
    path = Path(path)
    if is_symlink_or_junction(path):
        return []
    path = _resolve_scan_path(path, allow_wide_scan=allow_wide_scan)
    candidates: list[CredentialCandidate] = []

    root = path if path.is_dir() else path.parent
    combined_ignore = ignore_patterns + _load_keeperignore(root)

    try:
        pinned_root = km_fs.WorkspaceRoot(root, label="migration scan root")
    except (OSError, ValueError):
        return []
    with pinned_root:
        if path.is_file():
            if not _should_ignore(path, root, combined_ignore):
                candidates.extend(
                    scan_file(
                        path,
                        min_confidence=min_confidence,
                        _pinned_root=pinned_root,
                        _root_dir=root,
                    )
                )
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if is_symlink_or_junction(child):
                    continue
                if child.is_file() and not _should_ignore(child, path, combined_ignore):
                    try:
                        context_path = child.relative_to(path)
                    except ValueError:
                        context_path = child
                    candidates.extend(
                        scan_file(
                            child,
                            min_confidence=min_confidence,
                            _context_path=context_path,
                            _pinned_root=pinned_root,
                            _root_dir=root,
                        )
                    )
    return sorted(candidates, key=lambda c: (str(c.file), c.line_number, c.col))


def scan_file(
    path: Path | str,
    *,
    min_confidence: float = 0.6,
    _context_path: Path | None = None,
    _pinned_root: km_fs.WorkspaceRoot | None = None,
    _root_dir: Path | None = None,
) -> list[CredentialCandidate]:
    """Scan a single file for credentials."""
    path = Path(path)
    if is_symlink_or_junction(path) or not path.is_file():
        return []
    root = path.parent
    keeperignore = _load_keeperignore(root)
    if keeperignore and _should_ignore(path, root, keeperignore):
        return []
    if path.suffix.lower() in _SKIP_EXTENSIONS:
        return []
    try:
        if path.stat().st_size > _MAX_FILE_SIZE_BYTES:
            return []
    except OSError:
        return []

    file_type = detect_file_type(path)
    if _context_path is None:
        _context_path = path if not path.is_absolute() else Path(path.name)
    scanner = _FileScanner(
        path,
        file_type,
        min_confidence,
        _context_path,
        pinned_root=_pinned_root,
        root_dir=_root_dir,
    )
    return scanner.scan()


def _should_ignore(path: Path, root: Path, patterns: tuple[str, ...]) -> bool:
    """Return True if path should be skipped.

    Only the *relative* parts of *path* against *root* are checked against the
    ignore patterns - checking the absolute path's parts would falsely match
    fixture/temporary directories above the scan root (e.g. pytest tmp dirs
    named ``test_*``).
    """
    import fnmatch

    try:
        rel_path = path.relative_to(root)
    except ValueError:
        return False
    rel = rel_path.as_posix()
    for part in rel_path.parts:
        for pattern in patterns:
            if pattern.endswith("/") and part == pattern.rstrip("/"):
                return True
            if fnmatch.fnmatch(part, pattern):
                return True
    for pattern in patterns:
        if pattern.endswith("/"):
            prefix = pattern.rstrip("/")
            if rel == prefix or rel.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(path.name, pattern):
            return True
    if path.suffix.lower() in _SKIP_EXTENSIONS:
        return True
    return False


def group_by_file(
    candidates: list[CredentialCandidate],
) -> dict[Path, list[CredentialCandidate]]:
    """Group candidates by source file."""
    groups: dict[Path, list[CredentialCandidate]] = {}
    for c in candidates:
        groups.setdefault(c.file, []).append(c)
    return groups


def deduplicate(candidates: list[CredentialCandidate]) -> list[CredentialCandidate]:
    """Remove duplicate candidates (same key name across multiple files → one record)."""
    seen_keys: set[str] = set()
    unique: list[CredentialCandidate] = []
    for c in candidates:
        norm_key = c.key_name.upper().replace("-", "_")
        if norm_key not in seen_keys:
            seen_keys.add(norm_key)
            unique.append(c)
    return unique
