"""Credential scanner for arbitrary codebases.

Detects hardcoded secrets, env-var assignments, and API key patterns
across all common file types.  Values are NEVER stored in full — only
the first 4 characters are kept for identification purposes.

Public API
──────────
  scan_path(path, *, ignore_patterns, min_confidence)
      Recursively scan a file or directory.  Returns list[CredentialCandidate].

  scan_file(path, *, min_confidence)
      Scan a single file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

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
    r"encryption|credential|credential[_\-]?key"
    r")",
    re.IGNORECASE,
)

# Keys that look sensitive but aren't
_SAFE_KEY_NAMES = frozenset({
    "password_policy", "password_policy_id", "token_expires", "token_ttl",
    "token_type", "auth_method", "auth_type", "key_name", "key_alias",
    "key_id", "secret_path", "secret_name", "secret_ref", "secret_key_ref",
    "credential_ref", "password_ksm_ref", "password_env_ref",
    "api_key_name", "api_version", "key_prefix", "token_endpoint",
    "signing_algorithm", "encryption_algorithm",
})

# ── Value patterns ─────────────────────────────────────────────────────────────

# Known high-confidence secret patterns
_HIGH_CONFIDENCE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pem_private_key",    re.compile(r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE|ENCRYPTED) KEY-----", re.IGNORECASE)),
    ("aws_access_key",     re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,}\b")),
    ("aws_secret_key",     re.compile(r"\b[A-Za-z0-9/+]{40}\b")),          # 40-char base64
    ("stripe_key",         re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{20,}\b")),
    ("github_token",       re.compile(r"\bghp_[0-9a-zA-Z]{36}\b")),
    ("gitlab_token",       re.compile(r"\bglpat-[0-9a-zA-Z\-]{20}\b")),
    ("sendgrid_key",       re.compile(r"\bSG\.[0-9a-zA-Z\-_]{22}\.[0-9a-zA-Z\-_]{43}\b")),
    ("jwt_token",          re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("slack_token",        re.compile(r"\bxox[baprs]-[0-9a-zA-Z\-]{10,}\b")),
    ("npm_token",          re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("generic_bearer",     re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.]{20,}\b")),
]

# Minimum length for a value to be considered potentially secret
_MIN_VALUE_LENGTH = 8

# Values that are obviously not secrets despite matching key-name heuristics
_BENIGN_VALUES = frozenset({
    "true", "false", "null", "none", "yes", "no", "on", "off",
    "localhost", "127.0.0.1", "0.0.0.0", "::1",
    "changeme", "replace_me", "todo", "fixme", "example",
    "your-password-here", "your-secret-here",
    "", "placeholder", "undefined", "tbd",
})


# ── File type detection ───────────────────────────────────────────────────────

def detect_file_type(path: Path) -> str:
    """Return a canonical file-type string for routing to the right transformer."""
    name = path.name.lower()
    suffix = path.suffix.lower()

    # .env files (all variants)
    if name in (".env", ".envrc") or name.startswith(".env."):
        return "dotenv"
    # Docker Compose
    if name in ("docker-compose.yml", "docker-compose.yaml",
                 "compose.yml", "compose.yaml"):
        return "docker_compose"
    # GitHub Actions
    if ".github/workflows" in str(path) and suffix in (".yml", ".yaml"):
        return "github_actions"
    # Kubernetes (best-effort: kind: Secret check happens in scanner)
    if suffix in (".yml", ".yaml") and _looks_like_k8s(path):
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
        content = path.read_text(encoding="utf-8", errors="ignore")[:512]
        return "kind: Secret" in content or "kind:Secret" in content
    except Exception:
        return False


# ── Core data model ───────────────────────────────────────────────────────────

@dataclass
class CredentialCandidate:
    """A single credential value detected in a source file."""

    file: Path
    line_number: int
    key_name: str          # variable / field name
    value_preview: str     # first 4 chars + "***" — NEVER the full value
    confidence: float      # 0.0 – 1.0
    pattern_type: str      # "env_var", "hardcoded", "pem_key", "aws_key", etc.
    file_type: str         # "dotenv", "shell", "python", "yaml", etc.
    context: str           # surrounding line with value redacted
    severity: str          # "CRITICAL", "HIGH", "MEDIUM"

    # Suggested naming for the KSM record and env var
    suggested_uid_ref: str = ""    # e.g. "vault.migrated.database-password"
    suggested_title: str = ""      # e.g. "My App / Database Password"
    suggested_env_var: str = ""    # e.g. "DATABASE_PASSWORD"

    def __post_init__(self) -> None:
        if not self.suggested_uid_ref:
            slug = re.sub(r"[^a-z0-9]+", "-", self.key_name.lower()).strip("-")
            self.suggested_uid_ref = f"vault.migrated.{slug}"
        if not self.suggested_title:
            title_name = re.sub(r"[_\-]+", " ", self.key_name).title()
            self.suggested_title = f"Migrated / {title_name}"
        if not self.suggested_env_var:
            self.suggested_env_var = self.key_name.upper()


# ── Per-type scanning logic ───────────────────────────────────────────────────

class _FileScanner:
    """Stateless helper — scan one file and yield CredentialCandidates."""

    def __init__(self, path: Path, file_type: str, min_confidence: float) -> None:
        self.path = path
        self.file_type = file_type
        self.min_confidence = min_confidence
        self.results: list[CredentialCandidate] = []

    def scan(self) -> list[CredentialCandidate]:
        try:
            text = self.path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []

        lines = text.splitlines()
        for i, line in enumerate(lines, start=1):
            self._scan_line(line, i)
        return self.results

    def _scan_line(self, line: str, lineno: int) -> None:
        stripped = line.strip()
        # Skip comments and empty lines (-- must be followed by space to be a SQL comment)
        if not stripped:
            return
        if stripped.startswith(("#", "//", "/*", "*", ";")):
            return
        if stripped.startswith("-- ") or stripped == "--":   # SQL comment only
            return

        # Try each scanner strategy
        for fn in (
            self._try_env_assignment,
            self._try_dict_key,
            self._try_yaml_key,
            self._try_ini_key,
            self._try_high_confidence_pattern,
        ):
            result = fn(line, lineno)
            if result and result.confidence >= self.min_confidence:
                self.results.append(result)
                return  # one candidate per line is enough

    # ── Strategies ────────────────────────────────────────────────────────────

    # Matches: KEY=VALUE or export KEY=VALUE or KEY="VALUE"
    _ENV_RE = re.compile(
        r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*=\s*)"
        r"""(?:"([^"\\]{4,}(?:\\.[^"\\]*)*)"|'([^']{4,})'|([^\s#'"]{4,}))"""
    )

    def _try_env_assignment(self, line: str, lineno: int) -> CredentialCandidate | None:
        m = self._ENV_RE.search(line)
        if not m:
            return None
        key = m.group(1)
        value = m.group(2) or m.group(3) or m.group(4) or ""
        return self._evaluate(key, value, lineno, "env_var", line)

    # Matches: "key": "value" (JSON / Python dict)
    _DICT_RE = re.compile(
        r"""['"]([\w_\-]+)['"]\s*:\s*(?:"([^"\\]{4,}(?:\\.[^"\\]*)*)"|'([^']{4,})')"""
    )

    def _try_dict_key(self, line: str, lineno: int) -> CredentialCandidate | None:
        m = self._DICT_RE.search(line)
        if not m:
            return None
        key = m.group(1)
        value = m.group(2) or m.group(3) or ""
        return self._evaluate(key, value, lineno, "dict_value", line)

    # Matches: key: value (YAML)
    _YAML_RE = re.compile(r"^(\s*)([\w_\-]+)\s*:\s+(.{4,})$")

    def _try_yaml_key(self, line: str, lineno: int) -> CredentialCandidate | None:
        m = self._YAML_RE.match(line)
        if not m:
            return None
        key = m.group(2)
        raw_val = m.group(3).strip().strip('"\'')
        if raw_val.startswith(("{", "[", "|", ">")):
            return None
        return self._evaluate(key, raw_val, lineno, "yaml_value", line)

    # Matches: key = value (INI / properties)
    _INI_RE = re.compile(r"^([A-Za-z_][\w_\.\-]*)\s*=\s*(.{4,})$")

    def _try_ini_key(self, line: str, lineno: int) -> CredentialCandidate | None:
        m = self._INI_RE.match(line)
        if not m:
            return None
        key = m.group(1)
        value = m.group(2).strip().strip('"\'')
        return self._evaluate(key, value, lineno, "ini_value", line)

    _HIGH_CONF_INLINE_RE = re.compile(
        r"""(?:"|')([A-Za-z0-9+/=_\-\.]{20,})(?:"|')"""
    )

    def _try_high_confidence_pattern(self, line: str, lineno: int) -> CredentialCandidate | None:
        """Detect known API-key / token patterns regardless of key name."""
        for pattern_name, pattern in _HIGH_CONFIDENCE_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue

            # PEM / private key header — the line itself is the credential indicator.
            if pattern_name == "pem_private_key":
                return CredentialCandidate(
                    file=self.path,
                    line_number=lineno,
                    key_name="private_key",
                    value_preview="-----***",
                    confidence=0.99,
                    pattern_type=pattern_name,
                    file_type=self.file_type,
                    context=line.strip(),
                    severity="CRITICAL",
                )

            # For other patterns, extract the matched value for preview
            matched_value = m.group(0)
            m2 = self._HIGH_CONF_INLINE_RE.search(line)
            value = m2.group(1) if m2 else matched_value
            if len(value) < 8:
                value = matched_value

            # Synthesize a key name from context
            key_m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|:)\s*", line)
            key = key_m.group(1) if key_m else pattern_name.upper()
            candidate = self._evaluate(key, value, lineno, pattern_name, line)
            if candidate:
                candidate = CredentialCandidate(
                    **{**candidate.__dict__,
                       "confidence": min(1.0, candidate.confidence + 0.2),
                       "severity": "CRITICAL",
                       "pattern_type": pattern_name}
                )
                return candidate
        return None

    # ── Evaluation ────────────────────────────────────────────────────────────

    def _evaluate(
        self, key: str, value: str, lineno: int, pattern_type: str, raw_line: str
    ) -> CredentialCandidate | None:
        key_lower = key.lower().replace("-", "_")

        # Skip if key is explicitly safe
        if key_lower in _SAFE_KEY_NAMES:
            return None

        # Skip boring keys
        if not SENSITIVE_KEY_RE.search(key_lower):
            # Still check if value is a known high-confidence pattern
            is_high_conf = any(p.search(value) for _, p in _HIGH_CONFIDENCE_PATTERNS)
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
        # Skip placeholder-looking values
        if re.match(r"^\$\{?[A-Z_]+\}?$", value):  # ${ENV_VAR} or $ENV_VAR
            return None
        if value.startswith(("{{", "%(", "env:", "ksm:", "vault:")):
            return None
        if re.match(r"^vault\.migrated\.", value):
            return None

        # Check for known high-confidence patterns
        for _, pat in _HIGH_CONFIDENCE_PATTERNS:
            if pat.search(value):
                confidence = min(1.0, confidence + 0.15)
                severity = "CRITICAL"
                break

        # Build context with value redacted
        preview = (value[:4] + "***") if len(value) > 4 else "***"
        context = raw_line.replace(value, preview)

        return CredentialCandidate(
            file=self.path,
            line_number=lineno,
            key_name=key,
            value_preview=preview,
            confidence=confidence,
            pattern_type=pattern_type,
            file_type=self.file_type,
            context=context.strip(),
            severity=severity,
        )


# ── Public API ────────────────────────────────────────────────────────────────

# Files and directories to ignore by default
DEFAULT_IGNORE_PATTERNS: tuple[str, ...] = (
    ".git", ".hg", ".svn",
    "__pycache__", "*.pyc", ".mypy_cache", ".ruff_cache",
    "node_modules", ".yarn", "vendor", ".vendor",
    "*.min.js", "*.bundle.js",
    ".venv", "venv", "env", ".env.example", ".env.sample",
    "dist", "build", "target", ".tox",
    "*.lock", "poetry.lock", "package-lock.json", "yarn.lock",
    # Already-migrated artifacts
    "ksm-migration", "ksm-env.sh", "ksm_init.py",
    # Test fixtures containing deliberate fake credentials
    "test_*", "tests/fixtures",
)

# Extensions to skip entirely (binary / generated)
_SKIP_EXTENSIONS: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z",
    ".exe", ".dll", ".so", ".dylib", ".whl", ".egg",
    ".class", ".jar", ".war",
    ".mp3", ".mp4", ".avi", ".mov",
    ".ttf", ".otf", ".woff", ".woff2",
    ".pyc", ".pyd", ".pyo",
})

# Max file size to scan (10 MB)
_MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024


def scan_path(
    path: Path | str,
    *,
    ignore_patterns: tuple[str, ...] = DEFAULT_IGNORE_PATTERNS,
    min_confidence: float = 0.6,
) -> list[CredentialCandidate]:
    """Recursively scan *path* for credentials.

    Args:
        path: File or directory to scan.
        ignore_patterns: Glob-style patterns to skip.
        min_confidence: Minimum confidence score (0–1) to include in results.

    Returns:
        List of :class:`CredentialCandidate`, sorted by (file, line_number).
    """
    path = Path(path)
    candidates: list[CredentialCandidate] = []

    if path.is_file():
        candidates.extend(scan_file(path, min_confidence=min_confidence))
    elif path.is_dir():
        for child in sorted(path.rglob("*")):
            if child.is_file() and not _should_ignore(child, path, ignore_patterns):
                candidates.extend(scan_file(child, min_confidence=min_confidence))
    return sorted(candidates, key=lambda c: (str(c.file), c.line_number))


def scan_file(
    path: Path | str,
    *,
    min_confidence: float = 0.6,
) -> list[CredentialCandidate]:
    """Scan a single file for credentials."""
    path = Path(path)
    if not path.is_file():
        return []
    if path.suffix.lower() in _SKIP_EXTENSIONS:
        return []
    try:
        if path.stat().st_size > _MAX_FILE_SIZE_BYTES:
            return []
    except OSError:
        return []

    file_type = detect_file_type(path)
    scanner = _FileScanner(path, file_type, min_confidence)
    return scanner.scan()


def _should_ignore(path: Path, root: Path, patterns: tuple[str, ...]) -> bool:
    """Return True if path should be skipped.

    Only the *relative* parts of *path* against *root* are checked against the
    ignore patterns — checking the absolute path's parts would falsely match
    fixture/temporary directories above the scan root (e.g. pytest tmp dirs
    named ``test_*``).
    """
    import fnmatch
    try:
        rel_path = path.relative_to(root)
    except ValueError:
        return False
    rel = str(rel_path)
    for part in rel_path.parts:
        for pattern in patterns:
            if fnmatch.fnmatch(part, pattern):
                return True
    for pattern in patterns:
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
