"""Single-owner environment-export validation and POSIX export rendering."""

from __future__ import annotations

import re
import shlex
import unicodedata

POSIX_ENV_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")

BLOCKED_EXPORT_ENV_NAMES: frozenset[str] = frozenset(
    {
        # Dynamic linker & loader injection
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_CONFIG_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "DYLD_FRAMEWORK_PATH",
        # Shell execution, lookup, and startup hooks
        "PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "PS4",
        "CDPATH",
        "PROMPT_COMMAND",
        "ZDOTDIR",
        "FPATH",
        "MAIL",
        "GLOBIGNORE",
        # Language runtimes & build tools
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONINSPECT",
        "PYTHONOPT",
        "PERL5OPT",
        "RUBYOPT",
        "NODE_OPTIONS",
        "CLASSPATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        # Git & SSH command execution / repo hijack
        "GIT_EXEC_PATH",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_EXTERNAL_DIFF",
        "GIT_ASKPASS",
        "GIT_TEMPLATE_DIR",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "SSH_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        "SUDO_ASKPASS",
        # Kubernetes, proxy, and TLS trust store hijack
        "KUBECONFIG",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "CURL_CA_BUNDLE",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        # GnuPG and AWS credential config redirects
        "GPG_TTY",
        "GNUPGHOME",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_CONFIG_FILE",
        # Docker & Compose hijacking
        "COMPOSE_FILE",
        "COMPOSE_PATH_SEPARATOR",
        "COMPOSE_PROJECT_NAME",
        "COMPOSE_PROFILES",
        "COMPOSE_ENV_FILES",
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "DOCKER_TLS_VERIFY",
        "DOCKER_CERT_PATH",
        "DOCKER_API_VERSION",
        # Interactive command execution hooks & pagers
        "EDITOR",
        "VISUAL",
        "PAGER",
        "MORE",
        "LESS",
        "LESSOPEN",
        "LESSCLOSE",
        "LV",
        "MANPAGER",
        "DELTA_PAGER",
        "BAT_PAGER",
        "GH_PAGER",
        "GH_EDITOR",
        "GH_BROWSER",
        "BROWSER",
    }
)

BLOCKED_EXPORT_ENV_PREFIXES: tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "BASH_FUNC_",
    "TF_CLI_ARGS",
    "GIT_",
    "DOCKER_",
    "COMPOSE_",
    "PYTHON",
    "PERL",
    "RUBY",
    "NODE_",
    "NPM_CONFIG_",
    "PIP_",
    "UV_",
    "CARGO_",
    "RUSTFLAGS",
    "GRADLE_OPTS",
    "MAVEN_OPTS",
)


def _normalize_for_policy(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold().upper()


def validate_export_var_name(name: str, *, context: str = "env export") -> str:
    """Validate that *name* is a safe ASCII POSIX identifier not blocked for shell export.

    Raises ``ValueError`` with a terminal-safe message on rejection and returns *name*
    unchanged on success.
    """
    if not isinstance(name, str) or not POSIX_ENV_NAME_RE.fullmatch(name):
        raise ValueError(f"refusing to export invalid environment variable name in {context}")
    normalized = _normalize_for_policy(name)
    if normalized in BLOCKED_EXPORT_ENV_NAMES or any(
        normalized.startswith(prefix) for prefix in BLOCKED_EXPORT_ENV_PREFIXES
    ):
        raise ValueError(
            f"refusing to export dangerous environment variable name {name!r} in {context}"
        )
    return name


def render_posix_export_line(
    name: str,
    value: str,
    *,
    context: str = "env export",
) -> str:
    """Validate *name* and render a single POSIX-safe ``export NAME='...'`` line."""
    checked_name = validate_export_var_name(name, context=context)
    if not isinstance(value, str):
        raise TypeError(f"export value for {checked_name!r} must be a string")
    if "\x00" in value:
        raise ValueError(f"refusing to export NUL byte in value for {checked_name!r}")
    return f"export {checked_name}={shlex.quote(value)}"


_ALLOWED_EVAL_PROVIDERS: frozenset[str] = frozenset({"mock", "commander"})


def render_keeper_manifest_env_eval(
    *,
    provider: str,
    manifest_path: str,
    reveal: bool = False,
) -> str:
    """Render a strict typed POSIX ``eval "$(keeper-manifest ... env --export)"`` line."""
    if not isinstance(provider, str) or provider not in _ALLOWED_EVAL_PROVIDERS:
        raise ValueError(f"unsupported env eval provider: {provider!r}")
    if not isinstance(manifest_path, str) or not manifest_path.strip():
        raise ValueError("manifest_path must be a non-empty string")
    if any(ch in manifest_path for ch in ("\x00", "\n", "\r")):
        raise ValueError("manifest_path must be a single line without NUL bytes")
    if not isinstance(reveal, bool):
        raise TypeError("reveal must be a bool")
    quoted_provider = shlex.quote(provider)
    quoted_manifest = shlex.quote(manifest_path)
    reveal_suffix = " --reveal" if reveal else ""
    return (
        f'eval "$(keeper-manifest --provider {quoted_provider} '
        f'env --manifest {quoted_manifest} --export{reveal_suffix})"'
    )


def render_ksm_env_eval_hint() -> str:
    """Return the fixed POSIX eval hint for loading a generated ``./ksm-env.sh`` helper."""
    return 'eval "$(./ksm-env.sh)"'


__all__ = [
    "BLOCKED_EXPORT_ENV_NAMES",
    "BLOCKED_EXPORT_ENV_PREFIXES",
    "POSIX_ENV_NAME_RE",
    "render_keeper_manifest_env_eval",
    "render_ksm_env_eval_hint",
    "render_posix_export_line",
    "validate_export_var_name",
]
