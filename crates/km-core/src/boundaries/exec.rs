//! Centralized subprocess execution trust boundary.
//!
//! All production subprocess execution must pass through this module (enforced by
//! `scripts/rust_boundary_gate.py`). Guarantees:
//! - `TrustedExecutable` can only be constructed by `resolve_trusted_executable`
//!   after validating absolute path, non-temp/non-cwd/non-checkout location,
//!   symlink chain safety, and Unix owner + non-group/world-writable checks.
//! - Minimal scrubbed environment (`env_clear()` + explicit allowlist + denylist).
//! - Private owner-only `0700` empty working directory (`CwdPolicy::PrivateTempDir`)
//!   or caller-verified directory (`CwdPolicy::VerifiedDir`).
//! - Hard deadline with `kill()` + `wait()` (never leaves orphan zombies).
//! - Concurrent bounded stdout/stderr draining (prevents pipe deadlock and OOM).
//! - All stderr output and error messages scrubbed via `crate::redact_str`.

#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
#[cfg(unix)]
use std::os::unix::process::CommandExt as _;

use km_schema::KmError;

use crate::boundaries::fs::{PrivateTempDir, is_executable_file, is_symlink_or_reparse};
use crate::redact_str;

#[cfg(target_os = "macos")]
const DARWIN_TRUSTED_PREFIXES: &[&str] = &[
    "/opt/homebrew",
    "/usr/local",
    "/Library/Frameworks/Python.framework",
];
#[cfg(target_os = "macos")]
const DARWIN_ADMIN_GIDS: &[u32] = &[0, 80];

const HOMEBREW_ROOTS: &[&str] = &["/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"];
const HOMEBREW_MANAGED_SUBDIRS: &[&str] = &["bin", "opt", "Cellar", "sbin", "libexec"];

pub const DEFAULT_MINIMAL_ENV_ALLOWLIST: &[&str] = &[
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYSTEMROOT",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
];

/// Opaque, validated executable path. Private field ensures callers cannot bypass
/// `resolve_trusted_executable`.
#[derive(Debug, Clone)]
pub struct TrustedExecutable {
    path: PathBuf,
}

impl TrustedExecutable {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[derive(Debug, Clone)]
pub enum CwdPolicy {
    /// Create a fresh owner-only `0700` empty directory and remove it on exit.
    PrivateTempDir,
    /// Caller-supplied verified directory (e.g., git repo dir or verified terraform workdir).
    VerifiedDir(PathBuf),
}

#[derive(Debug, Clone)]
pub struct EnvPolicy {
    /// Environment variable names copied from the current process if not blocked.
    pub allowlist: Vec<String>,
    /// Explicit `(key, value)` pairs injected after scrubbing (checked against `denylist_prefixes` / blocked keys).
    pub extra: Vec<(String, String)>,
    /// Additional prefixes to block beyond the built-in dangerous env list.
    pub denylist_prefixes: Vec<String>,
    /// If true, rebuild a safe `PATH` containing the exe parent and trusted absolute dirs.
    pub include_safe_path: bool,
    /// If true, preserve `env` vars from current process except blocked ones (operator `run` only).
    pub inherit_non_blocked: bool,
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            allowlist: DEFAULT_MINIMAL_ENV_ALLOWLIST
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            extra: Vec::new(),
            denylist_prefixes: Vec::new(),
            include_safe_path: false,
            inherit_non_blocked: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExecRequest<'a> {
    pub exe: &'a TrustedExecutable,
    pub arg0_override: Option<&'a str>,
    pub args: Vec<String>,
    pub stdin_bytes: Option<&'a [u8]>,
    pub env: EnvPolicy,
    pub cwd: CwdPolicy,
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub status: Option<i32>,
    pub timed_out: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub stdout: Vec<u8>,
    pub stderr_redacted: String,
}

/// Built-in denylist of loader/shell/interpreter/exec-escalation environment variables.
pub fn is_blocked_env_key(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    up.starts_with("LD_")
        || up.starts_with("DYLD_")
        || up.starts_with("PYTHON")
        || up.starts_with("GIT_CONFIG_")
        || up.starts_with("TF_CLI_CONFIG")
        || up.starts_with("TF_DATA_DIR")
        || matches!(
            up.as_str(),
            "BASH_ENV"
                | "ENV"
                | "IFS"
                | "CDPATH"
                | "SHELLOPTS"
                | "BASHOPTS"
                | "PS4"
                | "NODE_OPTIONS"
                | "PERL5OPT"
                | "PERL5LIB"
                | "RUBYOPT"
                | "RUBYLIB"
                | "SSH_ASKPASS"
                | "SSH_AUTH_SOCK"
                | "KEEPER_MANIFEST_ALLOW_TERRAFORM_EXEC"
                | "KEEPER_MANIFEST_ALLOW_KUBECTL_EXEC"
                | "GLIBC_TUNABLES"
                | "GCONV_PATH"
        )
}

pub fn normalize_lexical_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Prefix(pre) => out.push(pre.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

pub fn path_within_any_root(candidate: &Path, roots: &[PathBuf]) -> bool {
    roots
        .iter()
        .any(|r| candidate == r || candidate.starts_with(r))
}

#[cfg(unix)]
fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Collect untrusted temp, cwd, git-checkout, and caller-specified roots.
pub fn collect_untrusted_roots(extra: &[&Path]) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push = |p: &Path| {
        if p.as_os_str().is_empty() || !p.is_absolute() {
            return;
        }
        let lex = normalize_lexical_path(p);
        if lex.parent().is_some() && !roots.contains(&lex) {
            roots.push(lex);
        }
        if let Ok(canon) = std::fs::canonicalize(p) {
            if canon.parent().is_some() && !roots.contains(&canon) {
                roots.push(canon);
            }
        }
    };

    let td = std::env::temp_dir();
    push(&td);
    #[cfg(unix)]
    for sys_tmp in ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"] {
        push(Path::new(sys_tmp));
    }
    if let Ok(cwd) = std::env::current_dir() {
        push(&cwd);
        for anc in normalize_lexical_path(&cwd).ancestors() {
            if anc.parent().is_none() {
                break;
            }
            if std::fs::symlink_metadata(anc.join(".git")).is_ok() {
                push(anc);
                break;
            }
        }
        if let Ok(canon_cwd) = std::fs::canonicalize(&cwd) {
            for anc in canon_cwd.ancestors() {
                if anc.parent().is_none() {
                    break;
                }
                if std::fs::symlink_metadata(anc.join(".git")).is_ok() {
                    push(anc);
                    break;
                }
            }
        }
    }
    for e in extra {
        push(e);
        for anc in normalize_lexical_path(e).ancestors() {
            if anc.parent().is_none() {
                break;
            }
            if std::fs::symlink_metadata(anc.join(".git")).is_ok() {
                push(anc);
                break;
            }
        }
    }
    roots
}

#[cfg(all(unix, any(target_os = "macos", test)))]
fn is_darwin_trusted_admin_path(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let lex = normalize_lexical_path(path);
        if !lex.is_absolute() {
            return false;
        }
        DARWIN_TRUSTED_PREFIXES
            .iter()
            .any(|prefix| lex.starts_with(Path::new(prefix)))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

/// Check whether `mode`/`gid` grants untrusted write permission.
///
/// World-writable (`0o002`) is always rejected on every platform (except sticky ancestor dirs
/// when `allow_sticky` is true). Group-writable (`0o020`) is allowed only on macOS inside
/// `/opt/homebrew`, `/usr/local`, or `/Library/Frameworks/Python.framework` when group is
/// `wheel` (0) or `admin` (80).
#[cfg(unix)]
fn is_mode_writable_untrusted(path: &Path, mode: u32, gid: u32, allow_sticky: bool) -> bool {
    if allow_sticky && (mode & 0o1000 != 0) {
        return false;
    }
    if mode & 0o002 != 0 {
        return true;
    }
    if mode & 0o020 != 0 {
        #[cfg(target_os = "macos")]
        {
            if is_darwin_trusted_admin_path(path) && DARWIN_ADMIN_GIDS.contains(&gid) {
                return false;
            }
        }
        let _ = (path, gid);
        return true;
    }
    false
}

#[cfg(unix)]
pub fn check_trusted_exec_file_and_ancestors(executable: &str, cur: &Path) -> Result<(), KmError> {
    let euid = current_euid();
    let sym_meta = std::fs::symlink_metadata(cur).map_err(|e| {
        KmError::capability(
            format!("cannot stat executable '{}': {}", redact_str(executable), redact_str(&e.to_string())),
            Some("check file permissions and that the binary is executable".to_string()),
        )
    })?;
    let sym_uid = sym_meta.uid();
    if sym_uid != 0 && sym_uid != euid {
        return Err(KmError::capability(
            format!("refusing executable owned by untrusted uid {sym_uid}: '{}'", redact_str(executable)),
            Some("ensure the executable is owned by root or the current user".to_string()),
        ));
    }
    if !sym_meta.file_type().is_symlink()
        && is_mode_writable_untrusted(cur, sym_meta.mode(), sym_meta.gid(), false)
    {
        return Err(KmError::capability(
            format!("refusing group/world-writable executable: '{}'", redact_str(executable)),
            Some("remove group/other write bits from the executable".to_string()),
        ));
    }
    if let Some(parent) = cur.parent() {
        for anc in parent.ancestors() {
            let meta = std::fs::metadata(anc).map_err(|e| {
                KmError::capability(
                    format!(
                        "cannot stat executable ancestor '{}': {}",
                        redact_str(&anc.to_string_lossy()),
                        redact_str(&e.to_string())
                    ),
                    Some("ensure all ancestor directories are accessible and trusted".to_string()),
                )
            })?;
            let uid = meta.uid();
            if uid != 0 && uid != euid {
                return Err(KmError::capability(
                    format!(
                        "refusing executable under untrusted-owner directory '{}' (uid {uid})",
                        redact_str(&anc.to_string_lossy())
                    ),
                    Some("ensure all ancestor directories are owned by root or the current user".to_string()),
                ));
            }
            if is_mode_writable_untrusted(anc, meta.mode(), meta.gid(), true) {
                return Err(KmError::capability(
                    format!(
                        "refusing executable under writable directory '{}'",
                        redact_str(&anc.to_string_lossy())
                    ),
                    Some("remove group/other write bits on ancestor directories".to_string()),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_trusted_exec_file_and_ancestors(_executable: &str, _cur: &Path) -> Result<(), KmError> {
    Ok(())
}

fn is_homebrew_managed_path(candidate: &Path, git_root: &Path) -> bool {
    let lex_root = normalize_lexical_path(git_root);
    let lex_cand = normalize_lexical_path(candidate);
    let matched_root = HOMEBREW_ROOTS.iter().find_map(|r| {
        let rp = Path::new(r);
        if lex_root == rp {
            Some(rp.to_path_buf())
        } else if let Ok(canon_r) = std::fs::canonicalize(rp) {
            if lex_root == canon_r {
                Some(canon_r)
            } else {
                None
            }
        } else {
            None
        }
    });
    let Some(brew_root) = matched_root else {
        return false;
    };
    let Ok(rel) = lex_cand.strip_prefix(&brew_root) else {
        return false;
    };
    rel.components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .is_some_and(|first| HOMEBREW_MANAGED_SUBDIRS.contains(&first))
}

fn check_single_exec_path(
    executable: &str,
    cur: &Path,
    untrusted_roots: &[PathBuf],
    allow_homebrew_git_root: bool,
) -> Result<(), KmError> {
    if path_within_any_root(cur, untrusted_roots) {
        return Err(KmError::capability(
            format!(
                "refusing executable inside untrusted directory (temp/cwd/checkout): '{}'",
                redact_str(executable)
            ),
            Some("install the executable in a trusted system directory".to_string()),
        ));
    }
    for anc in cur.ancestors() {
        if anc.parent().is_none() {
            break;
        }
        if std::fs::symlink_metadata(anc.join(".git")).is_ok() {
            let exempt = allow_homebrew_git_root
                && is_homebrew_managed_path(cur, anc)
                && check_trusted_exec_file_and_ancestors(executable, cur).is_ok();
            if !exempt {
                return Err(KmError::capability(
                    format!(
                        "refusing executable inside a Git checkout: '{}'",
                        redact_str(executable)
                    ),
                    Some("install the executable outside any Git checkout".to_string()),
                ));
            }
        }
    }
    check_trusted_exec_file_and_ancestors(executable, cur)?;
    Ok(())
}

/// Resolve and validate a trusted executable from an absolute path or bare binary name on `PATH`.
/// Relative paths with separators, symlinks into untrusted dirs, temp/cwd/git-checkout paths,
/// foreign owners, and group/world-writable files or ancestors are rejected.
pub fn resolve_trusted_executable(
    bin_or_abs: &str,
    extra_untrusted_roots: &[PathBuf],
    allow_homebrew_git_root: bool,
    allow_path_lookup: bool,
) -> Result<TrustedExecutable, KmError> {
    if bin_or_abs.is_empty()
        || bin_or_abs.contains('\0')
        || bin_or_abs.chars().any(char::is_control)
    {
        return Err(KmError::capability(
            "invalid empty or control-character executable path",
            None,
        ));
    }
    let has_sep = bin_or_abs.contains('/') || bin_or_abs.contains('\\');
    let exec_path = Path::new(bin_or_abs);
    if has_sep && !exec_path.is_absolute() {
        return Err(KmError::capability(
            format!("refusing relative executable path: '{}'", redact_str(bin_or_abs)),
            Some("specify an absolute path to a trusted executable".to_string()),
        ));
    }
    if !exec_path.is_absolute() && !allow_path_lookup {
        return Err(KmError::capability(
            format!("executable must be an absolute path: '{}'", redact_str(bin_or_abs)),
            Some("specify an absolute path to a trusted executable".to_string()),
        ));
    }

    let mut untrusted = collect_untrusted_roots(&[]);
    for r in extra_untrusted_roots {
        if !untrusted.contains(r) {
            untrusted.push(r.clone());
        }
        if let Ok(canon) = std::fs::canonicalize(r) {
            if !untrusted.contains(&canon) {
                untrusted.push(canon);
            }
        }
    }

    let candidate = if exec_path.is_absolute() {
        if !is_executable_file(exec_path) {
            return Err(KmError::capability(
                format!("executable not found: '{}'", redact_str(bin_or_abs)),
                Some("ensure the executable exists and is executable".to_string()),
            ));
        }
        exec_path.to_path_buf()
    } else {
        if bin_or_abs.starts_with('-') || bin_or_abs.chars().any(char::is_whitespace) {
            return Err(KmError::capability(
                format!("refusing invalid binary name '{}'", redact_str(bin_or_abs)),
                None,
            ));
        }
        let Some(path_os) = std::env::var_os("PATH") else {
            return Err(KmError::capability(
                format!("executable '{}' not found (PATH unset)", redact_str(bin_or_abs)),
                None,
            ));
        };
        let mut found = None;
        for dir in std::env::split_paths(&path_os) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            let Ok(canon_dir) = std::fs::canonicalize(&dir) else {
                continue;
            };
            if path_within_any_root(&canon_dir, &untrusted) {
                continue;
            }
            let cand = canon_dir.join(bin_or_abs);
            if is_executable_file(&cand) {
                found = Some(cand);
                break;
            }
            #[cfg(windows)]
            {
                let exe_cand = canon_dir.join(format!("{bin_or_abs}.exe"));
                if is_executable_file(&exe_cand) {
                    found = Some(exe_cand);
                    break;
                }
            }
        }
        found.ok_or_else(|| {
            KmError::capability(
                format!("executable '{}' not found on trusted absolute PATH", redact_str(bin_or_abs)),
                Some("install the executable outside temp/cwd/checkout directories".to_string()),
            )
        })?
    };

    // Walk symlink chain defensively.
    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    queue.push_back(normalize_lexical_path(&candidate));
    let mut hops = 0usize;
    while let Some(cur) = queue.pop_front() {
        if !seen.insert(cur.clone()) {
            continue;
        }
        check_single_exec_path(bin_or_abs, &cur, &untrusted, allow_homebrew_git_root)?;
        if let Ok(sym_meta) = std::fs::symlink_metadata(&cur) {
            if is_symlink_or_reparse(&sym_meta) {
                hops += 1;
                if hops > 16 {
                    return Err(KmError::capability(
                        format!(
                            "refusing executable with excessive symlink indirection: '{}'",
                            redact_str(bin_or_abs)
                        ),
                        None,
                    ));
                }
                if let Ok(target) = std::fs::read_link(&cur) {
                    let next = if target.is_absolute() {
                        normalize_lexical_path(&target)
                    } else if let Some(parent) = cur.parent() {
                        normalize_lexical_path(&parent.join(target))
                    } else {
                        normalize_lexical_path(&target)
                    };
                    queue.push_back(next);
                }
            }
        }
        if let Ok(canon) = std::fs::canonicalize(&cur) {
            if !seen.contains(&canon) {
                queue.push_back(canon);
            }
        }
    }

    let resolved = std::fs::canonicalize(&candidate).map_err(|e| {
        KmError::capability(
            format!("executable '{}' cannot be canonicalized: {}", redact_str(bin_or_abs), redact_str(&e.to_string())),
            None,
        )
    })?;
    check_single_exec_path(bin_or_abs, &resolved, &untrusted, allow_homebrew_git_root)?;
    if !is_executable_file(&resolved) {
        return Err(KmError::capability(
            format!("resolved path is not an executable regular file: '{}'", redact_str(bin_or_abs)),
            None,
        ));
    }
    Ok(TrustedExecutable { path: resolved })
}

/// Build a scrubbed environment map from `EnvPolicy`.
pub fn build_scrubbed_env(
    exe_path: &Path,
    policy: &EnvPolicy,
    untrusted_roots: &[PathBuf],
) -> BTreeMap<String, String> {
    let is_denied = |key: &str| {
        if is_blocked_env_key(key) {
            return true;
        }
        let up = key.to_ascii_uppercase();
        policy
            .denylist_prefixes
            .iter()
            .any(|pfx| up.starts_with(&pfx.to_ascii_uppercase()))
    };

    let mut env = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if is_denied(&k) || v.contains('\0') {
            continue;
        }
        if policy.inherit_non_blocked
            || policy
                .allowlist
                .iter()
                .any(|allowed| k.eq_ignore_ascii_case(allowed))
        {
            env.insert(k, v);
        }
    }
    if policy.include_safe_path {
        let mut safe_dirs = Vec::new();
        if let Some(parent) = exe_path.parent() {
            safe_dirs.push(parent.to_path_buf());
        }
        if let Some(raw_path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&raw_path) {
                if dir.as_os_str().is_empty() || !dir.is_absolute() {
                    continue;
                }
                if let Ok(canon) = std::fs::canonicalize(&dir) {
                    if !path_within_any_root(&canon, untrusted_roots) && !safe_dirs.contains(&canon)
                    {
                        safe_dirs.push(canon);
                    }
                }
            }
        }
        if let Ok(joined) = std::env::join_paths(&safe_dirs) {
            if !joined.is_empty() {
                env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
            }
        }
    }
    for (k, v) in &policy.extra {
        if is_denied(k) || k.contains('\0') || v.contains('\0') {
            continue;
        }
        env.insert(k.clone(), v.clone());
    }
    env
}

fn drain_bounded<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < max_bytes {
                        let take = (max_bytes - out.len()).min(n);
                        out.extend_from_slice(&chunk[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                        // Keep draining into scratch buffer until EOF so child never blocks on a full pipe.
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        (out, truncated)
    })
}

/// Core blocking runner accepting a validated `TrustedExecutable` (or internal raw path).
pub fn run_fixed_blocking(req: ExecRequest<'_>) -> Result<ExecOutput, KmError> {
    run_path_blocking_internal(req.exe.path(), req)
}

/// Internal runner shared by `run_fixed_blocking` and `km-mcp` `#[cfg(test)]` broker stub tests.
#[doc(hidden)]
pub fn run_path_blocking_internal(exe_path: &Path, req: ExecRequest<'_>) -> Result<ExecOutput, KmError> {
    let _priv_cwd: Option<PrivateTempDir>;
    let cwd_path: PathBuf = match &req.cwd {
        CwdPolicy::PrivateTempDir => {
            let td = PrivateTempDir::create("km-exec")?;
            let p = td.path().to_path_buf();
            _priv_cwd = Some(td);
            p
        }
        CwdPolicy::VerifiedDir(p) => {
            _priv_cwd = None;
            p.clone()
        }
    };

    let untrusted = collect_untrusted_roots(&[]);
    let scrubbed = build_scrubbed_env(exe_path, &req.env, &untrusted);

    let mut cmd = Command::new(exe_path);
    #[cfg(unix)]
    if let Some(arg0) = req.arg0_override {
        cmd.arg0(arg0);
    }
    cmd.args(&req.args)
        .current_dir(&cwd_path)
        .env_clear()
        .stdin(if req.stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (k, v) in scrubbed {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| {
        KmError::capability(
            format!(
                "failed spawning '{}': {}",
                redact_str(&exe_path.display().to_string()),
                redact_str(&e.to_string())
            ),
            None,
        )
    })?;

    let writer_handle = if let Some(input) = req.stdin_bytes {
        let owned = input.to_vec();
        child.stdin.take().map(|mut stdin| {
            std::thread::spawn(move || {
                let _ = stdin.write_all(&owned);
                let _ = stdin.flush();
            })
        })
    } else {
        None
    };

    let stdout_handle = child
        .stdout
        .take()
        .map(|out| drain_bounded(out, req.max_stdout_bytes));
    let stderr_handle = child
        .stderr
        .take()
        .map(|err| drain_bounded(err, req.max_stderr_bytes));

    let deadline = Instant::now() + req.timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let reaped = child.wait().ok().and_then(|s| s.code());
                    break reaped;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                break child.wait().ok().and_then(|s| s.code());
            }
        }
    };

    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    let (stdout, stdout_truncated) = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let (stderr_raw, stderr_truncated) = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let stderr_lossy = String::from_utf8_lossy(&stderr_raw);
    let stderr_redacted = redact_str(&stderr_lossy);

    Ok(ExecOutput {
        status,
        timed_out,
        stdout_truncated,
        stderr_truncated,
        stdout,
        stderr_redacted,
    })
}

/// Output caps and deadline for [`run_verified_exe_with_env`].
#[derive(Debug, Clone, Copy)]
pub struct ExecLimits {
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

/// Execute an operator command inheriting stdin/stdout/stderr with scrubbed env,
/// `arg0` preservation, and optional timeout kill+wait.
#[allow(clippy::too_many_arguments)]
pub fn run_operator_command_blocking(
    resolved_exe: &Path,
    arg0: &str,
    args: &[String],
    safe_path_dirs: &[PathBuf],
    scrub_key: impl Fn(&str) -> bool,
    injected_env: &BTreeMap<String, String>,
    extra_exact_env: &[(&str, &str)],
    timeout: Option<Duration>,
) -> Result<(Option<i32>, bool), KmError> {
    let mut cmd = Command::new(resolved_exe);
    #[cfg(unix)]
    cmd.arg0(arg0);
    cmd.args(args);
    for (k, _) in std::env::vars_os() {
        if let Some(key_str) = k.to_str() {
            if is_blocked_env_key(key_str) || scrub_key(key_str) {
                cmd.env_remove(&k);
            }
        }
    }
    if std::env::var_os("PATH").is_some() {
        if let Ok(joined) = std::env::join_paths(safe_path_dirs) {
            if joined.is_empty() {
                cmd.env_remove("PATH");
            } else {
                cmd.env("PATH", joined);
            }
        }
    }
    for (k, v) in extra_exact_env {
        cmd.env(k, v);
    }
    for (k, v) in injected_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| {
        KmError::capability(
            format!("failed spawning '{}': {}", redact_str(arg0), redact_str(&e.to_string())),
            None,
        )
    })?;

    let Some(dur) = timeout else {
        let st = child.wait().map_err(|e| {
            KmError::capability(
                format!("failed waiting on '{}': {}", redact_str(arg0), redact_str(&e.to_string())),
                None,
            )
        })?;
        return Ok((st.code(), false));
    };

    let deadline = Instant::now() + dur;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Ok((st.code(), false)),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok((None, true));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(KmError::capability(
                    format!("error waiting on '{}': {}", redact_str(arg0), redact_str(&e.to_string())),
                    None,
                ));
            }
        }
    }
}

/// Run a fixed trusted executable directly using a pre-validated absolute path
/// (used by `km-cli` `drift_watch` git helper and `km-provider` `kubectl`/`terraform` helpers
/// where the caller already ran `resolve_safe_*_executable`).
pub fn run_verified_exe_with_env(
    exe_path: &Path,
    args: &[String],
    cwd: Option<&Path>,
    env: &BTreeMap<String, String>,
    stdin_bytes: Option<&[u8]>,
    limits: ExecLimits,
) -> Result<ExecOutput, KmError> {
    let _priv_cwd: Option<PrivateTempDir>;
    let cwd_buf = if let Some(c) = cwd {
        _priv_cwd = None;
        c.to_path_buf()
    } else {
        let td = PrivateTempDir::create("km-cli-exec")?;
        let p = td.path().to_path_buf();
        _priv_cwd = Some(td);
        p
    };

    let mut cmd = Command::new(exe_path);
    cmd.args(args)
        .current_dir(&cwd_buf)
        .env_clear()
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        if !k.contains('\0') && !v.contains('\0') {
            cmd.env(k, v);
        }
    }

    let mut child = cmd.spawn().map_err(|e| {
        KmError::capability(
            format!(
                "failed spawning '{}': {}",
                redact_str(&exe_path.display().to_string()),
                redact_str(&e.to_string())
            ),
            None,
        )
    })?;

    let writer_handle = if let Some(input) = stdin_bytes {
        let owned = input.to_vec();
        child.stdin.take().map(|mut stdin| {
            std::thread::spawn(move || {
                let _ = stdin.write_all(&owned);
                let _ = stdin.flush();
            })
        })
    } else {
        None
    };

    let stdout_handle = child
        .stdout
        .take()
        .map(|out| drain_bounded(out, limits.max_stdout_bytes));
    let stderr_handle = child
        .stderr
        .take()
        .map(|err| drain_bounded(err, limits.max_stderr_bytes));

    let deadline = Instant::now() + limits.timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok().and_then(|s| s.code());
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                break child.wait().ok().and_then(|s| s.code());
            }
        }
    };

    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    let (stdout, stdout_truncated) = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let (stderr_raw, stderr_truncated) = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(ExecOutput {
        status,
        timed_out,
        stdout_truncated,
        stderr_truncated,
        stdout,
        stderr_redacted: redact_str(&String::from_utf8_lossy(&stderr_raw)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_refuses_relative_and_temp_paths() {
        assert!(resolve_trusted_executable("./foo", &[], false, false).is_err());
        assert!(resolve_trusted_executable("foo", &[], false, false).is_err());
        let td = PrivateTempDir::create("km-exec-test").unwrap();
        let fake = td.path().join("fake-bin");
        std::fs::write(&fake, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(resolve_trusted_executable(&fake.to_string_lossy(), &[], false, false).is_err());
    }

    #[test]
    fn blocked_env_keys_include_exec_escalations() {
        assert!(is_blocked_env_key("LD_PRELOAD"));
        assert!(is_blocked_env_key("DYLD_INSERT_LIBRARIES"));
        assert!(is_blocked_env_key("KEEPER_MANIFEST_ALLOW_TERRAFORM_EXEC"));
        assert!(is_blocked_env_key("BASH_ENV"));
        assert!(is_blocked_env_key("GIT_CONFIG_COUNT"));
        assert!(!is_blocked_env_key("HOME"));
    }

    #[cfg(unix)]
    #[test]
    fn darwin_trusted_prefix_and_gid_rules() {
        let py_fw = Path::new("/Library/Frameworks/Python.framework/Versions/3.12/bin/python3");
        let brew = Path::new("/opt/homebrew/bin/terraform");
        let usr_local = Path::new("/usr/local/bin/kubectl");
        let evil_prefix = Path::new("/opt/homebrew-evil/bin/terraform");
        let outside = Path::new("/Users/attacker/bin/terraform");

        // World-writable is always rejected on every platform and prefix.
        assert!(is_mode_writable_untrusted(py_fw, 0o777, 0, false));
        assert!(is_mode_writable_untrusted(brew, 0o777, 80, false));
        assert!(is_mode_writable_untrusted(usr_local, 0o757, 0, false));
        assert!(is_mode_writable_untrusted(outside, 0o777, 0, false));

        // Non-admin gid (e.g. staff=20 or nobody=65534) is always rejected when group-writable.
        assert!(is_mode_writable_untrusted(py_fw, 0o775, 20, false));
        assert!(is_mode_writable_untrusted(brew, 0o775, 65534, false));
        assert!(is_mode_writable_untrusted(usr_local, 0o775, 1000, false));

        // Outside trusted prefixes or component-spoofed prefixes are always rejected.
        assert!(is_mode_writable_untrusted(outside, 0o775, 0, false));
        assert!(is_mode_writable_untrusted(outside, 0o775, 80, false));
        assert!(is_mode_writable_untrusted(evil_prefix, 0o775, 0, false));
        assert!(is_mode_writable_untrusted(evil_prefix, 0o775, 80, false));

        // 0o755 is accepted everywhere.
        assert!(!is_mode_writable_untrusted(outside, 0o755, 20, false));

        // Sticky ancestor dir allows write bits.
        assert!(!is_mode_writable_untrusted(Path::new("/tmp"), 0o1777, 0, true));

        #[cfg(target_os = "macos")]
        {
            assert!(is_darwin_trusted_admin_path(py_fw));
            assert!(is_darwin_trusted_admin_path(brew));
            assert!(is_darwin_trusted_admin_path(usr_local));
            assert!(!is_darwin_trusted_admin_path(evil_prefix));
            assert!(!is_darwin_trusted_admin_path(outside));
            assert!(!is_mode_writable_untrusted(py_fw, 0o775, 0, false));
            assert!(!is_mode_writable_untrusted(py_fw, 0o775, 80, false));
            assert!(!is_mode_writable_untrusted(brew, 0o775, 80, false));
            assert!(!is_mode_writable_untrusted(usr_local, 0o775, 0, false));
        }

        #[cfg(not(target_os = "macos"))]
        {
            assert!(!is_darwin_trusted_admin_path(py_fw));
            assert!(is_mode_writable_untrusted(py_fw, 0o775, 0, false));
            assert!(is_mode_writable_untrusted(py_fw, 0o775, 80, false));
        }
    }

    #[test]
    fn drain_bounded_drains_past_cap_to_eof_without_deadlock() {
        // Emit > 1 MiB into a small cap so a premature break would leave unread bytes
        // and block a real pipe writer.
        let payload = vec![b'x'; 256 * 1024];
        let cursor = std::io::Cursor::new(payload);
        let (out, truncated) = drain_bounded(cursor, 1024).join().expect("join");
        assert_eq!(out.len(), 1024);
        assert!(truncated);
    }
}
