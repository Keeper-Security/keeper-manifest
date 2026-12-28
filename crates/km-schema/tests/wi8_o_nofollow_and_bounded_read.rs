//! WI-8 Regression Suite: `libc::O_NOFOLLOW` & non-Unix bounded `take(max_bytes + 1)` read.
#![allow(clippy::disallowed_methods)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use km_schema::read_manifest_text_safe;

static ENV_LOCK: Mutex<()> = Mutex::new(());
static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("km_wi8_{label}_{pid}_{nanos}_{seq}"));
        std::fs::create_dir_all(&path).expect("create wi8 temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct MaxBytesEnvGuard {
    prev: Option<OsString>,
}

impl MaxBytesEnvGuard {
    fn set(val: Option<&str>) -> Self {
        let prev = std::env::var_os("KEEPER_MANIFEST_MAX_MANIFEST_BYTES");
        match val {
            Some(v) => std::env::set_var("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", v),
            None => std::env::remove_var("KEEPER_MANIFEST_MAX_MANIFEST_BYTES"),
        }
        Self { prev }
    }
}

impl Drop for MaxBytesEnvGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("KEEPER_MANIFEST_MAX_MANIFEST_BYTES", v),
            None => std::env::remove_var("KEEPER_MANIFEST_MAX_MANIFEST_BYTES"),
        }
    }
}

fn strip_comments_and_string_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        if bytes[i] == b'"' {
            out.push_str("\"\"");
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn extract_fn_block<'a>(cleaned: &'a str, fn_marker: &str) -> &'a str {
    let start = cleaned
        .find(fn_marker)
        .expect("locate function marker in km-schema/src/lib.rs");
    let after = &cleaned[start..];
    let open = after.find('{').expect("locate opening brace");
    let bytes = after.as_bytes();
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate().skip(open) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return &after[..=idx];
            }
        }
    }
    panic!("unbalanced braces while inspecting function block");
}

#[test]
fn wi8_runtime_symlink_directory_and_exact_byte_cap_enforcement() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = TempTestDir::new("runtime");

    // 1. Directory path rejected cleanly.
    let sub_dir = dir.path().join("as_dir.yaml");
    std::fs::create_dir_all(&sub_dir).unwrap();
    let dir_err = read_manifest_text_safe(&sub_dir)
        .expect_err("directory path must be rejected by read_manifest_text_safe");
    assert!(
        dir_err.to_string().to_ascii_lowercase().contains("not a regular file"),
        "unexpected directory error message: {dir_err}"
    );

    // 2. Exact `max_bytes` boundary passes, while `max_bytes + 1` fails closed.
    let _cap_guard = MaxBytesEnvGuard::set(Some("256"));
    let prefix = "schema: keeper-vault.v1\nrecords: []\n#";
    let exact_pad = 256 - prefix.len() - 1;
    let exact_body = format!("{prefix}{}\n", "a".repeat(exact_pad));
    assert_eq!(exact_body.len(), 256);
    let exact_file = dir.path().join("exact_256.yaml");
    std::fs::write(&exact_file, exact_body.as_bytes()).unwrap();
    let read_ok = read_manifest_text_safe(&exact_file)
        .expect("manifest at exact max_bytes boundary must succeed");
    assert_eq!(read_ok.len(), 256);

    let over_body = format!("{prefix}{}\n", "b".repeat(exact_pad + 1));
    assert_eq!(over_body.len(), 257);
    let over_file = dir.path().join("over_257.yaml");
    std::fs::write(&over_file, over_body.as_bytes()).unwrap();
    let over_err = read_manifest_text_safe(&over_file)
        .expect_err("manifest at max_bytes + 1 must fail closed");
    assert!(
        over_err
            .to_string()
            .to_ascii_lowercase()
            .contains("exceeds byte limit"),
        "unexpected oversize error: {over_err}"
    );

    // 3. Symlink to regular file and dangling symlink both rejected.
    #[cfg(unix)]
    {
        let sym_valid = dir.path().join("link_to_exact.yaml");
        std::os::unix::fs::symlink(&exact_file, &sym_valid).unwrap();
        let sym_err = read_manifest_text_safe(&sym_valid)
            .expect_err("symlinked manifest must be rejected");
        assert!(
            sym_err.to_string().to_ascii_lowercase().contains("symlink"),
            "expected symlink refusal message, got: {sym_err}"
        );

        let sym_dangling = dir.path().join("dangling_link.yaml");
        std::os::unix::fs::symlink(dir.path().join("missing_target.yaml"), &sym_dangling).unwrap();
        assert!(
            read_manifest_text_safe(&sym_dangling).is_err(),
            "dangling symlink manifest must be rejected"
        );
    }
}

#[test]
fn wi8_cross_platform_libc_o_nofollow_and_non_unix_bounded_take_contract() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml =
        std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read km-schema Cargo.toml");
    assert!(
        cargo_toml.contains("libc"),
        "km-schema/Cargo.toml must wire `libc` dependency for platform-accurate O_NOFOLLOW"
    );

    let lib_rs =
        std::fs::read_to_string(manifest_dir.join("src/lib.rs")).expect("read km-schema src/lib.rs");
    let cleaned = strip_comments_and_string_literals(&lib_rs);

    assert!(
        !cleaned.contains("0o400000"),
        "hardcoded 0o400000 (O_LARGEFILE on Linux aarch64) must be removed from km-schema/src/lib.rs"
    );
    assert!(
        !cleaned.contains("0x0100"),
        "hardcoded 0x0100 must be removed from km-schema/src/lib.rs"
    );
    assert!(
        !cleaned.contains("libc_o_nofollow"),
        "hardcoded helper libc_o_nofollow must be replaced with libc::O_NOFOLLOW"
    );
    assert!(
        cleaned.contains("libc::O_NOFOLLOW"),
        "km-schema/src/lib.rs must pass libc::O_NOFOLLOW when opening manifests on Unix"
    );

    let fn_block = extract_fn_block(&cleaned, "fn read_bytes_parent_nofollow_bounded");
    assert!(
        !fn_block.contains("fs::read("),
        "read_manifest_text_safe must not call unbounded fs::read(path) on non-Unix targets"
    );
    assert!(
        fn_block.contains("symlink_metadata"),
        "read_manifest_text_safe must inspect symlink_metadata"
    );

    let not_unix_idx = fn_block
        .find("#[cfg(not(unix))]")
        .expect("read_manifest_text_safe must define #[cfg(not(unix))] branch");
    let not_unix_tail = &fn_block[not_unix_idx..];
    let not_unix_block = extract_fn_block(not_unix_tail, "#[cfg(not(unix))]");
    assert!(
        not_unix_block.contains("symlink_metadata"),
        "#[cfg(not(unix))] branch must inspect symlink_metadata"
    );
    assert!(
        not_unix_block.contains(".take("),
        "#[cfg(not(unix))] branch must bound reads with .take(max_bytes + 1)"
    );
}

#[cfg(unix)]
#[test]
fn append_0600_tightens_existing_file_and_bounded_read_sets_nonblock() {
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir = std::env::temp_dir().join(format!(
        "km-schema-append-nonblock-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp_dir).expect("create tempdir");
    let log_path = tmp_dir.join("audit.log");
    std::fs::write(&log_path, "initial\n").expect("write");
    std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

    let mut fh = km_schema::open_file_nofollow_append_0600(&log_path, "audit log")
        .expect("open append 0600");
    std::io::Write::write_all(&mut fh, b"next\n").expect("append");
    drop(fh);

    let mode = std::fs::symlink_metadata(&log_path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "open_file_nofollow_append_0600 must fchmod existing files to 0o600");

    // FIFO (named pipe) must fail fast rather than blocking indefinitely.
    let fifo_path = tmp_dir.join("pipe.yaml");
    let c_path = std::ffi::CString::new(fifo_path.to_str().expect("utf8")).expect("cstring");
    // SAFETY: valid NUL-terminated path passed to mkfifo.
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
    let err = km_schema::read_file_nofollow_bounded(&fifo_path, 4096, "fifo")
        .expect_err("FIFO read must fail closed");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    assert!(
        err.to_string().contains("regular file"),
        "expected regular-file error for FIFO, got: {err}"
    );
}

#[test]
fn is_sealed_manifest_matches_only_seed_or_sealed_basename() {
    let plain = serde_json::json!({"schema": "keeper-vault.v1"});
    let sealed_doc = serde_json::json!({"schema": "keeper-vault.v1", "sealed": true});

    assert!(km_schema::is_sealed_manifest(&sealed_doc, None));
    assert!(km_schema::is_sealed_manifest(
        &plain,
        Some(std::path::Path::new("/tmp/bootstrap-seed.yaml"))
    ));
    assert!(km_schema::is_sealed_manifest(
        &plain,
        Some(std::path::Path::new("/tmp/prod_sealed.yml"))
    ));

    for unsealed in [
        "/tmp/acme-mcp-secrets.yaml",
        "/tmp/prod-creds.yaml",
        "/tmp/app-credentials.yml",
        "/tmp/my-seed/manifest.yaml",
        "/tmp/my-sealed.yaml/config.yaml",
    ] {
        assert!(
            !km_schema::is_sealed_manifest(&plain, Some(std::path::Path::new(unsealed))),
            "expected '{unsealed}' NOT to be treated as sealed"
        );
    }
}
