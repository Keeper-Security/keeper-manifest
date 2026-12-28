//! Centralized no-follow, descriptor-anchored filesystem boundary helpers.
//!
//! Re-exports the existing `km-schema` no-follow primitives and adds:
//! - `DirHandle` / `FileIdentity` / `EntryStat` for descriptor-anchored traversal
//!   (`openat` / `fstatat` / `renameat` / `unlinkat` / `fdopendir` on Unix).
//! - Single consolidated atomic `0600` writer (`DirHandle::write_atomic_0600` and
//!   `write_atomic_file_0600`) with `O_CREAT | O_EXCL | O_NOFOLLOW`, RAII temp cleanup,
//!   and optional read-only target refusal + parent dir fsync.
//! - Windows `FILE_ATTRIBUTE_REPARSE_POINT` handling (`#[cfg(windows)]`).
//! - `PrivateTempDir` (`0700` owner-only empty directory removed on `Drop`).

#![allow(clippy::disallowed_methods)]

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

use km_schema::KmError;
use rand::RngCore;

use crate::redact_str;

// Re-export existing hardened primitives from `km-schema` so callers import one module.
pub use km_schema::{
    is_windows_reserved_device_name, open_file_nofollow_append_0600,
    open_file_nofollow_create_excl_0700, open_file_nofollow_rw_append_0600,
    open_file_nofollow_rw_append_0600_pinned, open_file_nofollow_write_0600,
    read_bytes_nofollow_bounded, read_file_nofollow_bounded, read_manifest_or_dir_confined,
    read_manifest_text_confined, stat_entry_nofollow_in_dir,
};

#[cfg(windows)]
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Stable OS-level file identity (never derived from a display path string).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(windows)]
    pub volume_serial: u32,
    #[cfg(windows)]
    pub file_index: u64,
    #[cfg(not(any(unix, windows)))]
    pub fallback_path: PathBuf,
}

impl FileIdentity {
    pub fn from_metadata(meta: &std::fs::Metadata, _fallback: &Path) -> Self {
        #[cfg(unix)]
        {
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(windows)]
        {
            let _ = meta;
            Self {
                volume_serial: 0,
                file_index: 0,
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = meta;
            Self {
                fallback_path: _fallback.to_path_buf(),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryFileType {
    File,
    Dir,
    Symlink,
    Other,
}

impl EntryFileType {
    pub fn is_file(self) -> bool {
        self == Self::File
    }
    pub fn is_dir(self) -> bool {
        self == Self::Dir
    }
    pub fn is_symlink(self) -> bool {
        self == Self::Symlink
    }
}

/// Descriptor-anchored entry stat (populated via `fstatat(..., AT_SYMLINK_NOFOLLOW)` on Unix).
#[derive(Debug, Clone)]
pub struct EntryStat {
    pub file_type: EntryFileType,
    pub is_reparse: bool,
    pub len: u64,
    pub mode: u32,
    pub uid: u32,
    pub readonly: bool,
    pub identity: FileIdentity,
}

impl EntryStat {
    pub fn is_file(&self) -> bool {
        self.file_type.is_file() && !self.is_reparse
    }
    pub fn is_dir(&self) -> bool {
        self.file_type.is_dir() && !self.is_reparse
    }
    pub fn is_symlink_or_reparse(&self) -> bool {
        self.file_type.is_symlink() || self.is_reparse
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AtomicWriteOptions {
    /// Fail closed if an existing regular target file is read-only (e.g., `0400`).
    pub refuse_readonly_target: bool,
    /// Create missing parent directories safely (no-follow beneath first existing ancestor).
    pub create_parents: bool,
    /// `fsync` parent directory after rename.
    pub fsync_parent: bool,
}

impl Default for AtomicWriteOptions {
    fn default() -> Self {
        Self {
            refuse_readonly_target: false,
            create_parents: true,
            fsync_parent: true,
        }
    }
}

/// Check whether `meta` represents a symlink or Windows reparse point (junction/mount point).
pub fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        return meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Validate a single path component name (no separators, `..`, `.`, NUL, `:`, or Windows reserved names).
pub fn validate_single_component_name(name: &str, label: &str) -> Result<(), KmError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0', ':'])
        || is_windows_reserved_device_name(name)
    {
        return Err(KmError::manifest(format!(
            "{label}: invalid or unsafe path component '{}'",
            redact_str(name)
        )));
    }
    Ok(())
}

/// Descriptor-anchored handle to an open directory.
///
/// On Unix, all operations (`stat_entry_nofollow`, `open_subdir_nofollow`,
/// `read_dir_nofollow`, `read_regular_nofollow_bounded`, `open_regular_nofollow`,
/// `write_atomic_0600`, `remove_regular_nofollow`) operate directly on the held
/// `OwnedFd` via `*at` syscalls. `display_path()` is strictly for error messages
/// and output labels — it is never used to regain filesystem authority.
pub struct DirHandle {
    #[cfg(unix)]
    fd: OwnedFd,
    display: PathBuf,
}

impl std::fmt::Debug for DirHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirHandle")
            .field("display", &self.display)
            .finish()
    }
}

#[cfg(unix)]
fn path_to_cstr(p: &Path, label: &str) -> Result<CString, KmError> {
    CString::new(p.as_os_str().as_bytes())
        .map_err(|_| KmError::manifest(format!("{label}: path contains forbidden NUL byte")))
}

#[cfg(unix)]
fn os_to_cstr(s: &OsStr, label: &str) -> Result<CString, KmError> {
    CString::new(s.as_bytes())
        .map_err(|_| KmError::manifest(format!("{label}: path contains forbidden NUL byte")))
}

#[cfg(unix)]
fn open_root_dir_fd(path: &Path, label: &str) -> Result<OwnedFd, KmError> {
    let cpath = path_to_cstr(path, label)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let raw = unsafe { libc::open(cpath.as_ptr(), flags) };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        return Err(KmError::manifest(format!(
            "{label}: cannot open directory '{}': {}",
            redact_str(&path.display().to_string()),
            redact_str(&err.to_string())
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(unix)]
fn open_dir_at_fd(parent_fd: i32, name: &OsStr, display: &Path, label: &str) -> Result<OwnedFd, KmError> {
    let cname = os_to_cstr(name, label)?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let raw = unsafe { libc::openat(parent_fd, cname.as_ptr(), flags) };
    if raw < 0 {
        let err = std::io::Error::last_os_error();
        return Err(KmError::manifest(format!(
            "{label}: cannot open subdirectory '{}' without following symlinks: {}",
            redact_str(&display.display().to_string()),
            redact_str(&err.to_string())
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(unix)]
fn fstatat_entry(dir_fd: i32, name: &OsStr, label: &str) -> std::io::Result<EntryStat> {
    let cname = CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{label}: NUL byte"))
    })?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat_buf_to_entry(&st))
}

#[cfg(unix)]
fn fstat_dir_identity(fd: i32) -> std::io::Result<FileIdentity> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    Ok(FileIdentity {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    })
}

#[cfg(unix)]
fn stat_buf_to_entry(st: &libc::stat) -> EntryStat {
    #[allow(clippy::unnecessary_cast)]
    let mode = st.st_mode as u32;
    #[allow(clippy::unnecessary_cast)]
    let fmt = mode & (libc::S_IFMT as u32);
    #[allow(clippy::unnecessary_cast)]
    let file_type = if fmt == (libc::S_IFREG as u32) {
        EntryFileType::File
    } else if fmt == (libc::S_IFDIR as u32) {
        EntryFileType::Dir
    } else if fmt == (libc::S_IFLNK as u32) {
        EntryFileType::Symlink
    } else {
        EntryFileType::Other
    };
    let readonly = (mode & 0o222) == 0;
    EntryStat {
        file_type,
        is_reparse: false,
        len: st.st_size.max(0) as u64,
        mode,
        uid: st.st_uid,
        readonly,
        #[allow(clippy::unnecessary_cast)]
        identity: FileIdentity {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
        },
    }
}

#[cfg(unix)]
struct TempUnlinkGuard<'a> {
    dir_fd: i32,
    tmp_name: &'a CString,
    active: bool,
}

#[cfg(unix)]
impl Drop for TempUnlinkGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::unlinkat(self.dir_fd, self.tmp_name.as_ptr(), 0);
            }
        }
    }
}

#[cfg(not(unix))]
struct TempUnlinkGuard<'a> {
    tmp_path: &'a Path,
    active: bool,
}

#[cfg(not(unix))]
impl Drop for TempUnlinkGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(self.tmp_path);
        }
    }
}

fn random_hex_suffix(bytes_len: usize) -> String {
    let mut buf = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut buf);
    let mut out = String::with_capacity(bytes_len * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

impl DirHandle {
    /// Human/JSON display path only. Never use this to regain filesystem authority.
    pub fn display_path(&self) -> &Path {
        &self.display
    }

    /// Open a directory anchored at a trusted canonical root, walking `rel` strictly
    /// component-by-component with `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`.
    pub fn open_dir_confined_nofollow(
        root: &Path,
        rel: &Path,
        label: &str,
    ) -> Result<Self, KmError> {
        let canon_root = std::fs::canonicalize(root).map_err(|e| {
            KmError::manifest(format!(
                "{label}: inaccessible root '{}': {}",
                redact_str(&root.display().to_string()),
                redact_str(&e.to_string())
            ))
        })?;
        let mut handle = Self::open_canonical_dir(&canon_root, label)?;
        if rel.as_os_str().is_empty() || rel == Path::new(".") {
            return Ok(handle);
        }
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => {
                    let s = seg.to_str().ok_or_else(|| {
                        KmError::manifest(format!("{label}: non-UTF-8 path component"))
                    })?;
                    validate_single_component_name(s, label)?;
                    handle = handle.open_subdir_nofollow(s, label)?;
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(KmError::manifest(format!(
                        "{label}: path '{}' escapes confined root",
                        redact_str(&rel.display().to_string())
                    )));
                }
            }
        }
        Ok(handle)
    }

    /// Open an already-canonicalized directory (e.g. from OS root) refusing trailing symlink.
    pub fn open_canonical_dir(path: &Path, label: &str) -> Result<Self, KmError> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            KmError::manifest(format!(
                "{label}: cannot stat directory '{}': {}",
                redact_str(&path.display().to_string()),
                redact_str(&e.to_string())
            ))
        })?;
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return Err(KmError::manifest(format!(
                "{label}: refusing symlink or non-directory '{}'",
                redact_str(&path.display().to_string())
            )));
        }
        #[cfg(unix)]
        {
            let fd = open_root_dir_fd(path, label)?;
            Ok(Self {
                fd,
                display: path.to_path_buf(),
            })
        }
        #[cfg(not(unix))]
        {
            Ok(Self {
                display: path.to_path_buf(),
            })
        }
    }

    /// Open `path` walking every component without following symlinks (relative to `/` or `.`).
    pub fn open_dir_nofollow(path: &Path, label: &str) -> Result<Self, KmError> {
        if path.as_os_str().is_empty() {
            return Err(KmError::manifest(format!("{label}: empty directory path")));
        }
        #[cfg(unix)]
        {
            let mut cur_fd = if path.is_absolute() {
                open_root_dir_fd(Path::new("/"), label)?
            } else {
                open_root_dir_fd(Path::new("."), label)?
            };
            let mut cur_disp = if path.is_absolute() {
                PathBuf::from("/")
            } else {
                PathBuf::from(".")
            };
            for comp in path.components() {
                match comp {
                    Component::RootDir | Component::CurDir => {}
                    Component::Normal(seg) => {
                        if let Some(s) = seg.to_str() {
                            if s.contains('\0') {
                                return Err(KmError::manifest(format!(
                                    "{label}: forbidden NUL byte"
                                )));
                            }
                        }
                        cur_disp.push(seg);
                        match open_dir_at_fd(cur_fd.as_raw_fd(), seg, &cur_disp, label) {
                            Ok(next_fd) => cur_fd = next_fd,
                            Err(e) => {
                                #[cfg(target_os = "macos")]
                                if path.is_absolute() && cur_disp.parent() == Some(Path::new("/")) {
                                    if let Some(parts) =
                                        km_schema::try_resolve_macos_system_root_alias(&cur_fd, seg)
                                    {
                                        let mut alias_fd = cur_fd;
                                        let mut alias_disp = PathBuf::from("/");
                                        for part in parts {
                                            alias_disp.push(part);
                                            alias_fd = open_dir_at_fd(
                                                alias_fd.as_raw_fd(),
                                                OsStr::new(part),
                                                &alias_disp,
                                                label,
                                            )?;
                                        }
                                        cur_fd = alias_fd;
                                        cur_disp = alias_disp;
                                        continue;
                                    }
                                }
                                return Err(e);
                            }
                        }
                    }
                    Component::ParentDir => {
                        cur_disp.push("..");
                        cur_fd = open_dir_at_fd(
                            cur_fd.as_raw_fd(),
                            OsStr::new(".."),
                            &cur_disp,
                            label,
                        )?;
                    }
                    Component::Prefix(_) => {
                        return Err(KmError::manifest(format!(
                            "{label}: unsupported path prefix"
                        )));
                    }
                }
            }
            Ok(Self {
                fd: cur_fd,
                display: cur_disp,
            })
        }
        #[cfg(not(unix))]
        {
            let mut cur = PathBuf::new();
            for comp in path.components() {
                cur.push(comp);
                if matches!(comp, Component::Normal(_)) {
                    let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                        KmError::manifest(format!(
                            "{label}: cannot stat '{}': {}",
                            redact_str(&cur.display().to_string()),
                            redact_str(&e.to_string())
                        ))
                    })?;
                    if is_symlink_or_reparse(&meta) {
                        return Err(KmError::manifest(format!(
                            "{label}: refusing symlink/reparse component '{}'",
                            redact_str(&cur.display().to_string())
                        )));
                    }
                }
            }
            let meta = std::fs::symlink_metadata(path).map_err(|e| {
                KmError::manifest(format!(
                    "{label}: cannot stat '{}': {}",
                    redact_str(&path.display().to_string()),
                    redact_str(&e.to_string())
                ))
            })?;
            if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                return Err(KmError::manifest(format!(
                    "{label}: refusing symlink/reparse or non-directory '{}'",
                    redact_str(&path.display().to_string())
                )));
            }
            Ok(Self {
                display: path.to_path_buf(),
            })
        }
    }

    pub fn open_subdir_nofollow(&self, name: &str, label: &str) -> Result<Self, KmError> {
        validate_single_component_name(name, label)?;
        let next_disp = self.display.join(name);
        #[cfg(unix)]
        {
            let fd = open_dir_at_fd(self.fd.as_raw_fd(), OsStr::new(name), &next_disp, label)?;
            Ok(Self {
                fd,
                display: next_disp,
            })
        }
        #[cfg(not(unix))]
        {
            Self::open_canonical_dir(&next_disp, label)
        }
    }

    pub fn stat_entry_nofollow(&self, name: &str, label: &str) -> Result<EntryStat, KmError> {
        validate_single_component_name(name, label)?;
        #[cfg(unix)]
        {
            fstatat_entry(self.fd.as_raw_fd(), OsStr::new(name), label).map_err(|e| {
                KmError::manifest(format!(
                    "{label}: cannot stat '{}': {}",
                    redact_str(&self.display.join(name).display().to_string()),
                    redact_str(&e.to_string())
                ))
            })
        }
        #[cfg(not(unix))]
        {
            let p = self.display.join(name);
            let meta = std::fs::symlink_metadata(&p).map_err(|e| {
                KmError::manifest(format!(
                    "{label}: cannot stat '{}': {}",
                    redact_str(&p.display().to_string()),
                    redact_str(&e.to_string())
                ))
            })?;
            Ok(metadata_to_entry_stat(&meta, &p))
        }
    }

    pub fn identity(&self) -> Result<FileIdentity, KmError> {
        #[cfg(unix)]
        {
            fstat_dir_identity(self.fd.as_raw_fd()).map_err(|e| {
                KmError::manifest(format!(
                    "failed inspecting directory identity: {}",
                    redact_str(&e.to_string())
                ))
            })
        }
        #[cfg(not(unix))]
        {
            let meta = std::fs::symlink_metadata(&self.display).map_err(|e| {
                KmError::manifest(format!(
                    "failed inspecting directory identity: {}",
                    redact_str(&e.to_string())
                ))
            })?;
            Ok(FileIdentity::from_metadata(&meta, &self.display))
        }
    }

    pub fn file_identity_nofollow(&self, name: &str, label: &str) -> Result<FileIdentity, KmError> {
        Ok(self.stat_entry_nofollow(name, label)?.identity)
    }

    /// Read directory entries directly from the held directory descriptor (`fdopendir` on Unix).
    pub fn read_dir_nofollow(&self, label: &str) -> Result<Vec<(String, EntryFileType)>, KmError> {
        #[cfg(unix)]
        {
            let dup_fd = unsafe { libc::dup(self.fd.as_raw_fd()) };
            if dup_fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(KmError::manifest(format!(
                    "{label}: dup failed on directory handle: {}",
                    redact_str(&err.to_string())
                )));
            }
            let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
            if dir_ptr.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(dup_fd) };
                return Err(KmError::manifest(format!(
                    "{label}: fdopendir failed: {}",
                    redact_str(&err.to_string())
                )));
            }
            // Rewind because dup() shares file offset with self.fd.
            unsafe { libc::rewinddir(dir_ptr) };

            let mut out = Vec::new();
            loop {
                unsafe {
                    *libc_errno_ptr() = 0;
                }
                let ent = unsafe { libc::readdir(dir_ptr) };
                if ent.is_null() {
                    let errno = unsafe { *libc_errno_ptr() };
                    if errno != 0 {
                        unsafe { libc::closedir(dir_ptr) };
                        return Err(KmError::manifest(format!(
                            "{label}: readdir failed: errno {errno}"
                        )));
                    }
                    break;
                }
                let name_cstr = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
                let name_bytes = name_cstr.to_bytes();
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                let name_str = String::from_utf8_lossy(name_bytes).into_owned();
                let d_type = unsafe { (*ent).d_type };
                let ft = match d_type {
                    libc::DT_REG => EntryFileType::File,
                    libc::DT_DIR => EntryFileType::Dir,
                    libc::DT_LNK => EntryFileType::Symlink,
                    libc::DT_UNKNOWN => {
                        match fstatat_entry(self.fd.as_raw_fd(), OsStr::from_bytes(name_bytes), label) {
                            Ok(st) => st.file_type,
                            Err(_) => EntryFileType::Other,
                        }
                    }
                    _ => EntryFileType::Other,
                };
                out.push((name_str, ft));
            }
            unsafe { libc::closedir(dir_ptr) };
            Ok(out)
        }
        #[cfg(not(unix))]
        {
            let mut out = Vec::new();
            let rd = std::fs::read_dir(&self.display).map_err(|e| {
                KmError::manifest(format!(
                    "{label}: cannot read directory '{}': {}",
                    redact_str(&self.display.display().to_string()),
                    redact_str(&e.to_string())
                ))
            })?;
            for entry in rd {
                let entry = entry.map_err(|e| {
                    KmError::manifest(format!("{label}: read_dir entry error: {e}"))
                })?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let meta = std::fs::symlink_metadata(entry.path()).map_err(|e| {
                    KmError::manifest(format!("{label}: stat entry error: {e}"))
                })?;
                let ft = if is_symlink_or_reparse(&meta) {
                    EntryFileType::Symlink
                } else if meta.is_file() {
                    EntryFileType::File
                } else if meta.is_dir() {
                    EntryFileType::Dir
                } else {
                    EntryFileType::Other
                };
                out.push((name, ft));
            }
            Ok(out)
        }
    }

    /// Open a regular file inside this directory without following symlinks (`O_NOFOLLOW`).
    pub fn open_regular_nofollow(&self, name: &str, label: &str) -> Result<std::fs::File, KmError> {
        validate_single_component_name(name, label)?;
        #[cfg(unix)]
        {
            let cname = os_to_cstr(OsStr::new(name), label)?;
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
            let raw = unsafe { libc::openat(self.fd.as_raw_fd(), cname.as_ptr(), flags) };
            if raw < 0 {
                let err = std::io::Error::last_os_error();
                return Err(KmError::manifest(format!(
                    "{label}: cannot open '{}' without following symlinks: {}",
                    redact_str(&self.display.join(name).display().to_string()),
                    redact_str(&err.to_string())
                )));
            }
            let file = unsafe { std::fs::File::from_raw_fd(raw) };
            let meta = file.metadata().map_err(|e| {
                KmError::manifest(format!("{label}: fstat failed: {}", redact_str(&e.to_string())))
            })?;
            if !meta.is_file() {
                return Err(KmError::manifest(format!(
                    "{label}: '{}' is not a regular file",
                    redact_str(&self.display.join(name).display().to_string())
                )));
            }
            Ok(file)
        }
        #[cfg(not(unix))]
        {
            let p = self.display.join(name);
            let meta = std::fs::symlink_metadata(&p).map_err(|e| {
                KmError::manifest(format!("{label}: cannot stat '{}': {e}", redact_str(&p.display().to_string())))
            })?;
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(KmError::manifest(format!(
                    "{label}: refusing symlink/reparse or non-regular file '{}'",
                    redact_str(&p.display().to_string())
                )));
            }
            std::fs::File::open(&p).map_err(|e| {
                KmError::manifest(format!("{label}: cannot open '{}': {e}", redact_str(&p.display().to_string())))
            })
        }
    }

    pub fn read_regular_nofollow_bounded(
        &self,
        name: &str,
        max_bytes: usize,
        label: &str,
    ) -> Result<Vec<u8>, KmError> {
        use std::io::Read;
        let file = self.open_regular_nofollow(name, label)?;
        let mut buf = Vec::new();
        let limit = (max_bytes as u64).saturating_add(1);
        file.take(limit).read_to_end(&mut buf).map_err(|e| {
            KmError::manifest(format!("{label}: read failed: {}", redact_str(&e.to_string())))
        })?;
        if buf.len() > max_bytes {
            return Err(KmError::manifest(format!(
                "{label}: file exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        Ok(buf)
    }

    /// Atomically write `bytes` to `name` inside this directory with `0600` mode,
    /// `O_CREAT | O_EXCL | O_NOFOLLOW`, `sync_all()`, RAII temp cleanup, and optional
    /// read-only target refusal + parent dir `fsync`.
    pub fn write_atomic_0600(
        &self,
        name: &str,
        bytes: &[u8],
        opts: AtomicWriteOptions,
        label: &str,
    ) -> Result<(), KmError> {
        validate_single_component_name(name, label)?;
        let display_target = self.display.join(name);

        // Pre-flight check on existing leaf (never follow symlinks).
        match self.stat_entry_nofollow(name, label) {
            Ok(st) => {
                if st.is_symlink_or_reparse() {
                    return Err(KmError::manifest(format!(
                        "{label}: refusing symlinked output path '{}'",
                        redact_str(&display_target.display().to_string())
                    )));
                }
                if !st.is_file() {
                    return Err(KmError::manifest(format!(
                        "{label}: refusing non-regular output path '{}'",
                        redact_str(&display_target.display().to_string())
                    )));
                }
                if opts.refuse_readonly_target && st.readonly {
                    return Err(KmError::manifest(format!(
                        "{label}: target '{}' is read-only; refusing atomic replace",
                        redact_str(&display_target.display().to_string())
                    )));
                }
            }
            Err(_) => {
                // Target missing is fine; errors on openat/renameat below will surface permissions.
            }
        }

        let tmp_name_str = format!(
            ".{name}.tmp.{}.{}",
            std::process::id(),
            random_hex_suffix(8)
        );

        #[cfg(unix)]
        {
            let tmp_cstr = os_to_cstr(OsStr::new(&tmp_name_str), label)?;
            let target_cstr = os_to_cstr(OsStr::new(name), label)?;
            let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            let raw = unsafe {
                libc::openat(self.fd.as_raw_fd(), tmp_cstr.as_ptr(), flags, 0o600 as libc::c_uint)
            };
            if raw < 0 {
                let err = std::io::Error::last_os_error();
                return Err(KmError::manifest(format!(
                    "{label}: failed creating temp file in '{}': {}",
                    redact_str(&self.display.display().to_string()),
                    redact_str(&err.to_string())
                )));
            }
            let mut guard = TempUnlinkGuard {
                dir_fd: self.fd.as_raw_fd(),
                tmp_name: &tmp_cstr,
                active: true,
            };
            let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    KmError::manifest(format!(
                        "{label}: failed setting 0600 on temp file: {}",
                        redact_str(&e.to_string())
                    ))
                })?;
            file.write_all(bytes)
                .and_then(|()| file.sync_all())
                .map_err(|e| {
                    KmError::manifest(format!(
                        "{label}: failed writing '{}': {}",
                        redact_str(&display_target.display().to_string()),
                        redact_str(&e.to_string())
                    ))
                })?;
            drop(file);

            // Re-check target leaf right before renameat (defense-in-depth).
            if let Ok(st) = fstatat_entry(self.fd.as_raw_fd(), OsStr::new(name), label) {
                if st.is_symlink_or_reparse() || !st.is_file() {
                    return Err(KmError::manifest(format!(
                        "{label}: refusing symlink or non-regular output path '{}'",
                        redact_str(&display_target.display().to_string())
                    )));
                }
                if opts.refuse_readonly_target && st.readonly {
                    return Err(KmError::manifest(format!(
                        "{label}: target '{}' is read-only; refusing atomic replace",
                        redact_str(&display_target.display().to_string())
                    )));
                }
            }

            let rc = unsafe {
                libc::renameat(
                    self.fd.as_raw_fd(),
                    tmp_cstr.as_ptr(),
                    self.fd.as_raw_fd(),
                    target_cstr.as_ptr(),
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                return Err(KmError::manifest(format!(
                    "{label}: failed atomically replacing '{}': {}",
                    redact_str(&display_target.display().to_string()),
                    redact_str(&err.to_string())
                )));
            }
            guard.active = false;
            if opts.fsync_parent {
                unsafe {
                    libc::fsync(self.fd.as_raw_fd());
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let tmp_path = self.display.join(&tmp_name_str);
            let mut open_opts = std::fs::OpenOptions::new();
            open_opts.write(true).create_new(true);
            let mut f = open_opts.open(&tmp_path).map_err(|e| {
                KmError::manifest(format!(
                    "{label}: failed creating temp file '{}': {e}",
                    redact_str(&tmp_path.display().to_string())
                ))
            })?;
            let mut guard = TempUnlinkGuard {
                tmp_path: &tmp_path,
                active: true,
            };
            f.write_all(bytes)
                .and_then(|()| f.sync_all())
                .map_err(|e| {
                    KmError::manifest(format!(
                        "{label}: failed writing '{}': {e}",
                        redact_str(&display_target.display().to_string())
                    ))
                })?;
            drop(f);
            std::fs::rename(&tmp_path, &display_target).map_err(|e| {
                KmError::manifest(format!(
                    "{label}: failed atomically replacing '{}': {e}",
                    redact_str(&display_target.display().to_string())
                ))
            })?;
            guard.active = false;
            Ok(())
        }
    }

    /// Unlink a regular file inside this directory without following symlinks.
    /// Returns `Ok(true)` if removed, `Ok(false)` if not found.
    pub fn remove_regular_nofollow(&self, name: &str, label: &str) -> Result<bool, KmError> {
        validate_single_component_name(name, label)?;
        #[cfg(unix)]
        {
            let st = match fstatat_entry(self.fd.as_raw_fd(), OsStr::new(name), label) {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => {
                    return Err(KmError::manifest(format!(
                        "{label}: cannot stat '{}': {}",
                        redact_str(&self.display.join(name).display().to_string()),
                        redact_str(&e.to_string())
                    )));
                }
            };
            if st.is_symlink_or_reparse() || !st.is_file() {
                return Err(KmError::manifest(format!(
                    "{label}: refusing to remove symlink or non-regular file '{}'",
                    redact_str(&self.display.join(name).display().to_string())
                )));
            }
            let cname = os_to_cstr(OsStr::new(name), label)?;
            let rc = unsafe { libc::unlinkat(self.fd.as_raw_fd(), cname.as_ptr(), 0) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::NotFound {
                    return Ok(false);
                }
                return Err(KmError::manifest(format!(
                    "{label}: failed removing '{}': {}",
                    redact_str(&self.display.join(name).display().to_string()),
                    redact_str(&err.to_string())
                )));
            }
            Ok(true)
        }
        #[cfg(not(unix))]
        {
            let p = self.display.join(name);
            let meta = match std::fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(e) => {
                    return Err(KmError::manifest(format!("{label}: cannot stat '{}': {e}", redact_str(&p.display().to_string()))));
                }
            };
            if is_symlink_or_reparse(&meta) || !meta.is_file() {
                return Err(KmError::manifest(format!(
                    "{label}: refusing to remove symlink/reparse or non-regular file '{}'",
                    redact_str(&p.display().to_string())
                )));
            }
            std::fs::remove_file(&p).map_err(|e| {
                KmError::manifest(format!("{label}: failed removing '{}': {e}", redact_str(&p.display().to_string())))
            })?;
            Ok(true)
        }
    }

    /// Create a direct child directory with mode `0700` (if absent) and return its handle.
    pub fn ensure_subdir_nofollow(&self, name: &str, mode: u32, label: &str) -> Result<Self, KmError> {
        validate_single_component_name(name, label)?;
        #[cfg(unix)]
        {
            let cname = os_to_cstr(OsStr::new(name), label)?;
            let rc = unsafe { libc::mkdirat(self.fd.as_raw_fd(), cname.as_ptr(), mode as libc::mode_t) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    return Err(KmError::manifest(format!(
                        "{label}: cannot create directory '{}': {}",
                        redact_str(&self.display.join(name).display().to_string()),
                        redact_str(&err.to_string())
                    )));
                }
            }
            self.open_subdir_nofollow(name, label)
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            let p = self.display.join(name);
            if !p.exists() {
                std::fs::create_dir(&p).map_err(|e| {
                    KmError::manifest(format!("{label}: cannot create '{}': {e}", redact_str(&p.display().to_string())))
                })?;
            }
            Self::open_canonical_dir(&p, label)
        }
    }

    /// Verify that `self` is equal to or nested beneath `anchor` by walking `..`
    /// descriptors and comparing OS `FileIdentity` values.
    pub fn verify_within(&self, anchor: &DirHandle, label: &str) -> Result<(), KmError> {
        let anchor_id = anchor.identity()?;
        let mut cur_id = self.identity()?;
        if cur_id == anchor_id {
            return Ok(());
        }
        #[cfg(unix)]
        {
            let mut cur_fd = unsafe { libc::dup(self.fd.as_raw_fd()) };
            if cur_fd < 0 {
                return Err(KmError::manifest(format!("{label}: dup failed")));
            }
            let mut cur_owned = unsafe { OwnedFd::from_raw_fd(cur_fd) };
            let dotdot = CString::new("..").expect("static");
            for _ in 0..128 {
                let next_raw = unsafe {
                    libc::openat(
                        cur_owned.as_raw_fd(),
                        dotdot.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if next_raw < 0 {
                    break;
                }
                let next_owned = unsafe { OwnedFd::from_raw_fd(next_raw) };
                let next_id = fstat_dir_identity(next_owned.as_raw_fd()).map_err(|e| {
                    KmError::manifest(format!("{label}: fstat failed: {e}"))
                })?;
                if next_id == anchor_id {
                    return Ok(());
                }
                if next_id == cur_id {
                    break; // reached filesystem root
                }
                cur_id = next_id;
                cur_fd = next_owned.as_raw_fd();
                let _ = cur_fd;
                cur_owned = next_owned;
            }
            Err(KmError::manifest(format!(
                "{label}: directory '{}' is outside anchor '{}'",
                redact_str(&self.display.display().to_string()),
                redact_str(&anchor.display.display().to_string())
            )))
        }
        #[cfg(not(unix))]
        {
            let _ = cur_id;
            if self.display.starts_with(&anchor.display) {
                Ok(())
            } else {
                Err(KmError::manifest(format!(
                    "{label}: directory '{}' is outside anchor '{}'",
                    redact_str(&self.display.display().to_string()),
                    redact_str(&anchor.display.display().to_string())
                )))
            }
        }
    }
}

#[cfg(unix)]
unsafe fn libc_errno_ptr() -> *mut libc::c_int {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        unsafe { libc::__error() }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        unsafe { libc::__errno_location() }
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        unsafe { libc::__errno_location() }
    }
}

#[cfg(not(unix))]
fn metadata_to_entry_stat(meta: &std::fs::Metadata, p: &Path) -> EntryStat {
    let is_reparse = is_symlink_or_reparse(meta);
    let ft = if meta.file_type().is_symlink() {
        EntryFileType::Symlink
    } else if meta.is_file() {
        EntryFileType::File
    } else if meta.is_dir() {
        EntryFileType::Dir
    } else {
        EntryFileType::Other
    };
    EntryStat {
        file_type: ft,
        is_reparse,
        len: meta.len(),
        mode: 0,
        uid: 0,
        readonly: meta.permissions().readonly(),
        identity: FileIdentity::from_metadata(meta, p),
    }
}

/// Ensure directory `path` exists without following symlinks on newly traversed tail components.
/// If `path` already exists, verifies it is a real directory (not a symlink/reparse point).
pub fn ensure_dir_nofollow(path: &Path, label: &str) -> Result<DirHandle, KmError> {
    if path.as_os_str().is_empty() || path == Path::new(".") {
        return DirHandle::open_canonical_dir(Path::new("."), label);
    }
    // Check if the path already exists without following a trailing symlink.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            return Err(KmError::manifest(format!(
                "{label}: refusing symlink/reparse or non-directory '{}'",
                redact_str(&path.display().to_string())
            )));
        }
        return DirHandle::open_canonical_dir(path, label);
    }

    // Walk back to the deepest existing ancestor, canonicalize that trusted root once,
    // and create missing tail components via mkdirat (no symlink following).
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        if cur.as_os_str().is_empty() {
            cur = PathBuf::from(".");
            break;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(KmError::manifest(format!(
                        "{label}: refusing symlink/reparse or non-directory ancestor '{}'",
                        redact_str(&cur.display().to_string())
                    )));
                }
                break;
            }
            Err(_) => {
                if let Some(name) = cur.file_name() {
                    missing.push(name.to_os_string());
                    cur.pop();
                } else {
                    return Err(KmError::manifest(format!(
                        "{label}: cannot determine existing ancestor for '{}'",
                        redact_str(&path.display().to_string())
                    )));
                }
            }
        }
    }

    let canon_base = std::fs::canonicalize(&cur).map_err(|e| {
        KmError::manifest(format!(
            "{label}: cannot access ancestor '{}': {}",
            redact_str(&cur.display().to_string()),
            redact_str(&e.to_string())
        ))
    })?;
    let mut handle = DirHandle::open_canonical_dir(&canon_base, label)?;
    for seg in missing.into_iter().rev() {
        let name = seg.to_str().ok_or_else(|| {
            KmError::manifest(format!("{label}: non-UTF-8 directory component"))
        })?;
        handle = handle.ensure_subdir_nofollow(name, 0o755, label)?;
    }
    Ok(handle)
}

/// Convenience wrapper over `ensure_dir_nofollow` + `DirHandle::write_atomic_0600`.
pub fn write_atomic_file_0600(
    target: &Path,
    bytes: &[u8],
    opts: AtomicWriteOptions,
    label: &str,
) -> Result<(), KmError> {
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if is_symlink_or_reparse(&meta) {
            return Err(KmError::manifest(format!(
                "{label}: refusing symlinked output path '{}'",
                redact_str(&target.display().to_string())
            )));
        }
        if !meta.is_file() {
            return Err(KmError::manifest(format!(
                "{label}: refusing non-regular output path '{}'",
                redact_str(&target.display().to_string())
            )));
        }
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| KmError::manifest(format!("{label}: target has no valid UTF-8 filename")))?;
    let dir = if opts.create_parents {
        ensure_dir_nofollow(parent, label)?
    } else {
        DirHandle::open_canonical_dir(parent, label)?
    };
    dir.write_atomic_0600(file_name, bytes, opts, label)
}

/// Stat without following symlinks (returning `std::io::Result<std::fs::Metadata>`).
pub fn stat_nofollow(path: &Path) -> std::io::Result<std::fs::Metadata> {
    std::fs::symlink_metadata(path)
}

/// Stat following symlinks (prefer `stat_nofollow` or `DirHandle::stat_entry_nofollow` for untrusted paths).
pub fn stat_follow(path: &Path) -> std::io::Result<std::fs::Metadata> {
    std::fs::metadata(path)
}

/// Read directory entries (prefer `DirHandle::read_dir_nofollow` for confined walks).
pub fn read_dir_entries(path: &Path) -> std::io::Result<std::fs::ReadDir> {
    std::fs::read_dir(path)
}

/// Canonicalize a path for identity comparison or trusted-root lookup.
pub fn canonicalize_path(path: &Path) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(path)
}

/// Display-only canonical path helper. Returned value must never be used for authority.
pub fn display_canonical_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Read raw symlink target without following.
pub fn read_link_path(path: &Path) -> std::io::Result<PathBuf> {
    std::fs::read_link(path)
}

/// Remove a file without following symlinks.
pub fn remove_file_nofollow(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to remove symlink/reparse or non-regular file",
        ));
    }
    std::fs::remove_file(path)
}

/// Create missing directories (rejects symlink/reparse components on traversed tail).
pub fn create_dir_all_nofollow(path: &Path) -> std::io::Result<()> {
    ensure_dir_nofollow(path, "create_dir_all_nofollow")
        .map(|_| ())
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// Compare OS-level file identity of `a` and `b` without following symlinks.
pub fn same_file_identity_nofollow(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) else {
        return false;
    };
    if is_symlink_or_reparse(&ma) || is_symlink_or_reparse(&mb) {
        return false;
    }
    #[cfg(unix)]
    {
        ma.dev() == mb.dev() && ma.ino() == mb.ino()
    }
    #[cfg(not(unix))]
    {
        match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => ca == cb,
            _ => false,
        }
    }
}

/// Canonicalize the deepest existing ancestor of `path` while preserving any non-existent
/// tail components, refusing symlink/reparse points on the probed existing component.
pub fn canonicalize_preserving_tail(path: &Path) -> Option<PathBuf> {
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = path;
    loop {
        if let Ok(meta) = std::fs::symlink_metadata(probe) {
            if is_symlink_or_reparse(&meta) {
                return None;
            }
            let canon = std::fs::canonicalize(probe).ok()?;
            let mut out = canon;
            for seg in missing.into_iter().rev() {
                out.push(seg);
            }
            return Some(out);
        }
        let name = probe.file_name()?;
        missing.push(name.to_os_string());
        probe = probe.parent()?;
    }
}

/// Reject any symlink/reparse point between `path` and `anchor` (inclusive of `path`).
pub fn reject_symlink_ancestors_under(path: &Path, anchor: &Path, label: &str) -> Result<(), KmError> {
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if is_symlink_or_reparse(&meta) {
                return Err(KmError::manifest(format!(
                    "{label}: refusing symlink ancestor '{}'",
                    redact_str(&cur.display().to_string())
                )));
            }
        }
        if cur == anchor {
            return Ok(());
        }
        if !cur.pop() || cur.as_os_str().is_empty() {
            return Ok(());
        }
    }
}

/// Owner-only (`0700`) ephemeral empty directory removed automatically on `Drop`.
pub struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    pub fn create(prefix: &str) -> Result<Self, KmError> {
        let base = std::env::temp_dir();
        let safe_prefix: String = prefix
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        let pfx = if safe_prefix.is_empty() { "km-priv" } else { &safe_prefix };
        for _ in 0..16 {
            let candidate = base.join(format!("{pfx}-{}-{}", std::process::id(), random_hex_suffix(8)));
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
                    Ok(()) => return Ok(Self { path: candidate }),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(KmError::manifest(format!(
                            "failed creating private temp dir: {}",
                            redact_str(&e.to_string())
                        )));
                    }
                }
            }
            #[cfg(not(unix))]
            {
                match std::fs::create_dir(&candidate) {
                    Ok(()) => return Ok(Self { path: candidate }),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(KmError::manifest(format!(
                            "failed creating private temp dir: {}",
                            redact_str(&e.to_string())
                        )));
                    }
                }
            }
        }
        Err(KmError::manifest("failed allocating unique private temp directory"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Returns true if `path` is a regular file with an executable bit set (on Unix).
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_atomic_0600_and_refuse_readonly() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("secret.json");
        write_atomic_file_0600(&target, b"{\"a\":1}", AtomicWriteOptions::default(), "test").unwrap();
        let data = std::fs::read_to_string(&target).unwrap();
        assert_eq!(data, "{\"a\":1}");
        #[cfg(unix)]
        {
            let mode = std::fs::symlink_metadata(&target).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o600);
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o400)).unwrap();
            let err = write_atomic_file_0600(
                &target,
                b"{\"a\":2}",
                AtomicWriteOptions {
                    refuse_readonly_target: true,
                    create_parents: false,
                    fsync_parent: true,
                },
                "test",
            );
            assert!(err.is_err());
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    #[test]
    fn dir_handle_refuses_traversal_and_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let root = DirHandle::open_dir_confined_nofollow(tmp.path(), Path::new("."), "test").unwrap();
        assert!(root.stat_entry_nofollow("..", "test").is_err());
        assert!(root.stat_entry_nofollow("a/b", "test").is_err());
        #[cfg(unix)]
        {
            let outside = tempfile::tempdir().unwrap();
            let secret = outside.path().join("secret.txt");
            std::fs::write(&secret, b"nope").unwrap();
            let link = tmp.path().join("escape.txt");
            std::os::unix::fs::symlink(&secret, &link).unwrap();
            assert!(root.open_regular_nofollow("escape.txt", "test").is_err());
            assert!(root.remove_regular_nofollow("escape.txt", "test").is_err());
            assert!(root
                .write_atomic_0600("escape.txt", b"x", AtomicWriteOptions::default(), "test")
                .is_err());
        }
    }

    #[test]
    fn private_temp_dir_is_0700_and_cleaned_up() {
        let p = {
            let td = PrivateTempDir::create("km-test").unwrap();
            let path = td.path().to_path_buf();
            assert!(path.is_dir());
            #[cfg(unix)]
            {
                let mode = std::fs::symlink_metadata(&path).unwrap().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
            path
        };
        assert!(!p.exists());
    }
}
