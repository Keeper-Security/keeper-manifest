//! Regression test for Codex C119-1: MCP manifest path TOCTOU subdir-swap escape.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use km_mcp::{McpServerConfig, call_tool};
use serde_json::json;

#[cfg(target_os = "macos")]
fn swap_paths(a: &std::path::Path, b: &std::path::Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    extern "C" {
        fn renamex_np(
            from: *const core::ffi::c_char,
            to: *const core::ffi::c_char,
            flags: core::ffi::c_uint,
        ) -> core::ffi::c_int;
    }
    const RENAME_SWAP: core::ffi::c_uint = 0x0000_0002;
    let ca = CString::new(a.as_os_str().as_bytes())?;
    let cb = CString::new(b.as_os_str().as_bytes())?;
    let rc = unsafe { renamex_np(ca.as_ptr(), cb.as_ptr(), RENAME_SWAP) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(unix)]
#[tokio::test]
async fn c119_1_subdir_swap_race_cannot_read_outside_workspace() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = tmp.path().join("ws");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::create_dir_all(&outside).expect("mkdir outside");

    let inside_manifest = "schema: keeper-vault.v1\nname: inside\nrecords:\n  - uid_ref: inside.safe\n    title: Inside\n    type: login\n    fields:\n      - type: login\n        value: [user]\n";
    let outside_manifest = "schema: keeper-vault.v1\nname: outside\nrecords:\n  - uid_ref: outside.escaped\n    title: OUTSIDE_ESCAPE\n    type: login\n    fields:\n      - type: login\n        value: [attacker]\n";

    fs::write(outside.join("vault.yaml"), outside_manifest).expect("write outside");

    let sub_slot = ws.join("sub");
    let link_slot = ws.join(".sub_link");
    fs::create_dir_all(&sub_slot).expect("mkdir sub_slot");
    fs::write(sub_slot.join("vault.yaml"), inside_manifest).expect("write inside");
    symlink(&outside, &link_slot).expect("symlink link_slot");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_swap = Arc::clone(&stop);
    let sub_swap = sub_slot.clone();
    let link_swap = link_slot.clone();

    let swapper = thread::spawn(move || {
        while !stop_swap.load(Ordering::Relaxed) {
            #[cfg(target_os = "macos")]
            {
                let _ = swap_paths(&sub_swap, &link_swap);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let tmp_slot = sub_swap.with_file_name(".sub_tmp");
                if fs::rename(&sub_swap, &tmp_slot).is_ok() {
                    let _ = fs::rename(&link_swap, &sub_swap);
                    let _ = fs::rename(&tmp_slot, &link_swap);
                }
            }
        }
    });

    let cfg = McpServerConfig {
        workspace_root: Some(ws.clone()),
        ..McpServerConfig::default()
    };

    let escaped_hits = Arc::new(AtomicUsize::new(0));
    let inside_hits = Arc::new(AtomicUsize::new(0));
    let rejected_hits = Arc::new(AtomicUsize::new(0));
    let first_escape = Arc::new(Mutex::new(String::new()));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let cfg = cfg.clone();
        let stop = Arc::clone(&stop);
        let escaped_hits = Arc::clone(&escaped_hits);
        let inside_hits = Arc::clone(&inside_hits);
        let rejected_hits = Arc::clone(&rejected_hits);
        let first_escape = Arc::clone(&first_escape);
        handles.push(tokio::spawn(async move {
            for _ in 0..1_000 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let (resp, is_err) = call_tool(
                    "keeper-manifest.validate_manifest",
                    &json!({ "manifest_path": "sub/vault.yaml" }),
                    &cfg,
                )
                .await;
                let text = resp.to_string();
                if text.contains("OUTSIDE_ESCAPE")
                    || text.contains("outside.escaped")
                    || text.contains("\"name\":\"outside\"")
                    || text.contains("\"manifest\":\"outside\"")
                {
                    escaped_hits.fetch_add(1, Ordering::Relaxed);
                    let mut guard = first_escape.lock().unwrap();
                    if guard.is_empty() {
                        *guard = text;
                    }
                    stop.store(true, Ordering::Relaxed);
                    break;
                }
                if is_err {
                    rejected_hits.fetch_add(1, Ordering::Relaxed);
                } else {
                    inside_hits.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    for h in handles {
        h.await.expect("join reader");
    }
    stop.store(true, Ordering::Relaxed);
    swapper.join().expect("join swapper");

    let escaped = escaped_hits.load(Ordering::Relaxed);
    let inside = inside_hits.load(Ordering::Relaxed);
    let rejected = rejected_hits.load(Ordering::Relaxed);
    let sample = first_escape.lock().unwrap().clone();
    println!(
        "C119-1_RACE_SWAP: escaped_hits={escaped} inside_hits={inside} rejected_hits={rejected} sample={sample}"
    );
    assert_eq!(
        escaped, 0,
        "workspace escape occurred via subdir symlink swap race: {sample}"
    );
}
