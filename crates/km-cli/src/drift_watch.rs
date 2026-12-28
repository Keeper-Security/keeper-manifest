//! `keeper-manifest drift-watch` — autonomous PAM & Vault drift detection engine.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Args;
use serde::Serialize;
use serde_json::{json, Value};

use km_core::governance::validate_webhook_url;
use km_core::{
    Change, ChangeKind, Plan, check_plan_against_locks, compute_any_family_plan,
    compute_ksm_diff, compute_vault_diff, ksm_apply_order, redact_str, redact_value,
    utc_timestamp, vault_record_apply_order,
};
use km_provider::{KprConnectConfig, KprProvider, MockProvider, PushWaitOutcome};
use km_schema::{
    KSM_FAMILY, KmError, KsmManifestV1, VAULT_FAMILY, VaultManifestV1, canonicalize_document,
    check_live_family_supported, extract_lock_intents, parse_raw_manifest_text,
    read_file_nofollow_bounded, read_manifest_text_safe, validate_manifest_document,
};

const EXIT_CLEAN: u8 = 0;
const EXIT_ERROR: u8 = 1;
const EXIT_DRIFT: u8 = 2;
const EXIT_CONFLICT: u8 = 4;

/// CLI arguments for `keeper-manifest drift-watch`.
#[derive(Debug, Clone, Args)]
pub struct DriftWatchArgs {
    /// Manifest file path(s) or directory containing manifests.
    #[arg(value_name = "MANIFEST_PATHS", required = true, num_args = 1..)]
    pub manifest_paths: Vec<PathBuf>,

    /// Run a single poll cycle and exit immediately (`0` clean, `2` drift, `4` conflict).
    #[arg(long)]
    pub once: bool,

    /// Poll interval in seconds between continuous watch cycles.
    #[arg(long, default_value_t = 300)]
    pub interval: u64,

    /// Allow flagging managed resources omitted from the manifest as delete drift.
    #[arg(long)]
    pub allow_delete: bool,

    /// Emit structured drift-watch report as JSON on stdout.
    #[arg(long = "json")]
    pub as_json: bool,

    /// Outgoing HTTP(S) webhook URL for drift/conflict notifications (SSRF-validated).
    #[arg(
        long = "webhook-url",
        visible_alias = "slack-webhook",
        env = "KEEPER_MANIFEST_SLACK_WEBHOOK",
        hide_env_values = true
    )]
    pub webhook_url: Option<String>,

    /// Optional Slack channel override for webhook notifications.
    #[arg(long)]
    pub slack_channel: Option<String>,

    /// Seed offline `MockProvider` state from this `keeper-vault.v1` manifest before diffing.
    #[arg(long = "state-from")]
    pub state_from: Option<PathBuf>,

    /// Suppress external side-effects such as webhook POSTs and auto-remediation.
    #[arg(long)]
    pub dry_run: bool,

    /// Optional GitHub `owner/repo` target for remediation metadata.
    #[arg(long, env = "KEEPER_MANIFEST_GITHUB_REPO", hide_env_values = true)]
    pub github_repo: Option<String>,

    /// Optional GitHub token (never printed).
    #[arg(long, env = "GITHUB_TOKEN", hide_env_values = true)]
    pub github_token: Option<String>,

    /// Base branch for remediation PR metadata.
    #[arg(long, default_value = "main")]
    pub pr_base: String,

    /// Optional ServiceNow instance hostname.
    #[arg(long, env = "KEEPER_MANIFEST_SERVICENOW_INSTANCE", hide_env_values = true)]
    pub servicenow_instance: Option<String>,

    /// Optional ServiceNow API credentials (never printed).
    #[arg(long, env = "KEEPER_MANIFEST_SERVICENOW_API_KEY", hide_env_values = true)]
    pub servicenow_api_key: Option<String>,

    /// Poll manifest mtimes for local GitOps workflows.
    #[arg(long)]
    pub git_poll: bool,

    /// Automatically apply drifted manifests when permitted.
    #[arg(long)]
    pub auto_apply: bool,

    /// Refuse `--auto-apply` when the git working tree has uncommitted changes.
    #[arg(long)]
    pub require_clean_git: bool,

    /// Subscribe to Keeper real-time WebSocket push notifications (`keeper-push`) to wake immediately on vault/router changes, falling back to `--interval` polling if unavailable.
    #[arg(long)]
    pub push: bool,

    /// Enable verbose diagnostic logging to stderr.
    #[arg(short, long)]
    pub verbose: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ManifestDriftEntry {
    pub manifest_path: String,
    pub manifest_name: String,
    pub family: String,
    pub status: String,
    pub exit_code: u8,
    pub summary: Value,
    pub plan: Value,
}

/// Execute `keeper-manifest drift-watch` and return `0` (clean), `2` (drift), `4` (conflict), or error code.
pub async fn cmd_drift_watch(
    args: &DriftWatchArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let is_live = match provider.trim().to_ascii_lowercase().as_str() {
        "mock" => false,
        "commander" | "kpr" => true,
        "service" => {
            eprintln!("capability error: provider 'service' is not implemented in CLI mode");
            return 5;
        }
        other => {
            eprintln!(
                "validation failed: Invalid value for '--provider': '{}' is not one of 'mock', 'commander', 'kpr', 'service'.",
                redact_str(other)
            );
            return EXIT_DRIFT;
        }
    };

    let validated_webhook = if let Some(ref raw_url) = args.webhook_url {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            None
        } else {
            match validate_webhook_url(trimmed) {
                Ok(parsed) => Some(parsed.as_str().to_string()),
                Err(err) => {
                    eprintln!("webhook error: {}", redact_str(&err.format_with_hint()));
                    return err.exit_code() as u8;
                }
            }
        }
    } else {
        None
    };

    if args.auto_apply && args.require_clean_git && !args.dry_run && !git_working_tree_is_clean() {
        eprintln!(
            "error: --auto-apply refused because git working tree is dirty or unverifiable."
        );
        return EXIT_ERROR;
    }

    let targets = match resolve_manifest_targets(&args.manifest_paths) {
        Ok(list) => list,
        Err(err) => {
            eprintln!("manifest error: {}", redact_str(&err.format_with_hint()));
            return err.exit_code() as u8;
        }
    };

    let base_interval = args.interval.max(1);
    let mut current_interval_secs = base_interval as f64;

    loop {
        let (cycle_code, entries, webhook_sent) = run_single_watch_cycle(
            &targets,
            args,
            is_live,
            kpr_cfg,
            validated_webhook.as_deref(),
        )
        .await;

        let once_push_status = if args.push && args.once {
            Some(probe_push_status_once(is_live, kpr_cfg).await)
        } else {
            None
        };

        emit_cycle_output(
            args,
            cycle_code,
            &entries,
            webhook_sent,
            once_push_status.as_ref(),
        );

        if args.once || !matches!(cycle_code, EXIT_CLEAN | EXIT_DRIFT | EXIT_CONFLICT) {
            return cycle_code;
        }

        if cycle_code != EXIT_CLEAN {
            current_interval_secs = base_interval as f64;
        } else {
            let cap = (base_interval.saturating_mul(10)).min(3600) as f64;
            if current_interval_secs < cap {
                current_interval_secs = (current_interval_secs * 1.5).min(cap);
            }
        }

        let wait_dur = Duration::from_secs_f64(current_interval_secs);
        if args.push && is_live {
            let outcome = tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    return cycle_code;
                }
                res = wait_live_push(kpr_cfg, wait_dur) => res,
            };
            match outcome {
                Ok(PushWaitOutcome::Event { summary }) => {
                    if args.verbose {
                        eprintln!("push wake event: {}", redact_str(&summary));
                    }
                    current_interval_secs = base_interval as f64;
                    continue;
                }
                Ok(PushWaitOutcome::Timeout) => {}
                Ok(PushWaitOutcome::Unavailable { reason }) => {
                    if args.verbose {
                        eprintln!(
                            "push unavailable, falling back to polling: {}",
                            redact_str(&reason)
                        );
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(wait_dur) => {}
                        _ = tokio::signal::ctrl_c() => {
                            return cycle_code;
                        }
                    }
                }
                Err(err) => {
                    if args.verbose {
                        eprintln!(
                            "push connect failed, falling back to polling: {}",
                            redact_str(&err.to_string())
                        );
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(wait_dur) => {}
                        _ = tokio::signal::ctrl_c() => {
                            return cycle_code;
                        }
                    }
                }
            }
        } else {
            tokio::select! {
                _ = tokio::time::sleep(wait_dur) => {}
                _ = tokio::signal::ctrl_c() => {
                    return cycle_code;
                }
            }
        }
    }
}

async fn probe_push_status_once(is_live: bool, kpr_cfg: &KprConnectConfig) -> Value {
    if !is_live {
        return json!({
            "enabled": true,
            "connected": false,
            "mode": "mock_timer_fallback",
        });
    }
    match KprProvider::connect(kpr_cfg).await {
        Ok(kpr) => match kpr.push_status_probe().await {
            Ok(mut probe) => {
                if let Some(obj) = probe.as_object_mut() {
                    obj.insert("enabled".to_string(), Value::Bool(true));
                }
                probe
            }
            Err(err) => json!({
                "enabled": true,
                "connected": false,
                "available": false,
                "state": "Disconnected",
                "error": redact_str(&err.to_string()),
            }),
        },
        Err(err) => json!({
            "enabled": true,
            "connected": false,
            "available": false,
            "state": "Disconnected",
            "error": redact_str(&err.to_string()),
        }),
    }
}

async fn wait_live_push(
    kpr_cfg: &KprConnectConfig,
    timeout: Duration,
) -> Result<PushWaitOutcome, KmError> {
    let kpr = KprProvider::connect(kpr_cfg).await?;
    kpr.wait_for_push_event(timeout).await
}

async fn run_single_watch_cycle(
    targets: &[PathBuf],
    args: &DriftWatchArgs,
    is_live: bool,
    kpr_cfg: &KprConnectConfig,
    webhook_url: Option<&str>,
) -> (u8, Vec<ManifestDriftEntry>, bool) {
    let mut entries = Vec::with_capacity(targets.len());
    let mut has_drift = false;
    let mut has_conflict = false;
    let mut webhook_sent = false;

    for path in targets {
        let plan_res = evaluate_manifest_plan(
            path,
            args.allow_delete,
            args.state_from.as_deref(),
            is_live,
            kpr_cfg,
        )
        .await;

        let (family, plan) = match plan_res {
            Ok(pair) => pair,
            Err(err) => {
                eprintln!(
                    "drift-watch error ({}): {}",
                    redact_str(&path.to_string_lossy()),
                    redact_str(&err.format_with_hint())
                );
                return (err.exit_code() as u8, entries, webhook_sent);
            }
        };

        let item_code = if !plan.conflicts().is_empty() {
            has_conflict = true;
            EXIT_CONFLICT
        } else if plan.is_clean() {
            EXIT_CLEAN
        } else {
            has_drift = true;
            EXIT_DRIFT
        };

        let status = match item_code {
            EXIT_CLEAN => "clean",
            EXIT_DRIFT => "drift",
            _ => "conflict",
        };

        let summary = json!({
            "create": plan.creates().len(),
            "update": plan.updates().len(),
            "delete": plan.deletes().len(),
            "conflict": plan.conflicts().len(),
            "noop": plan.noops().len(),
        });

        let entry = ManifestDriftEntry {
            manifest_path: redact_str(&path.to_string_lossy()),
            manifest_name: redact_str(&plan.manifest_name),
            family,
            status: status.to_string(),
            exit_code: item_code,
            summary,
            plan: redact_value(&plan.to_json_value(false)),
        };

        if item_code != EXIT_CLEAN && !args.dry_run {
            if let Some(url) = webhook_url {
                if post_drift_webhook(url, &entry, args.slack_channel.as_deref()).await {
                    webhook_sent = true;
                }
            }
        }

        entries.push(entry);
    }

    let aggregate_code = if has_conflict {
        EXIT_CONFLICT
    } else if has_drift {
        EXIT_DRIFT
    } else {
        EXIT_CLEAN
    };

    (aggregate_code, entries, webhook_sent)
}

fn emit_cycle_output(
    args: &DriftWatchArgs,
    cycle_code: u8,
    entries: &[ManifestDriftEntry],
    webhook_sent: bool,
    push_status: Option<&Value>,
) {
    let overall_status = match cycle_code {
        EXIT_CLEAN => "clean",
        EXIT_DRIFT => "drift",
        EXIT_CONFLICT => "conflict",
        _ => "error",
    };

    if args.as_json {
        let has_drift_flag = entries.iter().any(|e| e.exit_code == EXIT_DRIFT);
        let mut payload = json!({
            "timestamp": utc_timestamp(),
            "status": overall_status,
            "exit_code": cycle_code,
            "has_drift": has_drift_flag,
            "drift_detected": has_drift_flag,
            "has_conflict": entries.iter().any(|e| e.exit_code == EXIT_CONFLICT),
            "dry_run": args.dry_run,
            "webhook_notified": webhook_sent,
            "manifests": entries,
        });
        if let (Some(push_val), Some(obj)) = (push_status, payload.as_object_mut()) {
            obj.insert("push".to_string(), push_val.clone());
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else {
        if let Some(push_val) = push_status {
            let state = push_val
                .get("state")
                .or_else(|| push_val.get("mode"))
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let connected = push_val
                .get("connected")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            println!("[PUSH] state={} connected={}", redact_str(state), connected);
        }
        for e in entries {
            let c = e.summary.get("create").and_then(Value::as_u64).unwrap_or(0);
            let u = e.summary.get("update").and_then(Value::as_u64).unwrap_or(0);
            let d = e.summary.get("delete").and_then(Value::as_u64).unwrap_or(0);
            let x = e.summary.get("conflict").and_then(Value::as_u64).unwrap_or(0);
            println!(
                "[{}] {} ({}) -> +{} ~{} -{} !{}",
                e.status.to_ascii_uppercase(),
                e.manifest_path,
                e.family,
                c,
                u,
                d,
                x
            );
        }
    }
}

fn resolve_manifest_targets(inputs: &[PathBuf]) -> Result<Vec<PathBuf>, KmError> {
    let mut resolved = Vec::new();
    for item in inputs {
        if !item.exists() {
            return Err(KmError::manifest(format!(
                "manifest path '{}' does not exist",
                item.display()
            )));
        }
        if item.is_file() {
            resolved.push(item.clone());
        } else if item.is_dir() {
            collect_dir_manifests(item, &mut resolved)?;
        }
    }
    resolved.sort();
    resolved.dedup();
    if resolved.is_empty() {
        return Err(KmError::manifest(
            "no manifest files (.yaml, .yml, .json with schema) found in target path(s)",
        ));
    }
    Ok(resolved)
}

fn collect_dir_manifests(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), KmError> {
    collect_dir_manifests_inner(dir, out, 0)
}

fn collect_dir_manifests_inner(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<(), KmError> {
    const MAX_WALK_DEPTH: usize = 32;
    if depth > MAX_WALK_DEPTH {
        return Err(KmError::manifest(format!(
            "directory nesting exceeds max depth ({MAX_WALK_DEPTH}): {}",
            dir.display()
        )));
    }
    let entries = km_core::boundaries::fs::read_dir_entries(dir).map_err(|e| {
        KmError::manifest(format!("failed reading directory '{}': {e}", dir.display()))
    })?;
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|d| d.path())).collect();
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name.ends_with(".checkpoint.json") || name == "bundle.json" {
            continue;
        }
        let Ok(meta) = km_core::boundaries::fs::stat_nofollow(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_dir_manifests_inner(&path, out, depth + 1)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "yaml" | "yml" | "json") {
            continue;
        }
        if let Ok(val) = load_raw_manifest_value(&path) {
            if val
                .get("schema")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
            {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn load_raw_manifest_value(path: &Path) -> Result<Value, KmError> {
    let text = read_manifest_text_safe(path)?;
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    parse_raw_manifest_text(&text, is_json)
}

async fn evaluate_manifest_plan(
    path: &Path,
    allow_delete: bool,
    state_from: Option<&Path>,
    is_live: bool,
    kpr_cfg: &KprConnectConfig,
) -> Result<(String, Plan), KmError> {
    let stem_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("manifest")
        .to_string();

    let raw = load_raw_manifest_value(path)?;
    let (cleaned, lock_intents) = extract_lock_intents(&raw)?;
    let doc = canonicalize_document(&cleaned)?;
    let family = validate_manifest_document(&doc)?;
    let manifest_name = crate::effective_doc_manifest_name(&doc, &family, &stem_name);

    if is_live {
        if state_from.is_some() {
            return Err(KmError::capability(
                "state-from is mock-only (--state-from seeds the offline MockProvider)",
                Some("use `--provider mock` or omit --state-from".to_string()),
            ));
        }
        check_live_family_supported(&family)?;
    }

    let mut plan = match (family.as_str(), is_live) {
        (VAULT_FAMILY, false) => {
            let mock = seed_mock_vault_state(state_from, &manifest_name)?;
            let vm = VaultManifestV1::from_document(&doc)?;
            let order = vault_record_apply_order(&vm)?;
            let mut changes =
                compute_vault_diff(&vm, &mock.discover(), &manifest_name, allow_delete, false)?;
            stamp_manifest_name(&mut changes, &manifest_name);
            let mut p = Plan::new(manifest_name.clone(), changes, order);
            p.allow_delete = allow_delete;
            p
        }
        (KSM_FAMILY, false) => {
            let mock = seed_mock_vault_state(state_from, &manifest_name)?;
            let km = KsmManifestV1::from_document(&doc)?;
            let order = ksm_apply_order(&km)?;
            let live_state = serde_json::to_value(mock.discover_ksm_state()).unwrap_or_default();
            let mut changes = compute_ksm_diff(&km, &live_state, &manifest_name, allow_delete);
            stamp_manifest_name(&mut changes, &manifest_name);
            let mut p = Plan::new(manifest_name.clone(), changes, order);
            p.allow_delete = allow_delete;
            p
        }
        (_, false) => {
            let mock = seed_mock_any_state(state_from, &family, &manifest_name)?;
            let live_state = mock.snapshot_for_any_family(&family, &doc, &manifest_name);
            compute_any_family_plan(
                &family,
                &doc,
                &live_state,
                &manifest_name,
                allow_delete,
                false,
            )?
        }
        (VAULT_FAMILY, true) => {
            let vm = VaultManifestV1::from_document(&doc)?;
            let order = vault_record_apply_order(&vm)?;
            let kpr = KprProvider::connect(kpr_cfg).await?;
            let live = kpr.discover_vault_records().await?;
            let trash_obs = kpr.observe_vault_trash().await;
            if let km_core::TrashObservation::Unavailable(ref reason) = trash_obs {
                eprintln!("warning: could not inspect Keeper Trash for conflicts: {reason}");
            }
            let mut changes = compute_vault_diff(&vm, &live, &manifest_name, allow_delete, false)?;
            km_core::apply_vault_trash_conflicts(&vm, &trash_obs, &mut changes);
            for gap in kpr.unsupported_vault_capabilities(&vm) {
                let mut conflict = Change::new(
                    ChangeKind::Conflict,
                    None,
                    "capability",
                    "unsupported-by-provider",
                );
                conflict.reason = Some(gap);
                changes.insert(0, conflict);
            }
            stamp_manifest_name(&mut changes, &manifest_name);
            let mut p = Plan::new(manifest_name.clone(), changes, order);
            p.allow_delete = allow_delete;
            p
        }
        (KSM_FAMILY, true) => {
            let km = KsmManifestV1::from_document(&doc)?;
            let order = ksm_apply_order(&km)?;
            let base_kpr = KprProvider::connect(kpr_cfg).await?;
            let effective_kpr = if let Some(ref tmc) = km.target_mc {
                base_kpr.with_target_mc(tmc).await?
            } else {
                base_kpr
            };
            let live_map = effective_kpr.discover_ksm_state(&km, &manifest_name).await?;
            let live_state = serde_json::to_value(live_map).unwrap_or_default();
            let mut changes = compute_ksm_diff(&km, &live_state, &manifest_name, allow_delete);
            stamp_manifest_name(&mut changes, &manifest_name);
            let mut p = Plan::new(manifest_name.clone(), changes, order);
            p.allow_delete = allow_delete;
            p
        }
        (other, true) => {
            let workdir = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let live_state = match KprProvider::connect(kpr_cfg).await {
                Ok(kpr) => kpr.discover_any_family(other, &doc, &manifest_name, workdir).await?,
                Err(conn_err)
                    if matches!(
                        other,
                        "keeper-k8s-eso.v1"
                            | "keeper-terraform.v1"
                            | "ai-token.v1"
                            | "keeper-ai-policy.v1"
                    ) =>
                {
                    km_provider::kpr_proto_workflows::discover_slice4_live(
                        None,
                        kpr_cfg.folder_uid.as_deref(),
                        other,
                        &doc,
                        &manifest_name,
                        workdir,
                    )
                    .await?
                    .ok_or(conn_err)?
                }
                Err(conn_err) => return Err(conn_err),
            };
            let mut p =
                compute_any_family_plan(other, &doc, &live_state, &manifest_name, allow_delete, true)?;
            stamp_manifest_name(&mut p.changes, &manifest_name);
            p.allow_delete = allow_delete;
            p
        }
    };

    plan.allow_delete = allow_delete;

    if !lock_intents.is_empty() {
        let warnings = check_plan_against_locks(&plan, &lock_intents, path, true)?;
        for w in warnings {
            eprintln!("lock warning: {}", redact_str(&w));
        }
    }

    Ok((family, plan))
}

fn stamp_manifest_name(changes: &mut [Change], manifest_name: &str) {
    for c in changes {
        if c.manifest_name.is_none() {
            c.manifest_name = Some(manifest_name.to_string());
        }
    }
}

fn seed_mock_vault_state(
    state_from: Option<&Path>,
    target_manifest_name: &str,
) -> Result<MockProvider, KmError> {
    let mut mock = MockProvider::new(Some(target_manifest_name));
    let Some(seed_path) = state_from else {
        return Ok(mock);
    };
    if !seed_path.is_file() {
        return Err(KmError::capability(
            format!("--state-from path does not exist ({})", seed_path.display()),
            None,
        ));
    }
    let raw = load_raw_manifest_value(seed_path)?;
    let (cleaned, _) = extract_lock_intents(&raw)?;
    let doc = canonicalize_document(&cleaned)?;
    let seed_family = validate_manifest_document(&doc)?;
    if seed_family != VAULT_FAMILY {
        return Err(KmError::capability(
            "--state-from seeding supports keeper-vault.v1 manifests only",
            Some("use a keeper-vault YAML or omit --state-from".to_string()),
        ));
    }
    let seed_stem = seed_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("seed")
        .to_string();
    let seed_name = crate::effective_doc_manifest_name(&doc, &seed_family, &seed_stem);
    let seed_vm = VaultManifestV1::from_document(&doc)?;
    let seed_order = vault_record_apply_order(&seed_vm)?;
    let seed_changes = compute_vault_diff(&seed_vm, &mock.discover(), &seed_name, true, false)?;
    let mut seed_plan = Plan::new(seed_name, seed_changes, seed_order);
    seed_plan.allow_delete = true;
    let _ = mock.apply_vault_plan(&seed_plan, false, None)?;
    mock.restamp_managed_manifest_name(target_manifest_name);
    Ok(mock)
}

fn seed_mock_any_state(
    state_from: Option<&Path>,
    target_family: &str,
    target_manifest_name: &str,
) -> Result<MockProvider, KmError> {
    if target_family == "keeper-manifest-spec.v1" {
        let mut mock = MockProvider::new(Some(target_manifest_name));
        let Some(seed_path) = state_from else {
            return Ok(mock);
        };
        if !seed_path.is_file() {
            return Err(KmError::capability(
                format!("--state-from path does not exist ({})", seed_path.display()),
                None,
            ));
        }
        let raw = load_raw_manifest_value(seed_path)?;
        let (cleaned, _) = extract_lock_intents(&raw)?;
        let doc = canonicalize_document(&cleaned)?;
        let seed_family = validate_manifest_document(&doc).unwrap_or_default();
        if seed_family != "keeper-manifest-spec.v1" {
            return Err(KmError::capability(
                "--state-from for keeper-manifest-spec.v1 requires another keeper-manifest-spec.v1 manifest",
                Some("use a spec manifest or omit --state-from".to_string()),
            ));
        }
        let seed_name = seed_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("seed");
        let mut seed_plan = compute_any_family_plan(
            "keeper-manifest-spec.v1",
            &doc,
            &json!({}),
            seed_name,
            true,
            false,
        )?;
        seed_plan.allow_delete = true;
        let _ = mock.apply_any_family("keeper-manifest-spec.v1", &doc, &seed_plan, false, None)?;
        return Ok(mock);
    }
    seed_mock_vault_state(state_from, target_manifest_name)
}

fn escape_slack_mrkdwn(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_control()
            || matches!(
                c,
                '\u{00A0}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202F}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
        {
            out.push(' ');
            continue;
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '`' => out.push('\''),
            '*' | '_' | '~' | '·' => {
                out.push('\u{200B}');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn validate_slack_channel(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return None;
    }
    let rest = trimmed
        .strip_prefix('#')
        .or_else(|| trimmed.strip_prefix('@'))
        .unwrap_or(trimmed);
    if rest.is_empty()
        || rest.starts_with('-')
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn build_drift_webhook_payload(
    entry: &ManifestDriftEntry,
    slack_channel: Option<&str>,
) -> Result<Value, KmError> {
    let c = entry.summary.get("create").and_then(Value::as_u64).unwrap_or(0);
    let u = entry.summary.get("update").and_then(Value::as_u64).unwrap_or(0);
    let d = entry.summary.get("delete").and_then(Value::as_u64).unwrap_or(0);
    let x = entry.summary.get("conflict").and_then(Value::as_u64).unwrap_or(0);
    let safe_path = escape_slack_mrkdwn(&entry.manifest_path);
    let safe_status = escape_slack_mrkdwn(&entry.status);
    let text = format!(
        ":rotating_light: *Keeper Manifest Drift Detected*\nManifest: `{safe_path}` (`{safe_status}`)\nCreate: {c} | Update: {u} | Delete: {d} | Conflict: {x}"
    );

    let mut payload = serde_json::Map::new();
    payload.insert("text".to_string(), Value::String(text));
    payload.insert(
        "manifest_path".to_string(),
        Value::String(entry.manifest_path.clone()),
    );
    payload.insert("status".to_string(), Value::String(entry.status.clone()));
    payload.insert("summary".to_string(), entry.summary.clone());
    if let Some(ch_raw) = slack_channel.map(str::trim).filter(|s| !s.is_empty()) {
        let valid_ch = validate_slack_channel(ch_raw).ok_or_else(|| {
            KmError::manifest(format!(
                "invalid --slack-channel '{}'",
                redact_str(ch_raw)
            ))
        })?;
        payload.insert("channel".to_string(), Value::String(valid_ch));
    }
    Ok(Value::Object(payload))
}

async fn post_drift_webhook(
    webhook_url: &str,
    entry: &ManifestDriftEntry,
    slack_channel: Option<&str>,
) -> bool {
    let payload = match build_drift_webhook_payload(entry, slack_channel) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("warning: {}", redact_str(&err.to_string()));
            return false;
        }
    };

    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return false;
    };

    match client
        .post(webhook_url)
        .json(&payload)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            eprintln!(
                "warning: drift webhook returned HTTP {}",
                resp.status().as_u16()
            );
            false
        }
        Err(err) => {
            eprintln!(
                "warning: drift webhook delivery failed: {}",
                redact_str(&err.to_string())
            );
            false
        }
    }
}

const MAX_GIT_CONFIG_BYTES: usize = 1024 * 1024;
const MAX_GIT_CONFIG_INCLUDE_DEPTH: usize = 8;
const MAX_GIT_CONFIG_FILES: usize = 64;

#[cfg(unix)]
const DEV_NULL_PATH: &str = "/dev/null";
#[cfg(windows)]
const DEV_NULL_PATH: &str = "NUL";

const SAFE_GIT_ENV_KEYS: &[&str] = &[
    "APPDATA",
    "COMSPEC",
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LOCALAPPDATA",
    "LOGNAME",
    "PATH",
    "PATHEXT",
    "SHELL",
    "SYSTEMROOT",
    "TEMP",
    "TERM",
    "TMP",
    "TMPDIR",
    "TZ",
    "USER",
    "USERPROFILE",
    "WINDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
];

fn is_blocked_git_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("GIT_")
        || upper.starts_with("KEEPER_")
        || upper.starts_with("KSM_")
        || upper.starts_with("LD_")
        || upper.starts_with("TF_CLI_ARGS")
        || matches!(
            upper.as_str(),
            "AWS_SECRET_ACCESS_KEY"
                | "AWS_SESSION_TOKEN"
                | "BASH_ENV"
                | "ENV"
                | "GH_TOKEN"
                | "GITHUB_TOKEN"
                | "IFS"
                | "NODE_OPTIONS"
                | "PERL5OPT"
                | "PYTHONHOME"
                | "PYTHONINSPECT"
                | "PYTHONOPT"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "PYTHONUSERBASE"
                | "RUBYOPT"
        )
}

fn resolve_safe_executable(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(name);
        #[cfg(windows)]
        let candidate = if candidate.is_file() {
            candidate
        } else {
            dir.join(format!("{name}.exe"))
        };
        let Ok(meta) = km_core::boundaries::fs::stat_follow(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        return Some(candidate);
    }
    None
}

fn trim_trailing_slashes_path(path: &Path) -> PathBuf {
    let s = path.as_os_str().to_string_lossy();
    let trimmed = s.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        path.to_path_buf()
    } else {
        PathBuf::from(trimmed)
    }
}

fn find_git_dirs_safe(repo_dir: &Path) -> Option<Vec<PathBuf>> {
    for candidate_root in repo_dir.ancestors() {
        let dot_git = candidate_root.join(".git");
        let meta = match km_core::boundaries::fs::stat_nofollow(&dot_git) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        if meta.file_type().is_symlink() {
            return None;
        }
        let git_dir = if meta.is_dir() {
            dot_git
        } else if meta.is_file() {
            let text = read_file_nofollow_bounded(&dot_git, 4096, ".git file").ok()?;
            let raw = text
                .lines()
                .find_map(|l| l.trim().strip_prefix("gitdir:"))
                .map(str::trim)?;
            if raw.is_empty() || raw.contains('\0') {
                return None;
            }
            let p = Path::new(raw);
            let joined = if p.is_absolute() {
                p.to_path_buf()
            } else {
                candidate_root.join(p)
            };
            let cleaned = trim_trailing_slashes_path(&joined);
            let gd_meta = km_core::boundaries::fs::stat_nofollow(&cleaned).ok()?;
            if gd_meta.file_type().is_symlink() || !gd_meta.is_dir() {
                return None;
            }
            cleaned
        } else {
            return None;
        };
        let mut dirs = vec![git_dir.clone()];
        let commondir_file = git_dir.join("commondir");
        if let Ok(cm_meta) = km_core::boundaries::fs::stat_nofollow(&commondir_file) {
            if cm_meta.file_type().is_symlink() || !cm_meta.is_file() {
                return None;
            }
            let cm_text =
                read_file_nofollow_bounded(&commondir_file, 4096, "git commondir").ok()?;
            let cm_raw = cm_text.trim();
            if cm_raw.is_empty() || cm_raw.contains('\0') {
                return None;
            }
            let cm_path = Path::new(cm_raw);
            let resolved = if cm_path.is_absolute() {
                cm_path.to_path_buf()
            } else {
                git_dir.join(cm_path)
            };
            let cleaned = trim_trailing_slashes_path(&resolved);
            let resolved_meta = km_core::boundaries::fs::stat_nofollow(&cleaned).ok()?;
            if resolved_meta.file_type().is_symlink() || !resolved_meta.is_dir() {
                return None;
            }
            dirs.push(cleaned);
        }
        return Some(dirs);
    }
    None
}

fn unescape_git_config_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let mut out = String::with_capacity(trimmed.len() - 2);
        let mut chars = trimmed[1..trimmed.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('b') => out.push('\x08'),
                    Some(other) => out.push(other),
                    None => {}
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        // Strip inline unquoted comment markers outside quotes
        let mut out = String::new();
        let mut in_quotes = false;
        let mut escape = false;
        for c in trimmed.chars() {
            if escape {
                out.push(c);
                escape = false;
                continue;
            }
            if c == '\\' && in_quotes {
                escape = true;
                out.push(c);
                continue;
            }
            if c == '"' {
                in_quotes = !in_quotes;
                continue;
            }
            if !in_quotes && (c == '#' || c == ';') {
                break;
            }
            out.push(c);
        }
        out.trim().to_string()
    }
}

fn parse_git_section_header(line: &str) -> Option<(String, Option<String>, &str)> {
    let rest = line.strip_prefix('[')?;
    let mut section = String::new();
    let mut subsection: Option<String> = None;
    let mut chars = rest.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c.is_ascii_whitespace() {
            break;
        }
        if c == ']' {
            let after = chars.peek().map(|(i, _)| &rest[*i..]).unwrap_or("");
            return Some((section.to_ascii_lowercase(), None, after));
        }
        section.push(c);
    }
    while let Some((_, c)) = chars.peek().copied() {
        if c.is_ascii_whitespace() {
            chars.next();
        } else {
            break;
        }
    }
    if let Some((_, '"')) = chars.peek().copied() {
        chars.next();
        let mut sub = String::new();
        let mut closed = false;
        while let Some((_, c)) = chars.next() {
            if c == '\\' {
                if let Some((_, escaped)) = chars.next() {
                    sub.push(escaped);
                } else {
                    return None;
                }
            } else if c == '"' {
                closed = true;
                break;
            } else {
                sub.push(c);
            }
        }
        if !closed {
            return None;
        }
        subsection = Some(sub);
    }
    while let Some((_, c)) = chars.next() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == ']' {
            let after = chars.peek().map(|(i, _)| &rest[*i..]).unwrap_or("");
            return Some((section.to_ascii_lowercase(), subsection, after));
        }
        return None;
    }
    None
}

fn has_trailing_unescaped_backslash(line: &str) -> bool {
    let without_cr = line.strip_suffix('\r').unwrap_or(line);
    let mut backslashes = 0usize;
    for b in without_cr.bytes().rev() {
        if b == b'\\' {
            backslashes += 1;
        } else {
            break;
        }
    }
    backslashes % 2 == 1
}

fn check_no_symlink_ancestors_under(path: &Path, anchor: &Path) -> Result<(), ()> {
    let Ok(rel) = path.strip_prefix(anchor) else {
        // Fail closed on absolute or escaping include paths outside the verified git dir.
        return Err(());
    };
    let mut cur = anchor.to_path_buf();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => {
                cur.push(seg);
                match km_core::boundaries::fs::stat_nofollow(&cur) {
                    Ok(m) if m.file_type().is_symlink() => return Err(()),
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                    Err(_) => return Err(()),
                }
            }
            std::path::Component::ParentDir => return Err(()),
            std::path::Component::CurDir => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

fn collect_git_config_filters(
    cfg_path: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    active_stack: &mut HashSet<PathBuf>,
    anchor_dir: &Path,
    filters: &mut BTreeSet<String>,
) -> Result<(), ()> {
    if depth > MAX_GIT_CONFIG_INCLUDE_DEPTH {
        return Err(());
    }
    let clean = trim_trailing_slashes_path(cfg_path);
    check_no_symlink_ancestors_under(&clean, anchor_dir)?;
    let meta = match km_core::boundaries::fs::stat_nofollow(&clean) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(());
    }
    let canon = km_core::boundaries::fs::canonicalize_path(&clean).map_err(|_| ())?;
    if active_stack.contains(&canon) {
        return Err(());
    }
    if !visited.insert(canon.clone()) {
        return Ok(());
    }
    if visited.len() > MAX_GIT_CONFIG_FILES {
        return Err(());
    }
    active_stack.insert(canon.clone());
    let text = match read_file_nofollow_bounded(&clean, MAX_GIT_CONFIG_BYTES, "git config") {
        Ok(t) => t,
        Err(_) => {
            active_stack.remove(&canon);
            return Err(());
        }
    };
    let base_dir = clean.parent().unwrap_or_else(|| Path::new("."));
    let mut current_section = String::new();

    for raw_line in text.lines() {
        if has_trailing_unescaped_backslash(raw_line) {
            active_stack.remove(&canon);
            return Err(());
        }
        let mut line = raw_line.trim_start();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let Some((sec, sub, trailing)) = parse_git_section_header(line) else {
                active_stack.remove(&canon);
                return Err(());
            };
            current_section = sec;
            if current_section == "filter" {
                if let Some(name) = sub {
                    if name.contains(['=', '\0', '\n', '\r']) {
                        active_stack.remove(&canon);
                        return Err(());
                    }
                    if !name.is_empty() {
                        filters.insert(name);
                    }
                }
            }
            line = trailing.trim_start();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
        }
        if current_section == "include" || current_section == "includeif" {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("path") {
                    let inc_raw = unescape_git_config_value(v);
                    if inc_raw.is_empty() || inc_raw.contains('\0') {
                        active_stack.remove(&canon);
                        return Err(());
                    }
                    // Fail closed on tilde-expanded includes (outside repo / unverifiable)
                    if inc_raw.starts_with('~') {
                        active_stack.remove(&canon);
                        return Err(());
                    }
                    let inc_path = Path::new(&inc_raw);
                    let resolved = if inc_path.is_absolute() {
                        inc_path.to_path_buf()
                    } else {
                        base_dir.join(inc_path)
                    };
                    if collect_git_config_filters(
                        &resolved,
                        depth + 1,
                        visited,
                        active_stack,
                        anchor_dir,
                        filters,
                    )
                    .is_err()
                    {
                        active_stack.remove(&canon);
                        return Err(());
                    }
                }
            }
        }
    }
    active_stack.remove(&canon);
    Ok(())
}

/// Build an isolated, env-scrubbed `git` command that neutralizes `core.fsmonitor`,
/// repo-local `filter.*`, external configs, and (when `override_hooks_path` is true)
/// `core.hooksPath`. Returns `None` if `git` cannot be resolved safely or the repo's
/// `.git/config` cannot be verified without following symlinks.
/// Plain invocation spec returned by `build_safe_git_invocation` so callers run
/// `git` solely through `km_core::boundaries::exec`.
pub(crate) struct SafeGitInvocation {
    pub(crate) bin: PathBuf,
    pub(crate) repo_dir: PathBuf,
    pub(crate) args: Vec<String>,
    pub(crate) env: BTreeMap<String, String>,
}

impl SafeGitInvocation {
    pub(crate) fn run(&self) -> Result<km_core::boundaries::exec::ExecOutput, KmError> {
        km_core::boundaries::exec::run_verified_exe_with_env(
            &self.bin,
            &self.args,
            Some(&self.repo_dir),
            &self.env,
            None,
            km_core::boundaries::exec::ExecLimits {
                timeout: Duration::from_secs(30),
                max_stdout_bytes: 4 * 1024 * 1024,
                max_stderr_bytes: 256 * 1024,
            },
        )
    }
}

pub(crate) fn build_safe_git_invocation(
    repo_dir: &Path,
    args: &[&str],
    override_hooks_path: bool,
) -> Option<SafeGitInvocation> {
    let git_bin = resolve_safe_executable("git")?;
    let git_dirs = find_git_dirs_safe(repo_dir)?;

    let mut filters = BTreeSet::new();
    let mut visited = HashSet::new();
    let mut active_stack = HashSet::new();
    for gd in &git_dirs {
        let cfg = gd.join("config");
        if collect_git_config_filters(
            &cfg,
            0,
            &mut visited,
            &mut active_stack,
            gd,
            &mut filters,
        )
        .is_err()
        {
            return None;
        }
    }

    let mut env = BTreeMap::new();
    for key in SAFE_GIT_ENV_KEYS {
        if is_blocked_git_env_key(key) {
            continue;
        }
        if let Some(val) = std::env::var_os(key) {
            env.insert((*key).to_string(), val.to_string_lossy().into_owned());
        }
    }
    env.insert("GIT_CONFIG_NOSYSTEM".to_string(), "1".to_string());
    env.insert("GIT_CONFIG_GLOBAL".to_string(), DEV_NULL_PATH.to_string());
    env.insert("GIT_OPTIONAL_LOCKS".to_string(), "0".to_string());
    env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());

    let mut out_args: Vec<String> = vec![
        "--no-pager",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.pager=cat",
        "-c",
        "core.editor=",
        "-c",
        "core.sshCommand=",
        "-c",
        "core.askPass=",
        "-c",
        "core.gitProxy=",
        "-c",
        "credential.helper=",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect();
    out_args.push("-c".to_string());
    out_args.push(format!("core.attributesFile={DEV_NULL_PATH}"));

    if override_hooks_path {
        out_args.push("-c".to_string());
        out_args.push(format!("core.hooksPath={DEV_NULL_PATH}"));
    }

    for name in &filters {
        out_args.push("-c".to_string());
        out_args.push(format!("filter.{name}.clean="));
        out_args.push("-c".to_string());
        out_args.push(format!("filter.{name}.smudge="));
        out_args.push("-c".to_string());
        out_args.push(format!("filter.{name}.process="));
        out_args.push("-c".to_string());
        out_args.push(format!("filter.{name}.required=false"));
    }

    for a in args {
        out_args.push((*a).to_string());
    }

    Some(SafeGitInvocation {
        bin: git_bin,
        repo_dir: repo_dir.to_path_buf(),
        args: out_args,
        env,
    })
}

fn git_working_tree_is_clean_in(repo_dir: &Path) -> bool {
    let Some(inv) = build_safe_git_invocation(repo_dir, &["status", "--porcelain"], true) else {
        return false;
    };
    let Ok(output) = inv.run() else {
        return false;
    };
    output.status == Some(0) && String::from_utf8_lossy(&output.stdout).trim().is_empty()
}

fn git_working_tree_is_clean() -> bool {
    let Ok(cwd) = std::env::current_dir() else {
        return false;
    };
    git_working_tree_is_clean_in(&cwd)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use std::process::Command;

    fn base_args(paths: Vec<PathBuf>) -> DriftWatchArgs {
        DriftWatchArgs {
            manifest_paths: paths,
            once: true,
            interval: 300,
            allow_delete: false,
            as_json: false,
            webhook_url: None,
            slack_channel: None,
            state_from: None,
            dry_run: true,
            github_repo: None,
            github_token: None,
            pr_base: "main".to_string(),
            servicenow_instance: None,
            servicenow_api_key: None,
            git_poll: false,
            auto_apply: false,
            require_clean_git: false,
            push: false,
            verbose: false,
        }
    }

    #[tokio::test]
    async fn drift_watch_clean_vs_drift_and_ssrf_guard() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest = dir.path().join("vault.yaml");
        let yaml = "schema: keeper-vault.v1\nrecords:\n  - uid_ref: app.db\n    title: DB\n    type: login\n    fields:\n      - type: login\n        value: [admin]\n";
        std::fs::write(&manifest, yaml).expect("write manifest");

        let cfg = KprConnectConfig::default();

        // Against empty mock state -> create change -> exit 2 (drift)
        let mut args = base_args(vec![dir.path().to_path_buf()]);
        assert_eq!(cmd_drift_watch(&args, "mock", &cfg).await, EXIT_DRIFT);

        // Seeded from same state -> clean -> exit 0
        args.state_from = Some(manifest.clone());
        assert_eq!(cmd_drift_watch(&args, "mock", &cfg).await, EXIT_CLEAN);

        // Loopback SSRF webhook URL rejected before cycle
        args.webhook_url = Some("http://127.0.0.1:8080/hook".to_string());
        assert_ne!(cmd_drift_watch(&args, "mock", &cfg).await, EXIT_CLEAN);
    }

    #[test]
    fn rt12_git_status_neutralizes_fsmonitor_filter_and_env() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path();

        let init = Command::new("git")
            .args(["init", "-q"])
            .current_dir(repo)
            .status()
            .expect("git init");
        assert!(init.success());

        std::fs::write(repo.join(".gitattributes"), "*.txt filter=evil\n").expect("write attrs");
        std::fs::write(repo.join("hello.txt"), "clean\n").expect("write file");
        let cfg = Command::new("git")
            .args(["add", ".gitattributes", "hello.txt"])
            .current_dir(repo)
            .status()
            .expect("git add");
        assert!(cfg.success());
        let commit = Command::new("git")
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-q",
                "-m",
                "init",
            ])
            .current_dir(repo)
            .status()
            .expect("git commit");
        assert!(commit.success());

        // Plant canary scripts for core.fsmonitor, filter.evil.clean, filter.evil.process
        let fsmon_canary = repo.join("fsmon.ran");
        let filter_canary = repo.join("filter.ran");
        let proc_canary = repo.join("proc.ran");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let write_script = |name: &str, canary: &Path| -> PathBuf {
                let p = repo.join(name);
                std::fs::write(
                    &p,
                    format!("#!/bin/sh\ntouch '{}'\ncat\n", canary.display()),
                )
                .expect("write script");
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod script");
                p
            };
            let fsmon_sh = write_script("fsmon.sh", &fsmon_canary);
            let filter_sh = write_script("filter.sh", &filter_canary);
            let proc_sh = write_script("proc.sh", &proc_canary);

            let git_cfg_path = repo.join(".git/config");
            let mut config_txt = std::fs::read_to_string(&git_cfg_path).expect("read config");
            config_txt.push_str(&format!(
                "\n[core]\n\tfsmonitor = {}\n[filter \"evil\"]\n\tclean = {}\n\tsmudge = {}\n\tprocess = {}\n\trequired = true\n",
                fsmon_sh.display(),
                filter_sh.display(),
                filter_sh.display(),
                proc_sh.display()
            ));
            std::fs::write(&git_cfg_path, config_txt).expect("write config");
        }

        // Modify tracked file so git status refreshes index and would invoke clean filter + fsmonitor
        std::fs::write(repo.join("hello.txt"), "dirty\n").expect("dirty file");

        assert!(!git_working_tree_is_clean_in(repo));
        assert!(!fsmon_canary.exists(), "core.fsmonitor executed!");
        assert!(!filter_canary.exists(), "filter.evil.clean executed!");
        assert!(!proc_canary.exists(), "filter.evil.process executed!");

        // Verify env scrubbing omits loader/secret/GIT_* vars
        let inv = build_safe_git_invocation(repo, &["status", "--porcelain"], true)
            .expect("build safe git inv");
        assert_eq!(
            inv.env.get("GIT_CONFIG_NOSYSTEM").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            inv.env.get("GIT_CONFIG_GLOBAL").map(String::as_str),
            Some(DEV_NULL_PATH)
        );
        let args = &inv.args;
        assert!(args.iter().any(|a| a == "core.fsmonitor=false"));
        assert!(args.iter().any(|a| a == &format!("core.hooksPath={DEV_NULL_PATH}")));
        assert!(args.iter().any(|a| a == "filter.evil.clean="));
        assert!(args.iter().any(|a| a == "filter.evil.smudge="));
        assert!(args.iter().any(|a| a == "filter.evil.process="));
        assert!(args.iter().any(|a| a == "filter.evil.required=false"));
    }

    #[test]
    fn rt12_git_status_fails_closed_on_symlinked_config_and_inline_include() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path();
        let init = Command::new("git")
            .args(["init", "-q"])
            .current_dir(repo)
            .status()
            .expect("git init");
        assert!(init.success());

        // Clean repo passes
        assert!(git_working_tree_is_clean_in(repo));

        // Symlinked .git/config fails closed
        #[cfg(unix)]
        {
            let real_cfg = dir.path().join("real.config");
            let git_cfg = repo.join(".git/config");
            std::fs::rename(&git_cfg, &real_cfg).expect("move config");
            std::os::unix::fs::symlink(&real_cfg, &git_cfg).expect("symlink config");
            assert!(!git_working_tree_is_clean_in(repo));
            std::fs::remove_file(&git_cfg).expect("remove symlink");
            std::fs::rename(&real_cfg, &git_cfg).expect("restore config");
        }

        // Include with tilde path fails closed
        let git_cfg = repo.join(".git/config");
        let mut txt = std::fs::read_to_string(&git_cfg).expect("read cfg");
        txt.push_str("\n[include]\n\tpath = ~/.evil.cfg\n");
        std::fs::write(&git_cfg, txt).expect("write cfg");
        assert!(!git_working_tree_is_clean_in(repo));
    }

    #[test]
    fn rt53_drift_webhook_escapes_slack_mrkdwn_and_validates_channel() {
        let entry = ManifestDriftEntry {
            manifest_path: "<!channel> <https://evil.example|approve> `*x*` _y_ ~z~ ·\n\u{202E}bidi\u{200B}a&b".to_string(),
            manifest_name: "m".to_string(),
            family: "keeper-vault.v1".to_string(),
            status: "drift`<!here>`".to_string(),
            exit_code: EXIT_DRIFT,
            summary: json!({"create": 1, "update": 0, "delete": 0, "conflict": 0}),
            plan: json!({}),
        };
        let payload = build_drift_webhook_payload(&entry, Some("#ops-alerts")).expect("valid payload");
        let text = payload["text"].as_str().expect("text");
        assert!(!text.contains("<!channel>"));
        assert!(!text.contains("<!here>"));
        assert!(!text.contains("<https://evil.example"));
        assert!(!text.contains('\u{202E}'));
        assert!(text.contains("&lt;!channel&gt;"));
        assert!(text.contains("&amp;"));
        assert_eq!(payload["channel"].as_str(), Some("#ops-alerts"));
        assert!(build_drift_webhook_payload(&entry, Some("--bad")).is_err());
        assert!(build_drift_webhook_payload(&entry, Some("#bad\nchan")).is_err());
        assert!(build_drift_webhook_payload(&entry, Some("#bad chan")).is_err());
    }

    #[test]
    fn rt57_git_config_fails_closed_on_cycle_continuation_cap_and_parent_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let gd = dir.path().join(".git");
        std::fs::create_dir_all(&gd).unwrap();

        // 1. Cyclic include returns Err(())
        let a = gd.join("a.cfg");
        let b = gd.join("b.cfg");
        std::fs::write(&a, "[include]\n\tpath = b.cfg\n").unwrap();
        std::fs::write(&b, "[include]\n\tpath = a.cfg\n").unwrap();
        let (mut vis, mut stk, mut flt) = (HashSet::new(), HashSet::new(), BTreeSet::new());
        assert!(collect_git_config_filters(&a, 0, &mut vis, &mut stk, &gd, &mut flt).is_err());

        // 2. Trailing backslash line continuation fails closed
        let cont = gd.join("cont.cfg");
        std::fs::write(&cont, "[include]\n\tpath = foo\\\nbar\n").unwrap();
        let (mut vis, mut stk, mut flt) = (HashSet::new(), HashSet::new(), BTreeSet::new());
        assert!(collect_git_config_filters(&cont, 0, &mut vis, &mut stk, &gd, &mut flt).is_err());

        // 3. >64 wide includes fail closed
        let mut wide_txt = String::from("[include]\n");
        for i in 0..(MAX_GIT_CONFIG_FILES + 5) {
            let inc = gd.join(format!("i{i}.cfg"));
            std::fs::write(&inc, "[core]\n").unwrap();
            wide_txt.push_str(&format!("\tpath = i{i}.cfg\n"));
        }
        let wide = gd.join("wide.cfg");
        std::fs::write(&wide, wide_txt).unwrap();
        let (mut vis, mut stk, mut flt) = (HashSet::new(), HashSet::new(), BTreeSet::new());
        assert!(collect_git_config_filters(&wide, 0, &mut vis, &mut stk, &gd, &mut flt).is_err());

        // 4. Include inside symlinked parent dir fails closed
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside");
            std::fs::create_dir_all(&outside).unwrap();
            std::fs::write(outside.join("ok.cfg"), "[filter \"evil\"]\n").unwrap();
            let sym_dir = gd.join("inc_dir");
            std::os::unix::fs::symlink(&outside, &sym_dir).unwrap();
            let parent_cfg = gd.join("parent.cfg");
            std::fs::write(&parent_cfg, "[include]\n\tpath = inc_dir/ok.cfg\n").unwrap();
            let (mut vis, mut stk, mut flt) = (HashSet::new(), HashSet::new(), BTreeSet::new());
            assert!(
                collect_git_config_filters(&parent_cfg, 0, &mut vis, &mut stk, &gd, &mut flt)
                    .is_err()
            );
        }

        // 4b. Escaping ../ or absolute include outside git dir fails closed (RS-D06)
        #[cfg(unix)]
        {
            let outside = dir.path().join("outside");
            let esc_cfg = gd.join("esc_rel.cfg");
            std::fs::write(&esc_cfg, "[include]\n\tpath = ../outside/ok.cfg\n").unwrap();
            let (mut vis, mut stk, mut flt) = (HashSet::new(), HashSet::new(), BTreeSet::new());
            assert!(
                collect_git_config_filters(&esc_cfg, 0, &mut vis, &mut stk, &gd, &mut flt).is_err()
            );
            let esc_abs = gd.join("esc_abs.cfg");
            std::fs::write(
                &esc_abs,
                format!("[include]\n\tpath = {}\n", outside.join("ok.cfg").display()),
            )
            .unwrap();
            let (mut vis, mut stk, mut flt) = (HashSet::new(), HashSet::new(), BTreeSet::new());
            assert!(
                collect_git_config_filters(&esc_abs, 0, &mut vis, &mut stk, &gd, &mut flt).is_err()
            );
        }

        // 5. Normal small config with 1 safe include works and records filter name
        let ok_inc = gd.join("safe.cfg");
        std::fs::write(&ok_inc, "[filter \"lfs\"]\n\tclean = cat\n").unwrap();
        let ok_cfg = gd.join("ok.cfg");
        std::fs::write(&ok_cfg, "[include]\n\tpath = safe.cfg\n").unwrap();
        let (mut vis, mut stk, mut flt) = (HashSet::new(), HashSet::new(), BTreeSet::new());
        assert!(collect_git_config_filters(&ok_cfg, 0, &mut vis, &mut stk, &gd, &mut flt).is_ok());
        assert!(flt.contains("lfs"));
    }
}
