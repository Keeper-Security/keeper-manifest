//! `keeper-manifest drift-watch` — autonomous PAM & Vault drift detection engine.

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
    read_manifest_text_safe, validate_manifest_document,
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
    let entries = std::fs::read_dir(dir).map_err(|e| {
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
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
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
            let mut changes = compute_vault_diff(&vm, &live, &manifest_name, allow_delete, false)?;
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

async fn post_drift_webhook(
    webhook_url: &str,
    entry: &ManifestDriftEntry,
    slack_channel: Option<&str>,
) -> bool {
    let c = entry.summary.get("create").and_then(Value::as_u64).unwrap_or(0);
    let u = entry.summary.get("update").and_then(Value::as_u64).unwrap_or(0);
    let d = entry.summary.get("delete").and_then(Value::as_u64).unwrap_or(0);
    let x = entry.summary.get("conflict").and_then(Value::as_u64).unwrap_or(0);
    let text = format!(
        ":rotating_light: *Keeper Manifest Drift Detected*\nManifest: `{}` (`{}`)\nCreate: {c} | Update: {u} | Delete: {d} | Conflict: {x}",
        entry.manifest_path, entry.status
    );

    let mut payload = serde_json::Map::new();
    payload.insert("text".to_string(), Value::String(text));
    payload.insert(
        "manifest_path".to_string(),
        Value::String(entry.manifest_path.clone()),
    );
    payload.insert("status".to_string(), Value::String(entry.status.clone()));
    payload.insert("summary".to_string(), entry.summary.clone());
    if let Some(ch) = slack_channel.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("channel".to_string(), Value::String(ch.to_string()));
    }

    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return false;
    };

    match client
        .post(webhook_url)
        .json(&Value::Object(payload))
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

fn git_working_tree_is_clean() -> bool {
    let Ok(output) = std::process::Command::new("git")
        .args(["status", "--porcelain"])
        .output()
    else {
        return false;
    };
    output.status.success() && String::from_utf8_lossy(&output.stdout).trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
