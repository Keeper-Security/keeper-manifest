//! `keeper-manifest-mcp` binary entrypoint (NDJSON JSON-RPC 2.0 over stdio).

use {
    base64 as _, chrono as _, hex as _, km_core as _, km_mock as _, km_schema as _,
    regex as _, serde as _, serde_json as _, serde_yaml as _, sha1 as _, sha2 as _,
    thiserror as _,
};
#[cfg(test)]
use tempfile as _;

use std::process::ExitCode;

use km_core::redact_str;
use km_mcp::{MCP_INSTRUCTIONS, MCP_SERVER_NAME, MCP_SERVER_VERSION, McpServerConfig, run_stdio_server};

const USAGE_TEXT: &str = "\
keeper-manifest-mcp — Pure-Rust Keeper Manifest MCP JSON-RPC 2.0 stdio server (read + propose only)

USAGE:
    keeper-manifest-mcp [OPTIONS]

OPTIONS:
    -m, --manifest <PATH>            Default manifest YAML/JSON path
        --workspace-root <DIR>       Restrict file reads to canonical workspace root
        --provider <NAME>            Provider mode: mock only (offline/mock-only; all others rejected with exit 2) [default: mock]
        --folder-uid <UID>           (Unused in offline/mock-only mode; retained for launcher compatibility)
        --config <PATH>              (Unused in offline/mock-only mode; retained for launcher compatibility)
        --commander-config <PATH>    (Unused in offline/mock-only mode; retained for launcher compatibility)
        --ksm-creds-record-uid <UID> (Unused in offline/mock-only mode; retained for launcher compatibility)
        --ksm-config <PATH>          (Unused in offline/mock-only mode; retained for launcher compatibility)
    -h, --help                       Print help information
    -V, --version                    Print version information
";

#[tokio::main]
async fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();

    if raw_args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print!("{USAGE_TEXT}");
        return ExitCode::SUCCESS;
    }
    if raw_args.iter().any(|a| matches!(a.as_str(), "-V" | "--version")) {
        println!("{MCP_SERVER_NAME} {MCP_SERVER_VERSION} ({MCP_INSTRUCTIONS})");
        return ExitCode::SUCCESS;
    }

    let cfg = match McpServerConfig::from_env_and_args(raw_args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{MCP_SERVER_NAME}: {}", redact_str(&err.to_string()));
            return ExitCode::from(2);
        }
    };

    if let Err(err) = run_stdio_server(cfg).await {
        eprintln!("{MCP_SERVER_NAME} I/O error: {}", redact_str(&err.to_string()));
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}
