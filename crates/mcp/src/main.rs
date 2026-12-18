#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use ctx_mcp::McpServer;
use ctx_policy::{ClientSession, Grant, PolicyLayer, PrincipalKind};
use ctx_store::crypto::{KeyProtector, PassphraseKeyProtector};
use ctx_store::vault::{VaultConfig, VaultStore};
use serde_json::json;

#[cfg(windows)]
use ctx_store::crypto::DpapiKeyProtector;

fn load_validated_grants(store: &VaultStore, client_id: &str) -> Vec<Grant> {
    if !store.is_client_active(client_id).unwrap_or(false) {
        return Vec::new();
    }
    store
        .list_active_grants_for_client(client_id)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let g: Grant = serde_json::from_str(&r.grant_json).ok()?;
            if g.grant_id == r.grant_id
                && g.client_id == r.client_id
                && g.capsule_id == r.capsule_id
            {
                Some(g)
            } else {
                None
            }
        })
        .collect()
}

fn main() -> ExitCode {
    let vault_dir = std::env::var_os("CTX_VAULT_DIR").map_or_else(
        || {
            std::env::var_os("LOCALAPPDATA")
                .map_or_else(|| PathBuf::from(".ctx-vault"), PathBuf::from)
                .join("ctx")
                .join("vault")
        },
        PathBuf::from,
    );
    let client_id =
        std::env::var("CTX_MCP_CLIENT_ID").unwrap_or_else(|_| "mcp-stdio-default".to_string());

    let protector: Box<dyn KeyProtector> = match std::env::var("CTX_VAULT_PASSPHRASE") {
        Ok(p) if !p.is_empty() => {
            if std::env::var("CTX_TEST_FAST_KDF").as_deref() == Ok("1") {
                Box::new(PassphraseKeyProtector::for_testing(p))
            } else {
                Box::new(PassphraseKeyProtector::new(p))
            }
        }
        _ => {
            #[cfg(windows)]
            {
                Box::new(DpapiKeyProtector)
            }
            #[cfg(not(windows))]
            {
                Box::new(PassphraseKeyProtector::new("local-default-vault-key"))
            }
        }
    };

    let store = match VaultStore::open(vault_dir, protector.as_ref(), VaultConfig::default()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "ctx-mcp: failed to open vault [{}]: {}",
                e.code.as_str(),
                e.message
            );
            return ExitCode::FAILURE;
        }
    };
    let initial_grants = load_validated_grants(&store, &client_id);

    let session = ClientSession {
        client_id: client_id.clone(),
        principal: PrincipalKind::McpHost,
        display_name: "MCP Stdio Host".to_string(),
        origin: None,
        peer_pid: None,
        peer_image: None,
    };

    let mut server = McpServer::new(
        &store,
        session,
        initial_grants,
        PolicyLayer::default(),
        PolicyLayer::default(),
    );

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Reload active grants on every message so live revocations take effect immediately!
        server.update_grants(load_validated_grants(&store, &client_id));

        match serde_json::from_str(trimmed) {
            Ok(req) => {
                if let Some(resp) = server.handle_jsonrpc_message(&req) {
                    if writeln!(out, "{resp}").is_err() {
                        break;
                    }
                }
                for notif in server.drain_resource_notifications() {
                    if writeln!(out, "{notif}").is_err() {
                        break;
                    }
                }
                let _ = out.flush();
            }
            Err(e) => {
                let parse_err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {e}")
                    }
                });
                if writeln!(out, "{parse_err}").is_err() {
                    break;
                }
                let _ = out.flush();
            }
        }
    }
    ExitCode::SUCCESS
}
