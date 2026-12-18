use std::sync::Arc;

use ctx_daemon::ipc_windows::default_user_pipe_name;
use ctx_daemon::server::start_windows_daemon;
use ctx_daemon::service::LocalAuthorityService;
use ctx_store::vault_access::{open_default_vault, VaultAccessOptions};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let bootstrap_owner = args.iter().any(|a| a == "--bootstrap-owner");

    let pipe_name = match std::env::var("CTX_PIPE_NAME") {
        Ok(v) if !v.is_empty() => v,
        _ => default_user_pipe_name()?,
    };

    let (_vault_dir, store) = open_default_vault(&VaultAccessOptions::default())?;
    let store = Arc::new(store);
    let service = Arc::new(LocalAuthorityService::new(store));

    if bootstrap_owner {
        let (owner_client_id, owner_token) = service.bootstrap_owner_session("local-owner")?;
        println!(
            "{}",
            serde_json::json!({
                "clientId": owner_client_id,
                "token": owner_token,
                "pipeName": pipe_name,
            })
        );
        return Ok(());
    }

    let handle = start_windows_daemon(&pipe_name, service)?;

    eprintln!(
        "ctx-daemon listening on local pipe {} (network listeners OFF)",
        handle.pipe_name()
    );
    tokio::signal::ctrl_c().await?;
    handle.shutdown().await;
    Ok(())
}
