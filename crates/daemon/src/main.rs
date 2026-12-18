use std::path::PathBuf;
use std::sync::Arc;

use ctx_daemon::ipc_windows::default_user_pipe_name;
use ctx_daemon::server::start_windows_daemon;
use ctx_daemon::service::LocalAuthorityService;
use ctx_store::crypto::{DpapiKeyProtector, KeyProtector, PassphraseKeyProtector};
use ctx_store::vault::{VaultConfig, VaultStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let bootstrap_owner = args.iter().any(|a| a == "--bootstrap-owner");

    let vault_dir = std::env::var_os("CTX_VAULT_DIR").map_or_else(
        || {
            std::env::var_os("LOCALAPPDATA")
                .map_or_else(|| PathBuf::from(".ctx-vault"), PathBuf::from)
                .join("ctx")
                .join("vault")
        },
        PathBuf::from,
    );

    let protector: Box<dyn KeyProtector> = match std::env::var("CTX_VAULT_PASSPHRASE") {
        Ok(p) if !p.is_empty() => {
            if std::env::var("CTX_TEST_FAST_KDF").as_deref() == Ok("1") {
                Box::new(PassphraseKeyProtector::for_testing(p))
            } else {
                Box::new(PassphraseKeyProtector::new(p))
            }
        }
        _ => Box::new(DpapiKeyProtector),
    };

    let pipe_name = match std::env::var("CTX_PIPE_NAME") {
        Ok(v) if !v.is_empty() => v,
        _ => default_user_pipe_name()?,
    };

    let store = Arc::new(VaultStore::open(
        &vault_dir,
        protector.as_ref(),
        VaultConfig::default(),
    )?);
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
