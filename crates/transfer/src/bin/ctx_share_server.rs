#![forbid(unsafe_code)]

//! Self-hostable `ctx-share-server` binary: bounded 4,096-slot WebSocket rendezvous and
//! encrypted transit relay (Phase 6).

use std::time::Duration;

use ctx_transfer::server::{start_share_server, ShareServerConfig};

#[tokio::main]
async fn main() {
    let bind = std::env::var("CTX_SHARE_BIND").unwrap_or_else(|_| "0.0.0.0:8787".to_string());
    let max_slots = std::env::var("CTX_SHARE_MAX_SLOTS")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(4096);
    let max_per_ip = std::env::var("CTX_SHARE_MAX_PER_IP")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(64);
    let max_bytes = std::env::var("CTX_SHARE_MAX_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(24 * 1024 * 1024);

    let max_pickup_storage = std::env::var("CTX_SHARE_MAX_PICKUP_STORAGE_BYTES")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(128 * 1024 * 1024);

    let config = ShareServerConfig {
        max_slots,
        max_connections_per_ip: max_per_ip,
        max_session_relay_bytes: max_bytes,
        max_pickup_storage_bytes: max_pickup_storage,
        max_paired_lifetime: Duration::from_secs(15 * 60),
        sweep_interval: Duration::from_secs(2),
        ..ShareServerConfig::default()
    };

    match start_share_server(&bind, config).await {
        Ok(handle) => {
            println!(
                "ctx-share-server listening on {} (slots=1..={}, max_per_ip={}, max_session_bytes={})",
                handle.local_addr(),
                max_slots.clamp(1, 4096),
                max_per_ip,
                max_bytes
            );
            let _ = tokio::signal::ctrl_c().await;
            println!("Shutting down ctx-share-server (draining new allocations)...");
            handle.set_accepting_new(false);
            handle.shutdown();
        }
        Err(e) => {
            eprintln!("error: failed starting ctx-share-server on '{bind}': {e}");
            std::process::exit(1);
        }
    }
}
