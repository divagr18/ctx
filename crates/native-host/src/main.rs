#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use ctx_native_host::{handle_browser_message, read_native_message, write_native_message};
use ctx_store::crypto::{KeyProtector, PassphraseKeyProtector};
use ctx_store::vault::{VaultConfig, VaultStore};
use serde_json::json;

#[cfg(windows)]
use ctx_store::crypto::DpapiKeyProtector;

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
                "ctx-native-host: failed to open vault [{}]: {}",
                e.code.as_str(),
                e.message
            );
            return ExitCode::FAILURE;
        }
    };

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    loop {
        match read_native_message(&mut reader) {
            Ok(Some(req)) => {
                let resp = handle_browser_message(&store, &req);
                if write_native_message(&mut writer, &resp).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                let resp = json!({
                    "ok": false,
                    "error": err.into_envelope(None),
                });
                let _ = write_native_message(&mut writer, &resp);
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}
