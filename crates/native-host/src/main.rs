#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;

use ctx_native_host::{handle_browser_message, read_native_message, write_native_message};
use ctx_store::vault_access::{open_default_vault, VaultAccessOptions};
use serde_json::json;

fn main() -> ExitCode {
    let (_vault_dir, store) = match open_default_vault(&VaultAccessOptions::default()) {
        Ok(opened) => opened,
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
