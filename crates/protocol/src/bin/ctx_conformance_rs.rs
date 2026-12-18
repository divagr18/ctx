#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Read};
use std::process::ExitCode;

use ctx_protocol::manifest::Manifest;
use ctx_protocol::uri::CtxUri;
use serde_json::json;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: ctx-conformance-rs <roundtrip-manifest|inspect-manifest|validate-uri>");
        return ExitCode::from(2);
    }

    let mut input = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut input) {
        eprintln!("failed to read stdin: {e}");
        return ExitCode::from(2);
    }

    match args[1].as_str() {
        "roundtrip-manifest" => match Manifest::from_json_str(&input) {
            Ok(manifest) => match manifest.to_json_string() {
                Ok(serialized) => {
                    print!("{serialized}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!(
                        "{}",
                        json!({"ok": false, "code": e.code.as_str(), "message": e.message})
                    );
                    ExitCode::from(1)
                }
            },
            Err(e) => {
                println!(
                    "{}",
                    json!({"ok": false, "code": e.code.as_str(), "message": e.message})
                );
                ExitCode::from(1)
            }
        },
        "inspect-manifest" => match Manifest::from_json_str(&input) {
            Ok(manifest) => {
                let identity = match manifest.graph_identity() {
                    Ok(id) => id,
                    Err(e) => {
                        println!(
                            "{}",
                            json!({"ok": false, "code": e.code.as_str(), "message": e.message})
                        );
                        return ExitCode::from(1);
                    }
                };
                let hashes = match manifest.payload_hashes() {
                    Ok(h) => h,
                    Err(e) => {
                        println!(
                            "{}",
                            json!({"ok": false, "code": e.code.as_str(), "message": e.message})
                        );
                        return ExitCode::from(1);
                    }
                };
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "graphIdentity": identity,
                        "payloadHashes": hashes
                    })
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!(
                    "{}",
                    json!({"ok": false, "code": e.code.as_str(), "message": e.message})
                );
                ExitCode::from(1)
            }
        },
        "validate-uri" => match CtxUri::parse(input.trim()) {
            Ok(uri) => {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "canonical": uri.to_canonical_string(),
                        "resolutionIdentity": uri.resolution_identity(),
                        "fallback": uri.to_copyable_fallback(),
                        "parsed": uri
                    })
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                println!(
                    "{}",
                    json!({"ok": false, "code": e.code.as_str(), "message": e.message})
                );
                ExitCode::from(1)
            }
        },
        other => {
            eprintln!("unknown command: {other}");
            ExitCode::from(2)
        }
    }
}
