#!/usr/bin/env node
/**
 * Release verification & SBOM/checksum generator (Phase 16.1).
 * Reads Cargo.lock to emit a CycloneDX-style dependency inventory and SHA-256 checksums
 * for built artifacts in target/debug or target/release.
 */

import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..");

function parseCargoLockPackages(lockText) {
  const pkgs = [];
  const blocks = lockText.split("[[package]]").slice(1);
  for (const block of blocks) {
    const name = block.match(/^name = "([^"]+)"/m)?.[1];
    const version = block.match(/^version = "([^"]+)"/m)?.[1];
    const source = block.match(/^source = "([^"]+)"/m)?.[1] ?? "workspace-local";
    if (name && version) {
      pkgs.push({ name, version, source });
    }
  }
  return pkgs;
}

function sha256File(p) {
  return createHash("sha256").update(readFileSync(p)).digest("hex");
}

function main() {
  const lockPath = join(ROOT, "Cargo.lock");
  const packages = parseCargoLockPackages(readFileSync(lockPath, "utf8"));

  const arg = (name, fallback) => {
    const i = process.argv.indexOf(name);
    if (i === -1) return fallback;
    if (!process.argv[i + 1] || process.argv[i + 1].startsWith("--")) throw new Error("Missing " + name);
    return process.argv[i + 1];
  };
  const target = arg("--target", "");
  const dist = resolve(arg("--dist", "dist"));
  const windows = target ? target.endsWith("-windows-msvc") : process.platform === "win32";
  const ext = windows ? ".exe" : "";
  const profileDir = existsSync(join(ROOT, "target", "release"))
    ? join(ROOT, "target", "release")
    : join(ROOT, "target", "debug");

  const binaries = [];
  if (target) {
    const names = ["ctx", "ctx-mcp", "ctx-native-host"];
    if (windows) names.push("ctx-daemon");
    const files = names.map(name => `ctx-${target}/${name}${ext}`);
    files.push(`ctx-share-server-${target}/ctx-share-server${ext}`);
    for (const file of files) {
      binaries.push({ file, sha256: sha256File(join(dist, file)) });
    }
  } else {
    for (const name of ["ctx", "ctx-daemon", "ctx-mcp", "ctx-native-host", "ctx-conformance-rs"]) {
      const path = join(profileDir, name + ext);
      if (existsSync(path)) {
        binaries.push({ file: path.slice(ROOT.length + 1).replaceAll("\\", "/"), sha256: sha256File(path) });
      }
    }
  }

  const report = {
    ...(target ? { target, dependencyScope: "workspace Cargo.lock" } : {}),
    generatedAt: new Date().toISOString(),
    protocolVersion: "1.0",
    dependencyCount: packages.length,
    binaries,
    packages,
  };

  const outPath = arg("--out", join(ROOT, "packaging", "sbom-and-checksums.json"));
  writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
  console.log(`Generated SBOM (${packages.length} packages, ${binaries.length} binaries) -> ${outPath}`);
}

main();
