#!/usr/bin/env node
/**
 * Phase 2.1: Machine-readable release manifest generator.
 * Scans a staged dist/ directory of customer (`ctx-<target>.*`) and operator
 * (`ctx-share-server-<target>.*`) archives and emits a version-pinned `release-manifest.json`.
 *
 * Usage:
 *   node packaging/generate-manifest.mjs --dist dist --out dist/release-manifest.json \
 *     --version 0.1.0 --rev <git-sha> --base-url https://github.com/divagr18/ctx/releases/download/v0.1.0
 */
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function argVal(flag, fallback) {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const TARGET_METADATA = {
  'x86_64-pc-windows-msvc': {
    os: 'windows',
    arch: 'x86_64',
    abi: 'msvc',
    minOs: 'Windows 10 (1903+)',
    minLibc: null,
    customerBinaries: ['ctx.exe', 'ctx-daemon.exe', 'ctx-mcp.exe', 'ctx-native-host.exe'],
    customerHelpers: ['ctx-daemon.exe', 'ctx-mcp.exe', 'ctx-native-host.exe'],
    customerEntry: 'ctx.exe',
    operatorBinaries: ['ctx-share-server.exe'],
    operatorEntry: 'ctx-share-server.exe',
  },
  'aarch64-pc-windows-msvc': {
    os: 'windows',
    arch: 'aarch64',
    abi: 'msvc',
    minOs: 'Windows 11 ARM64',
    minLibc: null,
    customerBinaries: ['ctx.exe', 'ctx-daemon.exe', 'ctx-mcp.exe', 'ctx-native-host.exe'],
    customerHelpers: ['ctx-daemon.exe', 'ctx-mcp.exe', 'ctx-native-host.exe'],
    customerEntry: 'ctx.exe',
    operatorBinaries: ['ctx-share-server.exe'],
    operatorEntry: 'ctx-share-server.exe',
  },
  'x86_64-unknown-linux-gnu': {
    os: 'linux',
    arch: 'x86_64',
    abi: 'gnu',
    minOs: 'Linux kernel 5.4+',
    minLibc: 'glibc 2.31',
    customerBinaries: ['ctx', 'ctx-mcp', 'ctx-native-host'],
    customerHelpers: ['ctx-mcp', 'ctx-native-host'],
    customerEntry: 'ctx',
    operatorBinaries: ['ctx-share-server'],
    operatorEntry: 'ctx-share-server',
  },
  'aarch64-unknown-linux-gnu': {
    os: 'linux',
    arch: 'aarch64',
    abi: 'gnu',
    minOs: 'Linux kernel 5.4+',
    minLibc: 'glibc 2.31',
    customerBinaries: ['ctx', 'ctx-mcp', 'ctx-native-host'],
    customerHelpers: ['ctx-mcp', 'ctx-native-host'],
    customerEntry: 'ctx',
    operatorBinaries: ['ctx-share-server'],
    operatorEntry: 'ctx-share-server',
  },
  'aarch64-apple-darwin': {
    os: 'macos',
    arch: 'aarch64',
    abi: 'darwin',
    minOs: 'macOS 13+',
    minLibc: null,
    customerBinaries: ['ctx', 'ctx-mcp', 'ctx-native-host'],
    customerHelpers: ['ctx-mcp', 'ctx-native-host'],
    customerEntry: 'ctx',
    operatorBinaries: ['ctx-share-server'],
    operatorEntry: 'ctx-share-server',
  },
  'x86_64-apple-darwin': {
    os: 'macos',
    arch: 'x86_64',
    abi: 'darwin',
    minOs: 'macOS 13+',
    minLibc: null,
    customerBinaries: ['ctx', 'ctx-mcp', 'ctx-native-host'],
    customerHelpers: ['ctx-mcp', 'ctx-native-host'],
    customerEntry: 'ctx',
    operatorBinaries: ['ctx-share-server'],
    operatorEntry: 'ctx-share-server',
  },
};

function detectVersion() {
  const raw = readFileSync(join(ROOT, 'Cargo.toml'), 'utf8');
  const m = raw.match(/^version\s*=\s*"([^"]+)"/m);
  return m ? m[1] : '0.1.0';
}

function detectGitRevision() {
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: ROOT, encoding: 'utf8' }).trim();
  } catch {
    return '0000000000000000000000000000000000000000';
  }
}

function sha256File(filePath) {
  const hash = createHash('sha256');
  hash.update(readFileSync(filePath));
  return hash.digest('hex');
}

const distDir = argVal('--dist', join(ROOT, 'dist'));
const outPath = argVal('--out', join(distDir, 'release-manifest.json'));
const version = argVal('--version', detectVersion());
const gitRevision = argVal('--rev', detectGitRevision());
const channel = argVal('--channel', 'stable');
const baseUrl = argVal(
  '--base-url',
  `https://github.com/divagr18/ctx/releases/download/v${version}`,
).replace(/\/+$/, '');

const entries = readdirSync(distDir)
  .filter((f) => f.endsWith('.zip') || f.endsWith('.tar.gz'))
  .sort();

const artifacts = [];
for (const file of entries) {
  let bundleKind = null;
  let rest = null;
  if (file.startsWith('ctx-share-server-')) {
    bundleKind = 'operator';
    rest = file.slice('ctx-share-server-'.length);
  } else if (file.startsWith('ctx-')) {
    bundleKind = 'customer';
    rest = file.slice('ctx-'.length);
  } else {
    continue;
  }

  const target = rest.replace(/(\.tar\.gz|\.zip)$/, '');
  const meta = TARGET_METADATA[target];
  if (!meta) {
    throw new Error(`Unsupported target '${target}' in staged archive '${file}'`);
  }

  const fullPath = join(distDir, file);
  const st = statSync(fullPath);
  const sha256 = sha256File(fullPath);
  const sbomCandidate = `sbom-${target}.json`;
  const hasSbom = readdirSync(distDir).includes(sbomCandidate);

  artifacts.push({
    bundleKind,
    target,
    os: meta.os,
    arch: meta.arch,
    abi: meta.abi,
    minOs: meta.minOs,
    minLibc: meta.minLibc,
    archiveName: file,
    archiveUrl: `${baseUrl}/${file}`,
    archiveBytes: st.size,
    sha256,
    attestationUrl: null,
    sbomFile: hasSbom ? sbomCandidate : null,
    entryPoint: bundleKind === 'customer' ? meta.customerEntry : meta.operatorEntry,
    binaries: bundleKind === 'customer' ? meta.customerBinaries : meta.operatorBinaries,
    helpers: bundleKind === 'customer' ? meta.customerHelpers : [],
    tools: bundleKind === 'customer' ? ['read-ctxpack.mjs'] : ['deploy/sharing/README.md'],
  });
}

if (artifacts.length === 0) {
  throw new Error(`No staged release archives found in ${distDir}`);
}

const manifest = {
  schemaVersion: 1,
  version,
  gitRevision,
  publishedAt: new Date().toISOString(),
  channel,
  releaseBaseUrl: baseUrl,
  publicRelayProfile: {
    rendezvousUrl: 'wss://share.divagr.com',
    optInRequired: true,
  },
  artifacts,
};

writeFileSync(outPath, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8');
console.log(
  `Wrote ${outPath} (v${version}, rev ${gitRevision.slice(0, 8)}, ${artifacts.length} staged artifacts)`,
);
