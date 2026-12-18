#!/usr/bin/env node
/**
 * Phase 5.2: Generates Homebrew formula and WinGet manifest from a version-pinned
 * `release-manifest.json` so all package channels share the exact same immutable checksums.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function argVal(flag, fallback) {
  const idx = process.argv.indexOf(flag);
  return idx >= 0 && process.argv[idx + 1] ? process.argv[idx + 1] : fallback;
}

const manifestPath = argVal('--manifest', join(ROOT, 'dist', 'release-manifest.json'));
const outDir = argVal('--out-dir', join(ROOT, 'dist', 'recipes'));
const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));

function findTarget(target) {
  const art = (manifest.artifacts || []).find(
    (a) => a.bundleKind === 'customer' && a.target === target,
  );
  return art || { archiveUrl: `UNAVAILABLE:${target}`, sha256: '0'.repeat(64) };
}

const replacements = {
  '{{VERSION}}': manifest.version,
  '{{MACOS_ARM64_URL}}': findTarget('aarch64-apple-darwin').archiveUrl,
  '{{MACOS_ARM64_SHA256}}': findTarget('aarch64-apple-darwin').sha256,
  '{{MACOS_X64_URL}}': findTarget('x86_64-apple-darwin').archiveUrl,
  '{{MACOS_X64_SHA256}}': findTarget('x86_64-apple-darwin').sha256,
  '{{LINUX_ARM64_URL}}': findTarget('aarch64-unknown-linux-gnu').archiveUrl,
  '{{LINUX_ARM64_SHA256}}': findTarget('aarch64-unknown-linux-gnu').sha256,
  '{{LINUX_X64_URL}}': findTarget('x86_64-unknown-linux-gnu').archiveUrl,
  '{{LINUX_X64_SHA256}}': findTarget('x86_64-unknown-linux-gnu').sha256,
  '{{WIN_X64_URL}}': findTarget('x86_64-pc-windows-msvc').archiveUrl,
  '{{WIN_X64_SHA256}}': findTarget('x86_64-pc-windows-msvc').sha256.toUpperCase(),
  '{{WIN_ARM64_URL}}': findTarget('aarch64-pc-windows-msvc').archiveUrl,
  '{{WIN_ARM64_SHA256}}': findTarget('aarch64-pc-windows-msvc').sha256.toUpperCase(),
};

function render(tmplPath, destPath) {
  let text = readFileSync(tmplPath, 'utf8');
  for (const [k, v] of Object.entries(replacements)) {
    text = text.replaceAll(k, v);
  }
  mkdirSync(dirname(destPath), { recursive: true });
  writeFileSync(destPath, text, 'utf8');
  console.log(`Generated ${destPath}`);
}

render(join(ROOT, 'packaging', 'homebrew', 'ctx.rb.tmpl'), join(outDir, 'homebrew', 'ctx.rb'));
for (const suffix of ['', '.installer', '.locale.en-US']) {
  const name = `divagr18.ctx${suffix}.yaml`;
  render(join(ROOT, 'packaging', 'winget', name + '.tmpl'), join(outDir, 'winget', name));
}
