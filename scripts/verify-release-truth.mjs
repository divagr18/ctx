#!/usr/bin/env node
/**
 * Phase 0.1 / 11.3: Anonymous release truth & download health probe.
 * Makes strictly unauthenticated HTTP requests (no Authorization header, no gh token)
 * to distinguish private repo, missing release, missing installer, or healthy public host.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const cargoToml = readFileSync(join(ROOT, 'Cargo.toml'), 'utf8');
const versionMatch = cargoToml.match(/^version\s*=\s*"([^"]+)"/m);
const workspaceVersion = versionMatch ? versionMatch[1] : 'unknown';

const repoSlug = process.env.CTX_RELEASE_REPO || 'divagr18/ctx';
const relayHealthUrl = process.env.CTX_RELAY_HEALTH_URL || 'https://share.divagr.com/health';

const targets = [
  {
    name: 'github-latest-release',
    url: `https://api.github.com/repos/${repoSlug}/releases/latest`,
    expect: 'json-release',
  },
  {
    name: 'raw-windows-installer',
    url: `https://raw.githubusercontent.com/${repoSlug}/main/packaging/install.ps1`,
    expect: 'script',
  },
  {
    name: 'raw-posix-installer',
    url: `https://raw.githubusercontent.com/${repoSlug}/main/packaging/install.sh`,
    expect: 'script',
  },
  {
    name: 'hosted-relay-health',
    url: relayHealthUrl,
    expect: 'health',
  },
];

async function probe(t) {
  const started = Date.now();
  try {
    const res = await fetch(t.url, {
      method: 'GET',
      redirect: 'follow',
      headers: { 'User-Agent': 'ctx-release-truth-probe/1.0' },
      signal: AbortSignal.timeout(8000),
    });
    const text = await res.text();
    let diagnosis = 'ok';
    if (res.status === 404) {
      if (t.name === 'github-latest-release') {
        diagnosis = 'not_found (private repository, missing tag, or unpublished release)';
      } else {
        diagnosis = 'not_found (private repository or missing file on main)';
      }
    } else if (res.status >= 400) {
      diagnosis = `http_${res.status}`;
    } else if (t.expect === 'health' && text.trim() !== 'ok') {
      diagnosis = `unexpected_health_body (${text.trim().slice(0, 40)})`;
    }
    return {
      name: t.name,
      url: t.url,
      status: res.status,
      elapsedMs: Date.now() - started,
      diagnosis,
    };
  } catch (err) {
    return {
      name: t.name,
      url: t.url,
      status: 0,
      elapsedMs: Date.now() - started,
      diagnosis: `network_error (${err instanceof Error ? err.message : String(err)})`,
    };
  }
}

function localPathInventory() {
  const isWin = process.platform === 'win32';
  try {
    const cmd = isWin ? 'where.exe' : 'which';
    const args = isWin ? ['ctx'] : ['-a', 'ctx'];
    const out = execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return out
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && existsSync(l));
  } catch {
    return [];
  }
}

const results = [];
for (const t of targets) {
  results.push(await probe(t));
}

const report = {
  checkedAt: new Date().toISOString(),
  workspaceVersion,
  repoSlug,
  anonymousProbes: results,
  localPathWinners: localPathInventory(),
};

if (process.argv.includes('--json')) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`ctx release truth probe (workspace v${workspaceVersion}, repo ${repoSlug})`);
  for (const r of results) {
    console.log(`  [${r.status || 'ERR'}] ${r.name} (${r.elapsedMs}ms) -> ${r.diagnosis}`);
  }
  console.log(
    `  Local PATH winners: ${report.localPathWinners.length ? report.localPathWinners.join(', ') : '(none)'}`,
  );
}
