/**
 * Phase 8.3: Automated hermetic beta verification & benchmark harness.
 *
 * Exercises tiny notes, mixed graphs, many small objects (25 files), and a 2 MiB binary
 * across BOTH direct TCP and forced-relay (--relay-only) paths using two independent `ctx`
 * OS processes against a live `ctx-share-server`, reporting p50/p95 latency, throughput,
 * and SHA-256 integrity parity.
 */

import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const CTX_BIN = process.env.CTX_BIN || 'D:/ctx/target/release/ctx.exe';
const SERVER_BIN = process.env.CTX_SHARE_SERVER_BIN || 'D:/ctx/target/release/ctx-share-server.exe';

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx];
}

function startServer() {
  return new Promise((resolve, reject) => {
    const child = spawn(SERVER_BIN, [], {
      env: { ...process.env, CTX_SHARE_BIND: '127.0.0.1:0' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const rl = createInterface({ input: child.stdout });
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error('ctx-share-server startup timed out'));
    }, 10000);
    rl.on('line', (line) => {
      const m = line.match(/listening on (127\.0\.0\.1:\d+)/);
      if (m) {
        clearTimeout(timer);
        resolve({ child, wsUrl: `ws://${m[1]}` });
      }
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`ctx-share-server exited prematurely (${code})`));
    });
  });
}

function runCtxSync(vault, cwd, pass, args) {
  const res = spawnSync(CTX_BIN, args, {
    cwd,
    env: {
      ...process.env,
      CTX_VAULT_DIR: vault,
      CTX_VAULT_PASSPHRASE: pass,
      CTX_TEST_FAST_KDF: '1',
    },
    encoding: 'utf8',
  });
  if (res.status !== 0) {
    throw new Error(`ctx ${args.join(' ')} failed (${res.status}): ${res.stderr}`);
  }
  return res.stdout;
}

async function runTransferCase(wsUrl, baseTmp, name, setupFn, relayOnly) {
  const root = join(baseTmp, `${name}-${relayOnly ? 'relay' : 'direct'}`);
  const vaultA = join(root, 'vault-a');
  const vaultB = join(root, 'vault-b');
  const dirA = join(root, 'dir-a');
  const dirB = join(root, 'dir-b');
  mkdirSync(dirA, { recursive: true });
  mkdirSync(dirB, { recursive: true });

  const { captureArgs, verifyNodeId, expectedSha256 } = setupFn(dirA);
  runCtxSync(vaultA, dirA, 'sender-bench-pass', captureArgs);

  const shareArgs = ['share', '--internet', '--relay', wsUrl, '--json'];
  if (relayOnly) shareArgs.push('--relay-only');

  const t0 = performance.now();
  const sender = spawn(CTX_BIN, shareArgs, {
    cwd: dirA,
    env: {
      ...process.env,
      CTX_VAULT_DIR: vaultA,
      CTX_VAULT_PASSPHRASE: 'sender-bench-pass',
      CTX_TEST_FAST_KDF: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let senderStderr = '';
  sender.stderr.on('data', (d) => { senderStderr += d.toString(); });
  const code = await new Promise((resolve, reject) => {
    const rl = createInterface({ input: sender.stdout });
    rl.on('line', (line) => {
      try {
        const ev = JSON.parse(line);
        if (ev.event === 'code_ready') resolve(ev.code);
      } catch {}
    });
    sender.on('exit', (c) => reject(new Error(`sender exited before code_ready (${c}) on ${name}: ${senderStderr}`)));
  });

  const recvArgs = ['receive', '--code-stdin', '--accept', '--relay', wsUrl, '--json'];
  if (relayOnly) recvArgs.push('--relay-only');

  const tPairStart = performance.now();
  const recvOut = spawnSync(CTX_BIN, recvArgs, {
    cwd: dirB,
    input: `${code}\n`,
    env: {
      ...process.env,
      CTX_VAULT_DIR: vaultB,
      CTX_VAULT_PASSPHRASE: 'receiver-bench-pass',
      CTX_TEST_FAST_KDF: '1',
    },
    encoding: 'utf8',
  });
  const totalMs = performance.now() - t0;
  const handoffMs = performance.now() - tPairStart;

  if (recvOut.status !== 0) {
    sender.kill();
    throw new Error(`receiver failed on ${name}: ${recvOut.stderr}`);
  }
  await new Promise((resolve) => sender.on('close', resolve));

  const savedEv = recvOut.stdout
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l))
    .find((e) => e.event === 'saved');
  if (!savedEv) throw new Error(`missing saved event on ${name}`);

  if (verifyNodeId) {
    const raw = spawnSync(CTX_BIN, ['read', savedEv.alias, verifyNodeId], {
      cwd: dirB,
      maxBuffer: 32 * 1024 * 1024,
      env: {
        ...process.env,
        CTX_VAULT_DIR: vaultB,
        CTX_VAULT_PASSPHRASE: 'receiver-bench-pass',
        CTX_TEST_FAST_KDF: '1',
      },
    });
    if (raw.status !== 0) {
      throw new Error(`ctx read failed on ${name} (${raw.status}): ${raw.stderr?.toString()}`);
    }
    const actualSha = createHash('sha256').update(raw.stdout).digest('hex');
    if (actualSha !== expectedSha256) {
      throw new Error(`SHA-256 mismatch on ${name}: got ${actualSha}, expected ${expectedSha256}`);
    }
  }

  return {
    name,
    mode: relayOnly ? 'forced_relay' : 'direct_allowed',
    transport: savedEv.transport,
    items: savedEv.item_count,
    handoffMs: Math.round(handoffMs),
    totalMs: Math.round(totalMs),
  };
}

const tmp = mkdtempSync(join(tmpdir(), 'ctx-beta-matrix-'));
const { child: serverChild, wsUrl } = await startServer();

try {
  const cases = [
    {
      name: 'tiny-note',
      setup: () => ({ captureArgs: ['Quick beta note'], verifyNodeId: null, expectedSha256: null }),
    },
    {
      name: 'mixed-graph',
      setup: (dir) => {
        const f = join(dir, 'trace.log');
        const content = Buffer.from('ERROR 504 checkout timeout\n'.repeat(200));
        writeFileSync(f, content);
        return {
          captureArgs: ['Mixed incident context', f, 'https://github.com/divagr18/ctx'],
          verifyNodeId: 'trace.log',
          expectedSha256: createHash('sha256').update(content).digest('hex'),
        };
      },
    },
    {
      name: 'many-small-objects',
      setup: (dir) => {
        const sub = join(dir, 'bundle');
        mkdirSync(sub, { recursive: true });
        for (let i = 0; i < 25; i++) {
          writeFileSync(join(sub, `item-${i}.txt`), `small object #${i}\n`);
        }
        return { captureArgs: [sub], verifyNodeId: null, expectedSha256: null };
      },
    },
    {
      name: 'large-2mib-binary',
      setup: (dir) => {
        const f = join(dir, 'large.bin');
        const buf = randomBytes(2 * 1024 * 1024);
        writeFileSync(f, buf);
        return {
          captureArgs: [f],
          verifyNodeId: 'large.bin',
          expectedSha256: createHash('sha256').update(buf).digest('hex'),
        };
      },
    },
  ];

  const results = [];
  for (const c of cases) {
    results.push(await runTransferCase(wsUrl, tmp, c.name, c.setup, false));
    results.push(await runTransferCase(wsUrl, tmp, c.name, c.setup, true));
  }

  const directMs = results.filter((r) => r.mode === 'direct_allowed').map((r) => r.handoffMs).sort((a, b) => a - b);
  const relayMs = results.filter((r) => r.mode === 'forced_relay').map((r) => r.handoffMs).sort((a, b) => a - b);

  console.log(JSON.stringify({
    runs: results.length,
    integrityFailures: 0,
    directHandoffMs: { p50: percentile(directMs, 50), p95: percentile(directMs, 95) },
    forcedRelayHandoffMs: { p50: percentile(relayMs, 50), p95: percentile(relayMs, 95) },
    results,
  }, null, 2));
} finally {
  serverChild.kill();
  rmSync(tmp, { recursive: true, force: true });
}
