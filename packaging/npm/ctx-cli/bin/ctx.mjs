#!/usr/bin/env node
/**
 * Phase 5.1: Zero-postinstall, zero-compile native launcher for `@divagr18/ctx`.
 * Resolves the version-matched platform optional package (`@divagr18/ctx-<os>-<arch>`),
 * forwards args, stdin/stdout/stderr, TTY detection, signals, and exact exit codes.
 */
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);

const PLATFORM_MAP = {
  'win32:x64': { pkg: '@divagr18/ctx-win32-x64', bin: 'ctx.exe' },
  'win32:arm64': { pkg: '@divagr18/ctx-win32-arm64', bin: 'ctx.exe' },
  'linux:x64': { pkg: '@divagr18/ctx-linux-x64', bin: 'ctx' },
  'linux:arm64': { pkg: '@divagr18/ctx-linux-arm64', bin: 'ctx' },
  'darwin:arm64': { pkg: '@divagr18/ctx-darwin-arm64', bin: 'ctx' },
  'darwin:x64': { pkg: '@divagr18/ctx-darwin-x64', bin: 'ctx' },
};

function resolveBinary() {
  // Explicit override for parity testing in CI without publishing to npm registry.
  if (process.env.CTX_NPM_BINARY_OVERRIDE && existsSync(process.env.CTX_NPM_BINARY_OVERRIDE)) {
    return process.env.CTX_NPM_BINARY_OVERRIDE;
  }

  const key = `${process.platform}:${process.arch}`;
  const entry = PLATFORM_MAP[key];
  if (!entry) {
    console.error(
      `error: unsupported platform/architecture '${key}' for @divagr18/ctx.\n` +
        `Direct native binaries and source instructions are available at https://github.com/divagr18/ctx`,
    );
    process.exit(2);
  }

  try {
    const pkgJsonPath = require.resolve(`${entry.pkg}/package.json`);
    const candidate = join(dirname(pkgJsonPath), 'bin', entry.bin);
    if (existsSync(candidate)) {
      return candidate;
    }
  } catch {
    // Fall through to actionable error below.
  }

  console.error(
    `error: native binary package '${entry.pkg}' is not installed.\n` +
      `This happens when optional dependencies are omitted (--omit=optional / --no-optional) or on an unsupported ABI.\n` +
      `Reinstall without --omit=optional, or install the standalone native binary without Node.js.`,
  );
  process.exit(1);
}

const binPath = resolveBinary();
const child = spawn(binPath, process.argv.slice(2), {
  stdio: 'inherit',
  env: {
    ...process.env,
    CTX_INSTALL_CHANNEL: process.env.CTX_INSTALL_CHANNEL || 'npm',
  },
});

for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(sig, () => {
    if (!child.killed) {
      child.kill(sig);
    }
  });
}

child.on('error', (err) => {
  console.error(`error: failed launching ctx binary (${binPath}): ${err.message}`);
  process.exit(1);
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
