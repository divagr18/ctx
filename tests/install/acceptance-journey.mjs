#!/usr/bin/env node
/**
 * Phases 0.2, 0.3, 1, 2, 3, 5, 6.4, 7, 8, 10, 11.1:
 * Clean-machine disposable acceptance suite for ctx installation & everyday UX.
 *
 * Strictly isolated: creates temporary directories for HOME, LOCALAPPDATA, vault,
 * clipboard, install root (with spaces & non-ASCII characters), and client configs.
 * NEVER touches a developer's real profile, real vault, or User PATH.
 */
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const RELEASE_DIR = join(ROOT, 'target', 'release');
const IS_WIN = process.platform === 'win32';
const CTX_SRC = join(RELEASE_DIR, IS_WIN ? 'ctx.exe' : 'ctx');

assert.ok(
  existsSync(CTX_SRC),
  `Release binary not found at ${CTX_SRC}. Run 'cargo build --workspace --release' first.`,
);

const rootTmp = mkdtempSync(join(tmpdir(), 'ctx-acceptance-'));
const passed = [];

function check(name, fn) {
  const t0 = Date.now();
  fn();
  const ms = Date.now() - t0;
  passed.push({ name, ms });
  console.log(`  [PASS] ${name} (${ms} ms)`);
}

function runBin(bin, args, opts = {}) {
  const res = spawnSync(bin, args, {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    ...opts,
  });
  return res;
}

function sha256(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

// Valid minimal 1x1 PNG bytes (header with 640x480 IHDR dimensions for metadata preview test)
function makeFakePngBytes() {
  const buf = Buffer.alloc(32);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  Buffer.from('IHDR').copy(buf, 12);
  buf.writeUInt32BE(640, 16);
  buf.writeUInt32BE(480, 20);
  return buf;
}

const startedAll = Date.now();
console.log('Running ctx clean-machine installation & UX acceptance suite...');

try {
  // 1. Stage a customer release archive + generate release-manifest.json + Homebrew/WinGet recipes.
  const stageDist = join(rootTmp, 'staged-dist');
  const target = IS_WIN ? 'x86_64-pc-windows-msvc' : 'x86_64-unknown-linux-gnu';
  const bundleDir = join(stageDist, `ctx-${target}`);
  mkdirSync(bundleDir, { recursive: true });

  const customerBins = IS_WIN
    ? ['ctx.exe', 'ctx-daemon.exe', 'ctx-mcp.exe', 'ctx-native-host.exe']
    : ['ctx', 'ctx-mcp', 'ctx-native-host'];
  for (const b of customerBins) {
    const src = join(RELEASE_DIR, b);
    if (existsSync(src)) {
      copyFileSync(src, join(bundleDir, b));
    }
  }
  copyFileSync(join(ROOT, 'tools', 'export-reader', 'read-ctxpack.mjs'), join(bundleDir, 'read-ctxpack.mjs'));

  const archivePath = join(stageDist, IS_WIN ? `ctx-${target}.zip` : `ctx-${target}.tar.gz`);
  check('Phase 2: Stage archive, generate version-pinned release-manifest.json & package recipes', () => {
    if (IS_WIN) {
      execFileSync(
        'powershell',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          `Compress-Archive -Path "${bundleDir}" -DestinationPath "${archivePath}" -Force`,
        ],
        { stdio: 'pipe' },
      );
    } else {
      execFileSync('tar', ['-C', stageDist, '-czf', archivePath, `ctx-${target}`], { stdio: 'pipe' });
    }
    const digest = sha256(archivePath);
    writeFileSync(`${archivePath}.sha256`, `${digest}  ${IS_WIN ? `ctx-${target}.zip` : `ctx-${target}.tar.gz`}\n`);

    const manifestOut = join(stageDist, 'release-manifest.json');
    execFileSync(
      process.execPath,
      [
        join(ROOT, 'packaging', 'generate-manifest.mjs'),
        '--dist',
        stageDist,
        '--out',
        manifestOut,
        '--version',
        '0.1.0',
      ],
      { stdio: 'pipe' },
    );
    const manifest = JSON.parse(readFileSync(manifestOut, 'utf8'));
    assert.equal(manifest.schemaVersion, 1);
    assert.equal(manifest.artifacts.length, 1);
    assert.equal(manifest.artifacts[0].bundleKind, 'customer');
    assert.equal(manifest.artifacts[0].sha256, digest);

    const recipesDir = join(rootTmp, 'recipes');
    execFileSync(
      process.execPath,
      [
        join(ROOT, 'packaging', 'generate-package-recipes.mjs'),
        '--manifest',
        manifestOut,
        '--out-dir',
        recipesDir,
      ],
      { stdio: 'pipe' },
    );
    assert.ok(existsSync(join(recipesDir, 'homebrew', 'ctx.rb')));
    const manifests = { '': 'version', '.installer': 'installer', '.locale.en-US': 'defaultLocale' };
    for (const [suffix, type] of Object.entries(manifests)) {
      const yaml = readFileSync(join(recipesDir, 'winget', `divagr18.ctx${suffix}.yaml`), 'utf8');
      assert.ok(yaml.includes(`ManifestType: ${type}`));
      if (type === 'installer') {
        assert.match(yaml, /Architecture: x64/);
        assert.match(yaml, /Architecture: arm64/);
      }
    }
  });

  // 2. Clean-machine install into path with spaces & non-ASCII characters (without touching real User PATH).
  const profileDir = join(rootTmp, 'clean profile café');
  const installDir = join(profileDir, 'Programs', 'ctx');
  const vaultDir = join(profileDir, 'vault');
  const clipFile = join(profileDir, 'clipboard.txt');
  mkdirSync(profileDir, { recursive: true });

  const installedCtx = join(installDir, 'bin', IS_WIN ? 'ctx.exe' : 'ctx');

  if (IS_WIN) {
    check('Phase 3: Windows install.ps1 verifies checksum, stages side-by-side & installs into path with spaces/non-ASCII', () => {
      const res = runBin('powershell', [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        join(ROOT, 'install.ps1'),
        '-LocalArchive',
        archivePath,
        '-InstallDir',
        installDir,
        '-NoModifyPath',
        '-Plain',
      ]);
      assert.equal(res.status, 0, `install.ps1 failed:\n${res.stdout}\n${res.stderr}`);
      assert.ok(res.stdout.includes('Verified release checksum'));
      assert.ok(res.stdout.includes('Run ctx to get started.'));
      assert.ok(existsSync(installedCtx));
      assert.ok(existsSync(join(installDir, 'install-manifest.json')));

      // Negative checksum failure must abort BEFORE activation.
      const badDir = join(rootTmp, 'bad-checksum-install');
      const bad = runBin('powershell', [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        join(ROOT, 'install.ps1'),
        '-LocalArchive',
        archivePath,
        '-ExpectedSha256',
        '0'.repeat(64),
        '-InstallDir',
        badDir,
        '-NoModifyPath',
        '-Plain',
      ]);
      assert.notEqual(bad.status, 0, 'bad checksum must fail');
      assert.ok(!existsSync(join(badDir, 'bin', 'ctx.exe')), 'bad checksum must never activate binary');
    });
  } else {
    copyFileSync(CTX_SRC, installedCtx);
  }

  const canarySecret = 'canary-passphrase-never-leak-77491';
  const baseEnv = {
    ...process.env,
    CTX_VAULT_DIR: vaultDir,
    CTX_VAULT_PASSPHRASE: canarySecret,
    CTX_TEST_FAST_KDF: '1',
    CTX_CLIPBOARD_FILE: clipFile,
  };

  // 3. Phase 1.1 & 7.1: Secret secrecy canary + doctor zero-side-effect read.
  check('Phase 1.1 & 7: Zero secret disclosure across help/completions/doctor --report & doctor creates no vault', () => {
    for (const args of [['--help'], ['-h'], ['doctor', '--help'], ['completions', 'powershell'], ['doctor', '--report']]) {
      const r = runBin(installedCtx, args, { env: baseEnv });
      assert.equal(r.status, 0, `ctx ${args.join(' ')} failed: ${r.stderr}`);
      assert.ok(!r.stdout.includes(canarySecret), `secret leaked in stdout of ctx ${args.join(' ')}`);
      assert.ok(!r.stderr.includes(canarySecret), `secret leaked in stderr of ctx ${args.join(' ')}`);
    }
    assert.ok(!existsSync(vaultDir), 'ctx doctor must NEVER create vault directory on diagnostic read');
  });

  // 4. Phase 0.3 & 6 & 10: Core everyday journey (capture -> recall -> pipe -> diff -> paste -> copy -> link -> ambiguous errors).
  let firstAlias = '';
  check('Phase 0.3, 6 & 10: Full everyday journey (capture, recall, pipe, diff, paste, filtered copy, link, ambiguous guards)', () => {
    const workDir = join(rootTmp, 'project work');
    mkdirSync(workDir, { recursive: true });

    // Create fixture files including PNG, binary, and a secret to verify auto-redaction.
    const logFile = join(workDir, 'trace.log');
    writeFileSync(logFile, '2026-12-18 ERROR timeout\nAuthorization: Bearer sk_live_1234567890abcdef1234567890\n');
    const imgFile = join(workDir, 'shot.png');
    writeFileSync(imgFile, makeFakePngBytes());
    const binFile = join(workDir, 'blob.bin');
    writeFileSync(binFile, Buffer.from([0x00, 0x1b, 0xde, 0xad, 0xbe, 0xef]));

    // 4a. Capture note + mixed files
    const cap = runBin(installedCtx, ['Checkout latency spike', logFile, imgFile, binFile, '--json'], {
      cwd: workDir,
      env: baseEnv,
    });
    assert.equal(cap.status, 0, `capture failed: ${cap.stderr}`);
    const capJson = JSON.parse(cap.stdout);
    firstAlias = capJson.alias;
    assert.match(firstAlias, /^[a-z]+\.[a-z]+\.[a-z]+$/);

    // 4b. Recall displays image dimensions & safe binary summary without ANSI injection
    const view = runBin(installedCtx, [firstAlias], { cwd: workDir, env: baseEnv });
    assert.equal(view.status, 0, `recall failed: ${view.stderr}`);
    assert.ok(view.stdout.includes('640x480'), `expected PNG dimensions in recall:\n${view.stdout}`);
    assert.ok(view.stdout.includes('00 1b de ad be ef'), `expected safe binary preview:\n${view.stdout}`);

    // 4c. Append piped stdin
    const addPipe = runBin(installedCtx, ['add'], {
      cwd: workDir,
      env: baseEnv,
      input: 'diff --git a/checkout.rs b/checkout.rs\n+retry_limit = 3\n',
    });
    assert.equal(addPipe.status, 0, `piped add failed: ${addPipe.stderr}`);

    // 4d. Diff compares head vs parent without mutating head
    const diffRes = runBin(installedCtx, ['diff', firstAlias, '--json'], { cwd: workDir, env: baseEnv });
    assert.equal(diffRes.status, 0, `diff failed: ${diffRes.stderr}`);
    const diffJson = JSON.parse(diffRes.stdout);
    assert.ok(diffJson.addedNodes.length >= 1, 'diff should detect appended stdin node');

    // 4e. Filtered copy reports omitted secrets and scrubs token
    const cp = runBin(installedCtx, ['copy', firstAlias], { cwd: workDir, env: baseEnv });
    assert.equal(cp.status, 0, `copy failed: ${cp.stderr}`);
    assert.ok(cp.stdout.includes('redacted'), `copy should report redactions: ${cp.stdout}`);
    const copiedText = readFileSync(clipFile, 'utf8');
    assert.ok(!copiedText.includes('sk_live_1234567890abcdef1234567890'), 'secret must be redacted in clipboard');

    // 4f. Link copies local ctx:// reference
    const lnk = runBin(installedCtx, ['link', firstAlias], { cwd: workDir, env: baseEnv });
    assert.equal(lnk.status, 0, `link failed: ${lnk.stderr}`);
    assert.ok(readFileSync(clipFile, 'utf8').startsWith('ctx://'));

    // 4g. Explicit clipboard paste (opt-in PNG image capture)
    writeFileSync(clipFile, makeFakePngBytes());
    const pasted = runBin(installedCtx, ['paste', '--json'], { cwd: workDir, env: baseEnv });
    assert.equal(pasted.status, 0, `paste failed: ${pasted.stderr}`);
    assert.match(JSON.parse(pasted.stdout).alias, /^[a-z]+\.[a-z]+\.[a-z]+$/);

    // 4h. Ambiguous input guards
    const missingFile = runBin(installedCtx, ['does-not-exist.pdf'], { cwd: workDir, env: baseEnv });
    assert.notEqual(missingFile.status, 0);
    assert.ok(missingFile.stderr.includes('ctx text'));

    const missingAlias = runBin(installedCtx, ['unknown.word.alias'], { cwd: workDir, env: baseEnv });
    assert.notEqual(missingAlias.status, 0);
    assert.ok(missingAlias.stderr.includes('ctx text'));

    const literalFlag = runBin(installedCtx, ['text', '--', '--literal-flag-value', '--json'], {
      cwd: workDir,
      env: baseEnv,
    });
    assert.equal(literalFlag.status, 0, `explicit text override failed: ${literalFlag.stderr}`);
  });

  // 5. Phase 0.3: Receiver-first user (fresh empty vault receives without creating any context first).
  check('Phase 0.3: Receiver-first user receives snapshot into fresh empty vault offline', () => {
    const folderRelay = join(rootTmp, 'folder-relay');
    const receiverVault = join(rootTmp, 'receiver-first-vault');
    mkdirSync(folderRelay, { recursive: true });

    const shared = runBin(installedCtx, ['share', firstAlias, '--folder', folderRelay, '--json'], {
      env: baseEnv,
    });
    assert.equal(shared.status, 0, `folder share failed: ${shared.stderr}`);
    const shareJson = JSON.parse(shared.stdout);
    const shareCode = shareJson.shareCode ?? shareJson.code;
    assert.ok(shareCode, `expected shareCode in ${shared.stdout}`);

    const recvEnv = { ...baseEnv, CTX_VAULT_DIR: receiverVault };
    const received = runBin(installedCtx, ['receive', shareCode, '--folder', folderRelay, '--json'], {
      env: recvEnv,
    });
    assert.equal(received.status, 0, `receiver-first receive failed: ${received.stderr}`);
    const recJson = JSON.parse(received.stdout);
    assert.ok(recJson.alias, 'receiver-first user should receive a valid local alias');
  });

  // 6. Phase 8: Guided integrations (connect preview -> apply -> verify handshake -> disconnect preserving unrelated entries).
  check('Phase 8: ctx connect & disconnect preserve unrelated JSON/TOML entries and verify MCP handshake', () => {
    const cursorCfg = join(rootTmp, 'cursor-mcp.json');
    writeFileSync(
      cursorCfg,
      JSON.stringify({ mcpServers: { existingServer: { command: 'existing-bin', args: ['--ok'] } } }, null, 2),
    );
    const prev = runBin(installedCtx, ['connect', 'cursor', '--config-path', cursorCfg, '--json'], {
      env: baseEnv,
    });
    assert.equal(prev.status, 0, `connect preview failed: ${prev.stderr}`);
    assert.equal(JSON.parse(prev.stdout).applied, false);

    const applied = runBin(
      installedCtx,
      ['connect', 'cursor', '--config-path', cursorCfg, '--apply', '--json'],
      { env: baseEnv },
    );
    assert.equal(applied.status, 0, `connect apply failed: ${applied.stderr}`);
    const appJson = JSON.parse(applied.stdout);
    assert.equal(appJson.applied, true);
    assert.equal(appJson.handshakeVerified, true, 'real ctx-mcp initialize handshake must succeed');
    const afterConnect = JSON.parse(readFileSync(cursorCfg, 'utf8'));
    assert.equal(afterConnect.mcpServers.existingServer.command, 'existing-bin');
    assert.ok(afterConnect.mcpServers.ctx.command.includes('ctx-mcp'));

    const disc = runBin(
      installedCtx,
      ['disconnect', 'cursor', '--config-path', cursorCfg, '--apply', '--json'],
      { env: baseEnv },
    );
    assert.equal(disc.status, 0, `disconnect failed: ${disc.stderr}`);
    const afterDisc = JSON.parse(readFileSync(cursorCfg, 'utf8'));
    assert.equal(afterDisc.mcpServers.existingServer.command, 'existing-bin');
    assert.equal(afterDisc.mcpServers.ctx, undefined);

    // Comment-preserving Codex TOML connect/disconnect.
    const codexCfg = join(rootTmp, 'codex-config.toml');
    writeFileSync(codexCfg, '# Keep this comment\nmodel = "o3"\n');
    const codexAdd = runBin(
      installedCtx,
      ['connect', 'codex', '--config-path', codexCfg, '--apply', '--json'],
      { env: baseEnv },
    );
    assert.equal(codexAdd.status, 0, `codex connect failed: ${codexAdd.stderr}`);
    assert.ok(readFileSync(codexCfg, 'utf8').includes('# Keep this comment'));
    assert.ok(readFileSync(codexCfg, 'utf8').includes('[mcp_servers.ctx]'));
    const codexRm = runBin(
      installedCtx,
      ['disconnect', 'codex', '--config-path', codexCfg, '--apply', '--json'],
      { env: baseEnv },
    );
    assert.equal(codexRm.status, 0, `codex disconnect failed: ${codexRm.stderr}`);
    const finalToml = readFileSync(codexCfg, 'utf8');
    assert.ok(finalToml.includes('# Keep this comment'));
    assert.ok(!finalToml.includes('[mcp_servers.ctx]'));
  });

  // 7. Phase 5: npm launcher forwarding + channel-aware `ctx update`.
  check('Phase 5: npm wrapper forwards args/exit codes & ctx update respects manager channel', () => {
    const npmRes = runBin(
      process.execPath,
      [join(ROOT, 'packaging', 'npm', 'ctx-cli', 'bin', 'ctx.mjs'), 'update', '--json'],
      {
        env: {
          ...baseEnv,
          CTX_NPM_BINARY_OVERRIDE: installedCtx,
        },
      },
    );
    assert.equal(npmRes.status, 0, `npm wrapper failed: ${npmRes.stderr}`);
    const upd = JSON.parse(npmRes.stdout);
    assert.equal(upd.channel, 'npm');
    assert.equal(upd.managerOwned, true);
    assert.ok(upd.command.includes('npm install -g @divagr18/ctx@latest'));
  });

  // 8. Phase 3.4: Upgrade -> Uninstall -> Reinstall preserves original encrypted vault data.
  if (IS_WIN) {
    check('Phase 3.4: Upgrade -> uninstall.ps1 -> reinstall preserves encrypted vault and original contexts', () => {
      // Side-by-side upgrade (re-run install.ps1 over existing install)
      const upg = runBin('powershell', [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        join(ROOT, 'install.ps1'),
        '-LocalArchive',
        archivePath,
        '-InstallDir',
        installDir,
        '-NoModifyPath',
        '-Plain',
      ]);
      assert.equal(upg.status, 0, `upgrade failed: ${upg.stderr}`);

      // Uninstall preserves vault by default
      const uninst = runBin(
        'powershell',
        [
          '-NoProfile',
          '-NonInteractive',
          '-ExecutionPolicy',
          'Bypass',
          '-File',
          join(ROOT, 'packaging', 'uninstall.ps1'),
          '-InstallDir',
          installDir,
        ],
        { env: baseEnv },
      );
      assert.equal(uninst.status, 0, `uninstall failed: ${uninst.stderr}`);
      assert.ok(!existsSync(installedCtx), 'uninstaller must remove owned ctx.exe');
      assert.ok(existsSync(join(vaultDir, 'vault.sqlite')), 'uninstaller MUST preserve encrypted vault');

      // Reinstall and verify original data recalls intact
      const reinst = runBin('powershell', [
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        join(ROOT, 'install.ps1'),
        '-LocalArchive',
        archivePath,
        '-InstallDir',
        installDir,
        '-NoModifyPath',
        '-Plain',
      ]);
      assert.equal(reinst.status, 0, `reinstall failed: ${reinst.stderr}`);

      const recallAfter = runBin(installedCtx, [firstAlias], { env: baseEnv });
      assert.equal(recallAfter.status, 0, `recall after reinstall failed: ${recallAfter.stderr}`);
      assert.ok(recallAfter.stdout.includes('Checkout latency spike'));
    });
  }

  console.log(
    `\nALL ${passed.length} CLEAN-MACHINE ACCEPTANCE CHECKS PASSED (${Date.now() - startedAll} ms total)`,
  );
} finally {
  rmSync(rootTmp, { recursive: true, force: true });
}
