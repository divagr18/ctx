import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { readCtxPackStandalone } from "./read-ctxpack.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..", "..");

test("standalone zero-dependency reader verifies real ctx-exported .ctxpack with external blob", () => {
  const tmp = mkdtempSync(join(tmpdir(), "ctx-standalone-"));
  try {
    const binName = process.platform === "win32" ? "ctx.exe" : "ctx";
    const debugBin = join(ROOT, "target", "debug", binName);
    const releaseBin = join(ROOT, "target", "release", binName);
    const ctxBin = existsSync(debugBin) ? debugBin : releaseBin;
    const vault = join(tmp, "vault");
    const bigFile = join(tmp, "large.bin");
    const packFile = join(tmp, "export.ctxpack");

    // > 4 KiB so ctx stores it as an external ObjectRef inside objects/
    const bigBuf = Buffer.alloc(10_000, 0x7b);
    writeFileSync(bigFile, bigBuf);

    const env = {
      ...process.env,
      CTX_VAULT_DIR: vault,
      CTX_VAULT_PASSPHRASE: "standalone-test-pass",
      CTX_TEST_FAST_KDF: "1",
    };

    const c = spawnSync(ctxBin, ["create", "--json"], { env, encoding: "utf8" });
    assert.equal(c.status, 0, c.stderr);
    const { uri } = JSON.parse(c.stdout);

    const a = spawnSync(ctxBin, ["add", uri, "--file", bigFile, "--node-id", "blob-1"], {
      env,
      encoding: "utf8",
    });
    assert.equal(a.status, 0, a.stderr);

    const e = spawnSync(ctxBin, ["export", uri, "--out", packFile], { env, encoding: "utf8" });
    assert.equal(e.status, 0, e.stderr);

    const parsed = readCtxPackStandalone(packFile);
    assert.equal(parsed.manifest.version, "1.0");
    assert.equal(parsed.manifest.nodes.length, 1);
    const objKeys = Object.keys(parsed.verifiedObjects);
    assert.equal(objKeys.length, 1);
    assert.equal(parsed.verifiedObjects[objKeys[0]].size, 10_000);

    // Malformed / truncated ZIP rejected cleanly instead of throwing RangeError or silently succeeding.
    const badFile = join(tmp, "corrupt.ctxpack");
    writeFileSync(badFile, Buffer.from([0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0]));
    assert.throws(() => readCtxPackStandalone(badFile), /short|EOCD/i);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
