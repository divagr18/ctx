#!/usr/bin/env node
/**
 * Cross-language G0 conformance suite (RFC-CTX-001 Phase 1.4).
 *
 * Verifies Rust -> TypeScript -> Rust round-trip parity (payload hashes,
 * canonical graph identity, unknown-field survival), URI corpus parity,
 * and negative vector error-code parity with zero profile packages installed.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ProtocolError,
  computeGraphIdentity,
  computePayloadHashes,
  parseCtxUri,
  parseManifestJson,
  resolutionIdentity,
  serializeManifest,
  toCanonicalUri,
  toCopyableFallback,
} from "../../sdk/ts/src/index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "..", "..");
const FIXTURES = join(ROOT, "fixtures");

const binName = process.platform === "win32" ? "ctx-conformance-rs.exe" : "ctx-conformance-rs";
const rsBin = join(ROOT, "target", "debug", binName);

function ensureRustBinary() {
  if (!existsSync(rsBin)) {
    const build = spawnSync("cargo", ["build", "--bin", "ctx-conformance-rs"], {
      cwd: ROOT,
      encoding: "utf8",
      stdio: "inherit",
    });
    if (build.status !== 0) {
      throw new Error(`cargo build failed with status ${build.status}`);
    }
  }
}

function runRust(subcommand, stdin) {
  const res = spawnSync(rsBin, [subcommand], {
    cwd: ROOT,
    input: stdin,
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
  });
  if (res.error) {
    throw res.error;
  }
  return { status: res.status, stdout: res.stdout, stderr: res.stderr };
}

function main() {
  // Verify core protocol codecs have zero runtime dependency on optional profile packages.
  const protoLib = readFileSync(join(ROOT, "crates", "protocol", "src", "lib.rs"), "utf8");
  const tsIndex = readFileSync(join(ROOT, "sdk", "ts", "src", "index.ts"), "utf8");
  assert.equal(protoLib.includes("profiles"), false, "crates/protocol must remain independent of profiles");
  assert.equal(tsIndex.includes("profiles"), false, "sdk/ts must remain independent of profiles");

  ensureRustBinary();

  let checks = 0;

  // 1. URI corpus cross-language parity
  const uriCorpus = JSON.parse(readFileSync(join(FIXTURES, "uris", "corpus.json"), "utf8"));
  for (const c of uriCorpus.valid) {
    const tsUri = parseCtxUri(c.input);
    const rsRes = runRust("validate-uri", c.input);
    assert.equal(rsRes.status, 0, `Rust failed valid URI ${c.name}: ${rsRes.stdout} ${rsRes.stderr}`);
    const rsJson = JSON.parse(rsRes.stdout);

    assert.equal(rsJson.canonical, toCanonicalUri(tsUri), `URI canonical mismatch for ${c.name}`);
    assert.equal(
      rsJson.resolutionIdentity,
      resolutionIdentity(tsUri),
      `URI resolutionIdentity mismatch for ${c.name}`,
    );
    assert.equal(
      rsJson.fallback,
      toCopyableFallback(tsUri),
      `URI fallback mismatch for ${c.name}`,
    );
    checks++;
  }

  for (const c of uriCorpus.invalid) {
    let tsCode = null;
    try {
      parseCtxUri(c.input);
    } catch (err) {
      assert.ok(err instanceof ProtocolError);
      tsCode = err.code;
    }
    assert.equal(tsCode, c.expectedError, `TS invalid URI code mismatch for ${c.name}`);

    const rsRes = runRust("validate-uri", c.input);
    assert.notEqual(rsRes.status, 0, `Rust unexpectedly accepted invalid URI ${c.name}`);
    const rsJson = JSON.parse(rsRes.stdout);
    assert.equal(rsJson.code, c.expectedError, `Rust invalid URI code mismatch for ${c.name}`);
    assert.equal(rsJson.code, tsCode, `Rust vs TS invalid URI code mismatch for ${c.name}`);
    checks++;
  }

  // 2. Rust -> TypeScript -> Rust manifest round-trip on all valid & adversarial fixtures
  for (const sub of ["valid", "adversarial"]) {
    const dir = join(FIXTURES, sub);
    for (const file of readdirSync(dir).filter((f) => f.endsWith(".json")).sort()) {
      const raw = readFileSync(join(dir, file), "utf8");

      // Step A: Rust inspect original
      const rsInspect1 = runRust("inspect-manifest", raw);
      assert.equal(rsInspect1.status, 0, `Rust inspect failed for ${sub}/${file}: ${rsInspect1.stdout}`);
      const rsMeta1 = JSON.parse(rsInspect1.stdout);

      // Step B: Rust serialize
      const rsOut = runRust("roundtrip-manifest", raw);
      assert.equal(rsOut.status, 0, `Rust roundtrip failed for ${sub}/${file}: ${rsOut.stdout}`);

      // Step C: TypeScript parse + inspect
      const tsManifest = parseManifestJson(rsOut.stdout);
      const tsIdentity = computeGraphIdentity(tsManifest);
      const tsHashes = computePayloadHashes(tsManifest);

      assert.equal(
        tsIdentity,
        rsMeta1.graphIdentity,
        `Rust vs TS graphIdentity mismatch for ${sub}/${file}`,
      );
      assert.deepEqual(
        tsHashes,
        rsMeta1.payloadHashes,
        `Rust vs TS payloadHashes mismatch for ${sub}/${file}`,
      );

      // Step D: TypeScript serialize -> Step E: Rust inspect again
      const tsSerialized = serializeManifest(tsManifest);
      const rsInspect2 = runRust("inspect-manifest", tsSerialized);
      assert.equal(rsInspect2.status, 0, `Rust post-TS inspect failed for ${sub}/${file}: ${rsInspect2.stdout}`);
      const rsMeta2 = JSON.parse(rsInspect2.stdout);

      assert.equal(
        rsMeta2.graphIdentity,
        rsMeta1.graphIdentity,
        `Rust->TS->Rust graphIdentity drift for ${sub}/${file}`,
      );
      assert.deepEqual(
        rsMeta2.payloadHashes,
        rsMeta1.payloadHashes,
        `Rust->TS->Rust payloadHashes drift for ${sub}/${file}`,
      );
      checks++;
    }
  }

  // 3. Journey 2 cross-client edit test: opaque binary + unknown fields survive TS edit -> Rust -> TS
  {
    const raw = readFileSync(join(FIXTURES, "valid", "opaque-binary.json"), "utf8");
    const m = parseManifestJson(raw);
    const originalCadHash = computePayloadHashes(m).find((p) => p.nodeId === "cad-blob-1");
    assert.ok(originalCadHash);

    // Unrelated TS client appends a note and advances revision
    m.parents = [m.revision];
    m.revision = "01958d27-59d0-7000-8000-000000000203";
    m.nodes.push({
      id: "ts-note-2",
      mediaType: "text/plain",
      payload: { base64: Buffer.from("Added by unrelated TS client").toString("base64") },
      origin: {
        actor: "local:ts-unrelated-client",
        observedAt: "2026-12-17T10:20:00Z",
        authenticated: false,
      },
    });
    m.edges.push({
      id: "e-ts-2",
      source: "ts-note-2",
      relation: "annotates",
      target: "cad-blob-1",
    });

    const editedJson = serializeManifest(m);
    const rsRt = runRust("roundtrip-manifest", editedJson);
    assert.equal(rsRt.status, 0, `Rust failed after TS edit: ${rsRt.stdout}`);
    const afterRust = parseManifestJson(rsRt.stdout);

    const postCadHash = computePayloadHashes(afterRust).find((p) => p.nodeId === "cad-blob-1");
    assert.deepEqual(postCadHash, originalCadHash, "opaque CAD binary digest altered during cross-client edit");
    assert.equal(afterRust.futureTopLevelHint.count, 42);
    assert.equal(afterRust.nodes[0].schemaUri, "https://schemas.acme.invalid/cad/v2/layer.schema.json");
    assert.deepEqual(afterRust.nodes[0].unknownNodeField, ["keep", "me", 123]);
    assert.equal(afterRust.edges[0].unknownEdgeFlag, "preserve");
    checks++;
  }

  // 4. Negative manifest corpus cross-language parity
  const expectations = JSON.parse(readFileSync(join(FIXTURES, "invalid", "expectations.json"), "utf8"));
  for (const [file, expectedCode] of Object.entries(expectations)) {
    const raw = readFileSync(join(FIXTURES, "invalid", file), "utf8");
    let tsCode = null;
    try {
      parseManifestJson(raw);
    } catch (err) {
      assert.ok(err instanceof ProtocolError);
      tsCode = err.code;
    }
    assert.equal(tsCode, expectedCode, `TS invalid manifest code mismatch for ${file}`);

    const rsRes = runRust("inspect-manifest", raw);
    assert.notEqual(rsRes.status, 0, `Rust unexpectedly accepted invalid manifest ${file}`);
    const rsJson = JSON.parse(rsRes.stdout);
    assert.equal(rsJson.code, expectedCode, `Rust invalid manifest code mismatch for ${file}`);
    assert.equal(rsJson.code, tsCode, `Rust vs TS invalid manifest code mismatch for ${file}`);
    checks++;
  }

  console.log(`PASS: All ${checks} cross-language G0 conformance checks passed (Rust <-> TypeScript <-> Rust, zero profiles).`);
}

main();
