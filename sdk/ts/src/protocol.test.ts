import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ProtocolError,
  parseCtxUri,
  toCanonicalUri,
  toCopyableFallback,
  parseCtxUriWithFallback,
  parseManifestJson,
  serializeManifest,
  computeGraphIdentity,
  computePayloadHashes,
} from "./index.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const FIXTURES = join(__dirname, "..", "..", "..", "fixtures");

test("URI corpus valid and invalid vectors", () => {
  const corpus = JSON.parse(readFileSync(join(FIXTURES, "uris", "corpus.json"), "utf8"));

  for (const c of corpus.valid) {
    const parsed = parseCtxUri(c.input);
    assert.equal(toCanonicalUri(parsed), c.canonical, `canonical mismatch for ${c.name}`);
    const reparsed = parseCtxUri(toCanonicalUri(parsed));
    assert.deepEqual(reparsed, parsed, `round-trip mismatch for ${c.name}`);
    const fromFallback = parseCtxUriWithFallback(toCopyableFallback(parsed));
    assert.deepEqual(fromFallback, parsed, `fallback mismatch for ${c.name}`);
  }

  for (const c of corpus.invalid) {
    assert.throws(
      () => parseCtxUri(c.input),
      (err: unknown) => {
        assert.ok(err instanceof ProtocolError, `expected ProtocolError for ${c.name}`);
        assert.equal(err.code, c.expectedError, `wrong code for ${c.name}: got ${err.code}`);
        return true;
      },
      `expected failure for invalid URI ${c.name}`,
    );
  }
});

test("valid and adversarial manifests round-trip identically", () => {
  for (const sub of ["valid", "adversarial"]) {
    const dir = join(FIXTURES, sub);
    const files = readdirSync(dir).filter((f) => f.endsWith(".json"));
    assert.ok(files.length > 0);
    for (const file of files) {
      const raw = readFileSync(join(dir, file), "utf8");
      const m1 = parseManifestJson(raw);
      const id1 = computeGraphIdentity(m1);
      const h1 = computePayloadHashes(m1);

      const serialized = serializeManifest(m1);
      const m2 = parseManifestJson(serialized);
      const id2 = computeGraphIdentity(m2);
      const h2 = computePayloadHashes(m2);

      assert.equal(id1, id2, `graph identity changed for ${file}`);
      assert.deepEqual(h1, h2, `payload hashes changed for ${file}`);
      assert.deepEqual(m2, m1, `manifest structure changed for ${file}`);
    }
  }
});

test("invalid manifests fail with expected error codes", () => {
  const expectations: Record<string, string> = JSON.parse(
    readFileSync(join(FIXTURES, "invalid", "expectations.json"), "utf8"),
  );
  for (const [file, expectedCode] of Object.entries(expectations)) {
    const raw = readFileSync(join(FIXTURES, "invalid", file), "utf8");
    assert.throws(
      () => parseManifestJson(raw),
      (err: unknown) => {
        assert.ok(err instanceof ProtocolError, `expected ProtocolError for ${file}`);
        assert.equal(err.code, expectedCode, `code mismatch for ${file}: got ${err.code}`);
        return true;
      },
      `expected invalid manifest ${file} to fail`,
    );
  }
});

test("unknown fields survive TypeScript edit and round-trip", () => {
  const raw = readFileSync(join(FIXTURES, "valid", "opaque-binary.json"), "utf8");
  const m = parseManifestJson(raw);
  const out = JSON.parse(serializeManifest(m));
  assert.equal(out.futureTopLevelHint.count, 42);
  assert.equal(out.nodes[0].unknownNodeField[2], 123);
  assert.equal(out.nodes[0].origin.vendorOriginTag, "build-991");
  assert.equal(out.edges[0].unknownEdgeFlag, "preserve");
});

test("audit regressions: invalid calendar date, __proto__ canonicalization, and URI fragment limits", () => {
  // 1. Feb 30 rollover rejected!
  const invalidDateManifest = {
    version: "1.0",
    id: "01958d27-59d0-7000-8000-000000000001",
    revision: "01958d27-59d0-7000-8000-000000000002",
    parents: [],
    nodes: [
      {
        id: "n1",
        mediaType: "text/plain",
        payload: { inlineBase64: "aGk=" },
        origin: { actor: "u", observedAt: "2024-02-30T10:00:00Z" },
      },
    ],
    edges: [],
  };
  assert.throws(
    () => parseManifestJson(JSON.stringify(invalidDateManifest)),
    (e: unknown) => e instanceof ProtocolError && e.code === "INVALID_MANIFEST",
  );

  // 2. __proto__ key in extensions canonicalizes safely without prototype pollution.
  const protoJson = JSON.stringify({
    version: "1.0",
    id: "01958d27-59d0-7000-8000-000000000001",
    revision: "01958d27-59d0-7000-8000-000000000002",
    parents: [],
    nodes: [],
    edges: [],
    extensions: JSON.parse('{"test.ns":{"__proto__":{"polluted":true},"a":1}}'),
  });
  const m = parseManifestJson(protoJson);
  const id = computeGraphIdentity(m);
  assert.equal(id.length, 64);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);

  // 3. Single quote in URI fragment rejected; >256-byte fragment returns LIMIT_EXCEEDED.
  assert.throws(
    () => parseCtxUri("ctx://cedar.glass.orbit#bad'quote"),
    (e: unknown) => e instanceof ProtocolError && e.code === "URI_INVALID_SYNTAX",
  );
  assert.throws(
    () => parseCtxUri(`ctx://cedar.glass.orbit#${"a".repeat(260)}`),
    (e: unknown) => e instanceof ProtocolError && e.code === "LIMIT_EXCEEDED",
  );
});
