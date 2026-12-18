import { createHash } from "node:crypto";
import { ProtocolError } from "./errors.ts";
import { validateSafeId } from "./uri.ts";

export const PROTOCOL_VERSION = "1.0";
export const MAX_INLINE_PAYLOAD_BYTES = 16 * 1024 * 1024;
export const MAX_JSON_DEPTH = 64;
export const MAX_NODES_PER_MANIFEST = 100_000;
export const MAX_EDGES_PER_MANIFEST = 250_000;

const SUPPORTED_REQUIRED_FEATURES = new Set<string>();
const LOWER_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const EXT_KEY_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const MIME_TOKEN_RE = /^[A-Za-z0-9!#$&^_.+-]+$/;
const RFC3339_RE =
  /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const INT_LITERAL_RE = /^-?(?:0|[1-9][0-9]*)$/;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);

export interface OriginRecord {
  actor: string;
  observedAt: string;
  authenticated?: boolean;
  captureKind?: "verbatim" | "excerpt" | "derived";
  importedFrom?: string;
  [key: string]: unknown;
}

export type PayloadDescriptor =
  | { base64: string }
  | { objectId: string; digest: string; size: number }
  | {
      externalRef: {
        uri: string;
        resolved: false;
        mediaType?: string;
        digest?: string;
        size?: number;
        [key: string]: unknown;
      };
    };

export interface ManifestNode {
  id: string;
  mediaType: string;
  payload: PayloadDescriptor;
  origin: OriginRecord;
  schemaUri?: string;
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ManifestEdge {
  id: string;
  source: string;
  relation: string;
  target: string;
  origin?: OriginRecord;
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface Tombstone {
  id: string;
  kind: "node" | "edge";
  deletedAt: string;
  actor: string;
  [key: string]: unknown;
}

export interface DetachedSource {
  id: string;
  uri: string;
  resolved: false;
  mediaType?: string;
  digest?: string;
  size?: number;
  capturedAt?: string;
  [key: string]: unknown;
}

export interface DerivedRepresentation {
  id: string;
  sourceRevision: string;
  inputNodeIds: string[];
  transform: string;
  transformVersion: string;
  outputNodeId: string;
  stale?: boolean;
  [key: string]: unknown;
}

export interface Manifest {
  version: string;
  id: string;
  revision: string;
  parents: string[];
  requiredFeatures?: string[];
  nodes: ManifestNode[];
  edges: ManifestEdge[];
  tombstones?: Tombstone[];
  detachedSources?: DetachedSource[];
  derivedRepresentations?: DerivedRepresentation[];
  extensions?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface PayloadDigestSummary {
  nodeId: string;
  kind: "inline" | "objectRef" | "externalRef";
  digest: string | null;
  size: number | null;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function sha256Hex(buf: Uint8Array | string): string {
  return createHash("sha256").update(buf).digest("hex");
}

function decodeStrictBase64(b64: string): Buffer {
  if (!STRICT_BASE64_RE.test(b64)) {
    throw new ProtocolError("INVALID_MANIFEST", "invalid standard base64 payload");
  }
  const bytes = Buffer.from(b64, "base64");
  // Verify canonical non-zero trailing pad bits by re-encoding.
  if (bytes.toString("base64") !== b64) {
    throw new ProtocolError("INVALID_MANIFEST", "non-canonical base64 padding bits");
  }
  return bytes;
}

function validateMediaType(mt: unknown): void {
  if (typeof mt !== "string" || mt.length === 0) {
    throw new ProtocolError("INVALID_MANIFEST", "mediaType must be a non-empty string");
  }
  const parts = mt.split(";");
  const main = parts[0].trim();
  const slash = main.indexOf("/");
  if (slash <= 0 || slash !== main.lastIndexOf("/")) {
    throw new ProtocolError("INVALID_MANIFEST", `invalid mediaType '${mt}'`);
  }
  const ty = main.slice(0, slash);
  const sub = main.slice(slash + 1);
  if (!MIME_TOKEN_RE.test(ty) || !MIME_TOKEN_RE.test(sub)) {
    throw new ProtocolError("INVALID_MANIFEST", `invalid mediaType token in '${mt}'`);
  }
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i].trim();
    const eq = p.indexOf("=");
    if (eq <= 0 || eq === p.length - 1 || !MIME_TOKEN_RE.test(p.slice(0, eq).trim())) {
      throw new ProtocolError("INVALID_MANIFEST", `invalid mediaType parameter '${p}'`);
    }
  }
}

function validateRfc3339(ts: unknown): void {
  if (typeof ts !== "string" || !RFC3339_RE.test(ts) || Number.isNaN(Date.parse(ts))) {
    throw new ProtocolError("INVALID_MANIFEST", `invalid RFC 3339 timestamp '${String(ts)}'`);
  }
  // Reject invalid calendar dates that JS Date.parse silently rolls over (e.g., 2024-02-30).
  const year = Number(ts.slice(0, 4));
  const month = Number(ts.slice(5, 7));
  const day = Number(ts.slice(8, 10));
  const check = new Date(Date.UTC(year, month - 1, day));
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() + 1 !== month ||
    check.getUTCDate() !== day
  ) {
    throw new ProtocolError("INVALID_MANIFEST", `invalid calendar date in timestamp '${ts}'`);
  }
}

function validateSha256Digest(d: unknown): void {
  if (typeof d !== "string" || !SHA256_RE.test(d)) {
    throw new ProtocolError("INVALID_MANIFEST", `invalid sha256 digest '${String(d)}'`);
  }
}

function validateNonNegSafeInt(n: unknown, field: string): void {
  if (typeof n !== "number" || !Number.isInteger(n) || n < 0) {
    throw new ProtocolError("INVALID_MANIFEST", `${field} must be a non-negative integer`);
  }
  if (!Number.isSafeInteger(n)) {
    throw new ProtocolError("NUMERIC_OUT_OF_RANGE", `${field} exceeds IEEE 754 safe integer range`);
  }
}

function validateJsonValueLimits(val: unknown, depth: number): void {
  if (depth > MAX_JSON_DEPTH) {
    throw new ProtocolError("LIMIT_EXCEEDED", "JSON nesting depth exceeds maximum limit");
  }
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new ProtocolError("NUMERIC_OUT_OF_RANGE", "non-finite JSON number");
    }
    if (Number.isInteger(val) && !Number.isSafeInteger(val)) {
      throw new ProtocolError("NUMERIC_OUT_OF_RANGE", `integer ${val} exceeds safe integer range`);
    }
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val) {
      validateJsonValueLimits(item, depth + 1);
    }
    return;
  }
  if (isPlainObject(val)) {
    for (const v of Object.values(val)) {
      validateJsonValueLimits(v, depth + 1);
    }
  }
}

function validateExtensions(ext: unknown): void {
  if (!isPlainObject(ext)) {
    throw new ProtocolError("INVALID_MANIFEST", "extensions must be an object");
  }
  for (const [k, v] of Object.entries(ext)) {
    if (!EXT_KEY_RE.test(k)) {
      throw new ProtocolError("INVALID_MANIFEST", `invalid extension namespace key '${k}'`);
    }
    validateJsonValueLimits(v, 1);
  }
}

function validateOrigin(origin: unknown): void {
  if (!isPlainObject(origin)) {
    throw new ProtocolError("INVALID_MANIFEST", "origin must be an object");
  }
  if (typeof origin.actor !== "string" || origin.actor.length === 0 || origin.actor.length > 256) {
    throw new ProtocolError("INVALID_MANIFEST", "origin.actor must be 1..=256 characters");
  }
  validateRfc3339(origin.observedAt);
  if (origin.authenticated !== undefined && typeof origin.authenticated !== "boolean") {
    throw new ProtocolError("INVALID_MANIFEST", "origin.authenticated must be a boolean");
  }
  if (
    origin.captureKind !== undefined &&
    origin.captureKind !== "verbatim" &&
    origin.captureKind !== "excerpt" &&
    origin.captureKind !== "derived"
  ) {
    throw new ProtocolError("INVALID_MANIFEST", "invalid origin.captureKind");
  }
  if (
    origin.importedFrom !== undefined &&
    (typeof origin.importedFrom !== "string" ||
      origin.importedFrom.length === 0 ||
      origin.importedFrom.length > 256)
  ) {
    throw new ProtocolError("INVALID_MANIFEST", "origin.importedFrom must be 1..=256 characters");
  }
}

function validatePayload(payload: unknown): void {
  if (!isPlainObject(payload)) {
    throw new ProtocolError("INVALID_MANIFEST", "payload must be an object");
  }
  const keys = Object.keys(payload);
  const isInline = keys.length === 1 && "base64" in payload;
  const isObjRef =
    keys.length === 3 && "objectId" in payload && "digest" in payload && "size" in payload;
  const isExternal = keys.length === 1 && "externalRef" in payload;

  if (!isInline && !isObjRef && !isExternal) {
    throw new ProtocolError(
      "INVALID_MANIFEST",
      "payload must be exactly one of base64, objectId+digest+size, or externalRef",
    );
  }

  if (isInline) {
    if (typeof payload.base64 !== "string") {
      throw new ProtocolError("INVALID_MANIFEST", "payload.base64 must be a string");
    }
    const bytes = decodeStrictBase64(payload.base64);
    if (bytes.length > MAX_INLINE_PAYLOAD_BYTES) {
      throw new ProtocolError("LIMIT_EXCEEDED", "inline payload exceeds MAX_INLINE_PAYLOAD_BYTES");
    }
    return;
  }

  if (isObjRef) {
    if (typeof payload.objectId !== "string") {
      throw new ProtocolError("INVALID_MANIFEST", "payload.objectId must be a string");
    }
    validateSafeId(payload.objectId, "INVALID_MANIFEST");
    validateSha256Digest(payload.digest);
    validateNonNegSafeInt(payload.size, "payload.size");
    return;
  }

  const extRef = payload.externalRef;
  if (!isPlainObject(extRef)) {
    throw new ProtocolError("INVALID_MANIFEST", "payload.externalRef must be an object");
  }
  if (typeof extRef.uri !== "string" || extRef.uri.length === 0 || extRef.uri.length > 2048) {
    throw new ProtocolError("INVALID_MANIFEST", "externalRef.uri length out of bounds");
  }
  if (extRef.resolved !== false) {
    throw new ProtocolError(
      "INVALID_MANIFEST",
      "externalRef.resolved must be false in exchange manifests",
    );
  }
  if (extRef.mediaType !== undefined) validateMediaType(extRef.mediaType);
  if (extRef.digest !== undefined) validateSha256Digest(extRef.digest);
  if (extRef.size !== undefined) validateNonNegSafeInt(extRef.size, "externalRef.size");
}

export function parseManifestJson(raw: string): Manifest {
  let parsed: unknown;
  try {
    // Use ES2025/Node 22+ JSON.parse source context to catch integer literals outside IEEE 754 safe range
    // before float64 rounding hides them (e.g. 9007199254740993 -> 9007199254740992).
    parsed = JSON.parse(raw, (_key, value, context?: { source?: string }) => {
      if (typeof value === "number" && context && typeof context.source === "string") {
        if (INT_LITERAL_RE.test(context.source)) {
          const big = BigInt(context.source);
          if (big > MAX_SAFE_BIGINT || big < MIN_SAFE_BIGINT) {
            throw new ProtocolError(
              "NUMERIC_OUT_OF_RANGE",
              `integer literal ${context.source} exceeds IEEE 754 safe integer range`,
            );
          }
        }
      }
      return value;
    });
  } catch (err) {
    if (err instanceof ProtocolError) throw err;
    throw new ProtocolError(
      "INVALID_MANIFEST",
      `invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  validateManifest(parsed);
  return parsed as Manifest;
}

export function validateManifest(value: unknown): asserts value is Manifest {
  validateJsonValueLimits(value, 0);

  if (!isPlainObject(value)) {
    throw new ProtocolError("INVALID_MANIFEST", "manifest root must be an object");
  }

  if (typeof value.version !== "string") {
    throw new ProtocolError("INVALID_MANIFEST", "missing or non-string manifest 'version'");
  }
  if (value.version !== PROTOCOL_VERSION) {
    throw new ProtocolError(
      "UNSUPPORTED_VERSION",
      `unsupported manifest version '${value.version}'; expected '${PROTOCOL_VERSION}'`,
    );
  }

  if (value.requiredFeatures !== undefined) {
    if (!Array.isArray(value.requiredFeatures)) {
      throw new ProtocolError("INVALID_MANIFEST", "requiredFeatures must be an array");
    }
    for (const feat of value.requiredFeatures) {
      if (typeof feat !== "string" || feat.length === 0 || feat.length > 256) {
        throw new ProtocolError("INVALID_MANIFEST", "requiredFeatures entries must be strings");
      }
      if (!SUPPORTED_REQUIRED_FEATURES.has(feat)) {
        throw new ProtocolError(
          "UNSUPPORTED_REQUIRED_FEATURE",
          `unsupported required feature '${feat}'`,
        );
      }
    }
  }

  if (typeof value.id !== "string" || !LOWER_UUID_RE.test(value.id)) {
    throw new ProtocolError("INVALID_MANIFEST", "capsule id must be lowercase canonical UUID");
  }
  if (typeof value.revision !== "string" || !LOWER_UUID_RE.test(value.revision)) {
    throw new ProtocolError("INVALID_MANIFEST", "revision id must be lowercase canonical UUID");
  }

  if (!Array.isArray(value.parents)) {
    throw new ProtocolError("INVALID_MANIFEST", "parents must be an array");
  }
  const seenParents = new Set<string>();
  for (const p of value.parents) {
    if (typeof p !== "string" || !LOWER_UUID_RE.test(p)) {
      throw new ProtocolError("INVALID_MANIFEST", "parent id must be lowercase canonical UUID");
    }
    if (p === value.revision) {
      throw new ProtocolError("INVALID_MANIFEST", "revision cannot list itself as a parent");
    }
    if (seenParents.has(p)) {
      throw new ProtocolError("INVALID_MANIFEST", `duplicate parent revision '${p}'`);
    }
    seenParents.add(p);
  }

  if (!Array.isArray(value.nodes) || !Array.isArray(value.edges)) {
    throw new ProtocolError("INVALID_MANIFEST", "nodes and edges must be arrays");
  }
  if (value.nodes.length > MAX_NODES_PER_MANIFEST) {
    throw new ProtocolError("LIMIT_EXCEEDED", "node count exceeds MAX_NODES_PER_MANIFEST");
  }
  if (value.edges.length > MAX_EDGES_PER_MANIFEST) {
    throw new ProtocolError("LIMIT_EXCEEDED", "edge count exceeds MAX_EDGES_PER_MANIFEST");
  }

  const nodeIds = new Set<string>();
  for (const node of value.nodes) {
    if (!isPlainObject(node)) {
      throw new ProtocolError("INVALID_MANIFEST", "node entry must be an object");
    }
    if (typeof node.id !== "string") {
      throw new ProtocolError("INVALID_MANIFEST", "node.id must be a string");
    }
    validateSafeId(node.id, "INVALID_MANIFEST");
    if (nodeIds.has(node.id)) {
      throw new ProtocolError("INVALID_MANIFEST", `duplicate node id '${node.id}'`);
    }
    nodeIds.add(node.id);
    validateMediaType(node.mediaType);
    validatePayload(node.payload);
    validateOrigin(node.origin);
    if (
      node.schemaUri !== undefined &&
      (typeof node.schemaUri !== "string" ||
        node.schemaUri.length === 0 ||
        node.schemaUri.length > 2048)
    ) {
      throw new ProtocolError("INVALID_MANIFEST", "node.schemaUri length out of bounds");
    }
    if (node.extensions !== undefined) validateExtensions(node.extensions);
  }

  const edgeIds = new Set<string>();
  for (const edge of value.edges) {
    if (!isPlainObject(edge)) {
      throw new ProtocolError("INVALID_MANIFEST", "edge entry must be an object");
    }
    if (typeof edge.id !== "string") {
      throw new ProtocolError("INVALID_MANIFEST", "edge.id must be a string");
    }
    validateSafeId(edge.id, "INVALID_MANIFEST");
    if (edgeIds.has(edge.id)) {
      throw new ProtocolError("INVALID_MANIFEST", `duplicate edge id '${edge.id}'`);
    }
    edgeIds.add(edge.id);
    if (typeof edge.source !== "string" || !nodeIds.has(edge.source)) {
      throw new ProtocolError(
        "INVALID_MANIFEST",
        `edge '${edge.id}' references unknown source '${String(edge.source)}'`,
      );
    }
    if (typeof edge.target !== "string" || !nodeIds.has(edge.target)) {
      throw new ProtocolError(
        "INVALID_MANIFEST",
        `edge '${edge.id}' references unknown target '${String(edge.target)}'`,
      );
    }
    if (
      typeof edge.relation !== "string" ||
      edge.relation.length === 0 ||
      edge.relation.length > 256
    ) {
      throw new ProtocolError("INVALID_MANIFEST", "edge.relation must be 1..=256 characters");
    }
    if (edge.origin !== undefined) validateOrigin(edge.origin);
    if (edge.extensions !== undefined) validateExtensions(edge.extensions);
  }

  if (value.tombstones !== undefined) {
    if (!Array.isArray(value.tombstones)) {
      throw new ProtocolError("INVALID_MANIFEST", "tombstones must be an array");
    }
    for (const t of value.tombstones) {
      if (!isPlainObject(t) || typeof t.id !== "string") {
        throw new ProtocolError("INVALID_MANIFEST", "invalid tombstone entry");
      }
      validateSafeId(t.id, "INVALID_MANIFEST");
      if (t.kind !== "node" && t.kind !== "edge") {
        throw new ProtocolError("INVALID_MANIFEST", "tombstone.kind must be 'node' or 'edge'");
      }
      validateRfc3339(t.deletedAt);
      if (typeof t.actor !== "string" || t.actor.length === 0 || t.actor.length > 256) {
        throw new ProtocolError("INVALID_MANIFEST", "tombstone.actor must be 1..=256 chars");
      }
    }
  }

  if (value.detachedSources !== undefined) {
    if (!Array.isArray(value.detachedSources)) {
      throw new ProtocolError("INVALID_MANIFEST", "detachedSources must be an array");
    }
    for (const d of value.detachedSources) {
      if (!isPlainObject(d) || typeof d.id !== "string") {
        throw new ProtocolError("INVALID_MANIFEST", "invalid detachedSource entry");
      }
      validateSafeId(d.id, "INVALID_MANIFEST");
      if (typeof d.uri !== "string" || d.uri.length === 0 || d.uri.length > 2048) {
        throw new ProtocolError("INVALID_MANIFEST", "detachedSource.uri length out of bounds");
      }
      if (d.resolved !== false) {
        throw new ProtocolError(
          "INVALID_MANIFEST",
          "detached sources must remain inert (resolved: false)",
        );
      }
      if (d.mediaType !== undefined) validateMediaType(d.mediaType);
      if (d.digest !== undefined) validateSha256Digest(d.digest);
      if (d.size !== undefined) validateNonNegSafeInt(d.size, "detachedSource.size");
      if (d.capturedAt !== undefined) validateRfc3339(d.capturedAt);
    }
  }

  if (value.derivedRepresentations !== undefined) {
    if (!Array.isArray(value.derivedRepresentations)) {
      throw new ProtocolError("INVALID_MANIFEST", "derivedRepresentations must be an array");
    }
    for (const d of value.derivedRepresentations) {
      if (!isPlainObject(d) || typeof d.id !== "string") {
        throw new ProtocolError("INVALID_MANIFEST", "invalid derivedRepresentation entry");
      }
      validateSafeId(d.id, "INVALID_MANIFEST");
      if (typeof d.sourceRevision !== "string" || !LOWER_UUID_RE.test(d.sourceRevision)) {
        throw new ProtocolError("INVALID_MANIFEST", "invalid derivedRepresentation.sourceRevision");
      }
      if (!Array.isArray(d.inputNodeIds)) {
        throw new ProtocolError("INVALID_MANIFEST", "derivedRepresentation.inputNodeIds must be array");
      }
      for (const inp of d.inputNodeIds) {
        if (typeof inp !== "string") {
          throw new ProtocolError("INVALID_MANIFEST", "inputNodeIds must be strings");
        }
        validateSafeId(inp, "INVALID_MANIFEST");
      }
      if (typeof d.outputNodeId !== "string" || !nodeIds.has(d.outputNodeId)) {
        throw new ProtocolError("INVALID_MANIFEST", "derivedRepresentation references unknown outputNodeId");
      }
      if (
        typeof d.transform !== "string" ||
        d.transform.length === 0 ||
        d.transform.length > 256 ||
        typeof d.transformVersion !== "string" ||
        d.transformVersion.length === 0 ||
        d.transformVersion.length > 64
      ) {
        throw new ProtocolError("INVALID_MANIFEST", "invalid derivedRepresentation transform metadata");
      }
      if (d.stale !== undefined && typeof d.stale !== "boolean") {
        throw new ProtocolError("INVALID_MANIFEST", "derivedRepresentation.stale must be boolean");
      }
    }
  }

  if (value.extensions !== undefined) {
    validateExtensions(value.extensions);
  }
}

export function serializeManifest(manifest: Manifest): string {
  validateManifest(manifest);
  return JSON.stringify(manifest, null, 2);
}

export function computePayloadHashes(manifest: Manifest): PayloadDigestSummary[] {
  const sorted = [...manifest.nodes].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return sorted.map((node) => {
    if ("base64" in node.payload) {
      const bytes = decodeStrictBase64(node.payload.base64);
      return {
        nodeId: node.id,
        kind: "inline",
        digest: `sha256:${sha256Hex(bytes)}`,
        size: bytes.length,
      };
    }
    if ("objectId" in node.payload) {
      return {
        nodeId: node.id,
        kind: "objectRef",
        digest: node.payload.digest,
        size: node.payload.size,
      };
    }
    return {
      nodeId: node.id,
      kind: "externalRef",
      digest: node.payload.externalRef.digest ?? null,
      size: node.payload.externalRef.size ?? null,
    };
  });
}

function compareCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const ca = a.codePointAt(i)!;
    const cb = b.codePointAt(j)!;
    if (ca !== cb) return ca < cb ? -1 : 1;
    i += ca > 0xffff ? 2 : 1;
    j += cb > 0xffff ? 2 : 1;
  }
  return a.length - b.length;
}

function canonicalizeValue(val: unknown): unknown {
  if (Array.isArray(val)) {
    return val.map(canonicalizeValue);
  }
  if (isPlainObject(val)) {
    const out: Record<string, unknown> = Object.create(null);
    const keys = Object.keys(val).sort(compareCodePoints);
    for (const k of keys) {
      const v = val[k];
      if (v !== undefined) {
        Object.defineProperty(out, k, {
          value: canonicalizeValue(v),
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return out;
  }
  if (typeof val === "number" && Object.is(val, -0)) {
    return 0;
  }
  return val;
}

export function computeGraphIdentity(manifest: Manifest): string {
  validateManifest(manifest);
  const clone = structuredClone(manifest) as Record<string, unknown>;

  const parents = [...(manifest.parents ?? [])].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  clone.parents = parents;

  const normalizedNodes = manifest.nodes.map((node) => {
    const nCopy = structuredClone(node) as Record<string, unknown>;
    if ("base64" in node.payload) {
      const bytes = decodeStrictBase64(node.payload.base64);
      nCopy.payload = {
        inlineDigest: `sha256:${sha256Hex(bytes)}`,
        inlineSize: bytes.length,
      };
    }
    return nCopy;
  });
  normalizedNodes.sort((a, b) => {
    const ida = String(a.id);
    const idb = String(b.id);
    return ida < idb ? -1 : ida > idb ? 1 : 0;
  });
  clone.nodes = normalizedNodes;

  const normalizedEdges = manifest.edges
    .map((e) => structuredClone(e) as Record<string, unknown>)
    .sort((a, b) => {
      const ida = String(a.id);
      const idb = String(b.id);
      return ida < idb ? -1 : ida > idb ? 1 : 0;
    });
  clone.edges = normalizedEdges;

  const canonical = canonicalizeValue(clone);
  return sha256Hex(JSON.stringify(canonical));
}
