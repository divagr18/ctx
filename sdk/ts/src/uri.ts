import { ProtocolError } from "./errors.ts";

export const MAX_URI_LEN = 2048;
const MAX_TOKEN_BUDGET = 10_000_000;
const MAX_BYTE_BUDGET = 104_857_600;

const FORBIDDEN_SECURITY_PARAMS = new Set([
  "grant",
  "token",
  "auth",
  "policy",
  "mask",
  "unmask",
  "scope",
  "key",
  "secret",
  "role",
  "admin",
  "allow",
]);

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const NAMESPACE_RE = /^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ALIAS_LABEL_RE = /^[a-z][a-z0-9]{1,31}$/;
const SAFE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const LENS_RE = /^[a-z][a-z0-9._-]{0,63}$/;
const X_KEY_RE = /^x_[a-z0-9_-]{1,30}$/;
const X_VAL_RE = /^[A-Za-z0-9\-._~:%]{1,256}$/;
const FRAGMENT_RE = /^[A-Za-z0-9\-._~:@!$&=/,?%]*$/;

export interface CtxUri {
  namespace: string;
  targetKind: "alias" | "capsuleId";
  alias?: string;
  capsuleId?: string;
  nodeId: string | null;
  rev: string | null;
  lens: string | null;
  budget: number | null;
  byteBudget: number | null;
  extraHints: Record<string, string>;
  fragment: string | null;
}

function isUnreserved(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x2d ||
    code === 0x2e ||
    code === 0x5f ||
    code === 0x7e
  );
}

function validatePercentEncoding(raw: string): void {
  for (let i = 0; i < raw.length; i++) {
    if (raw.charCodeAt(i) === 0x25) {
      if (i + 2 >= raw.length) {
        throw new ProtocolError("URI_AMBIGUOUS_ENCODING", "truncated percent-encoding sequence");
      }
      const hexStr = raw.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hexStr)) {
        throw new ProtocolError("URI_AMBIGUOUS_ENCODING", "invalid hex in percent-encoding");
      }
      const decoded = Number.parseInt(hexStr, 16);
      if (
        decoded === 0x2f ||
        decoded === 0x5c ||
        decoded === 0x00 ||
        decoded === 0x2e ||
        isUnreserved(decoded)
      ) {
        throw new ProtocolError(
          "URI_AMBIGUOUS_ENCODING",
          `ambiguous or forbidden percent-encoding %${hexStr.toUpperCase()}`,
        );
      }
      i += 2;
    }
  }
}

export function validateSafeId(id: string, code: "URI_INVALID_PATH" | "INVALID_MANIFEST"): void {
  if (id === "." || id === ".." || !SAFE_ID_RE.test(id)) {
    throw new ProtocolError(code, `invalid identifier '${id}'`);
  }
}

function validateAlias(alias: string): void {
  const parts = alias.split(".");
  if (parts.length !== 3 || !parts.every((p) => ALIAS_LABEL_RE.test(p))) {
    throw new ProtocolError("URI_INVALID_AUTHORITY", `invalid three-label alias '${alias}'`);
  }
}

function validateNamespace(ns: string): void {
  if (!NAMESPACE_RE.test(ns) || ns.includes("--")) {
    throw new ProtocolError("URI_INVALID_AUTHORITY", `invalid namespace '${ns}'`);
  }
}

function parseCanonicalUuid(raw: string, code: "URI_INVALID_PATH" | "URI_INVALID_SYNTAX"): string {
  if (!UUID_RE.test(raw)) {
    throw new ProtocolError(code, `invalid UUID '${raw}'`);
  }
  return raw.toLowerCase();
}

function parsePositiveInt(raw: string, max: number, name: string): number {
  if (!/^[0-9]+$/.test(raw)) {
    throw new ProtocolError("URI_INVALID_SYNTAX", `${name} must be a positive base-10 integer`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > max) {
    throw new ProtocolError("URI_INVALID_SYNTAX", `${name} must be in 1..=${max}`);
  }
  return n;
}

export function parseCtxUri(raw: string): CtxUri {
  if (Buffer.byteLength(raw, "utf8") > MAX_URI_LEN) {
    throw new ProtocolError("LIMIT_EXCEEDED", "URI exceeds maximum length of 2048 bytes");
  }

  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      throw new ProtocolError("URI_INVALID_PATH", "URI contains ASCII control characters");
    }
  }

  validatePercentEncoding(raw);

  const schemeSep = raw.indexOf("://");
  if (schemeSep < 0) {
    throw new ProtocolError("URI_INVALID_SYNTAX", "URI must start with ctx://");
  }

  const scheme = raw.slice(0, schemeSep);
  if (scheme.toLowerCase() !== "ctx") {
    throw new ProtocolError("URI_INVALID_SYNTAX", `unsupported URI scheme '${scheme}'`);
  }

  let remainder = raw.slice(schemeSep + 3);
  let fragment: string | null = null;
  const hashIdx = remainder.indexOf("#");
  if (hashIdx >= 0) {
    fragment = remainder.slice(hashIdx + 1);
    if (Buffer.byteLength(fragment, "utf8") > 256) {
      throw new ProtocolError("LIMIT_EXCEEDED", "fragment exceeds 256 bytes");
    }
    if (!FRAGMENT_RE.test(fragment)) {
      throw new ProtocolError("URI_INVALID_SYNTAX", "invalid fragment");
    }
    remainder = remainder.slice(0, hashIdx);
  }

  let queryStr: string | null = null;
  const qIdx = remainder.indexOf("?");
  if (qIdx >= 0) {
    queryStr = remainder.slice(qIdx + 1);
    remainder = remainder.slice(0, qIdx);
  }

  if (remainder.includes("\\")) {
    throw new ProtocolError("URI_INVALID_PATH", "backslashes are forbidden in ctx URIs");
  }

  const slashIdx = remainder.indexOf("/");
  const authorityRaw = slashIdx >= 0 ? remainder.slice(0, slashIdx) : remainder;
  const pathRaw = slashIdx >= 0 ? remainder.slice(slashIdx) : "";

  if (authorityRaw.length === 0) {
    throw new ProtocolError("URI_INVALID_AUTHORITY", "URI authority must not be empty");
  }
  if (authorityRaw.includes("@")) {
    throw new ProtocolError(
      "URI_FORBIDDEN_COMPONENT",
      "userinfo or '@rev' authority syntax is forbidden; use ?rev=<uuid>",
    );
  }
  if (authorityRaw.includes(":")) {
    throw new ProtocolError("URI_FORBIDDEN_COMPONENT", "ports are forbidden in ctx URI authority");
  }

  // Parse path segments safely.
  const segments: string[] = [];
  if (pathRaw.length > 0) {
    if (pathRaw === "/" || pathRaw.endsWith("/")) {
      throw new ProtocolError("URI_INVALID_PATH", "trailing slash is forbidden in ctx URIs");
    }
    for (const seg of pathRaw.slice(1).split("/")) {
      if (seg.length === 0) {
        throw new ProtocolError("URI_INVALID_PATH", "empty path segment '//' is forbidden");
      }
      if (seg === "." || seg === "..") {
        throw new ProtocolError("URI_PATH_TRAVERSAL", "dot-segment path traversal is forbidden");
      }
      segments.push(seg);
    }
  }

  const authority = authorityRaw.toLowerCase();
  const labels = authority.split(".");

  let namespace: string;
  let targetKind: "alias" | "capsuleId";
  let alias: string | undefined;
  let capsuleId: string | undefined;
  let nodeId: string | null = null;

  if (labels.length === 3) {
    validateAlias(authority);
    if (segments.length === 0) {
      nodeId = null;
    } else if (segments.length === 2 && segments[0] === "nodes") {
      validateSafeId(segments[1], "URI_INVALID_PATH");
      nodeId = segments[1];
    } else {
      throw new ProtocolError(
        "URI_INVALID_PATH",
        "three-label alias authority allows only empty path or /nodes/<node-id>",
      );
    }
    namespace = "local";
    targetKind = "alias";
    alias = authority;
  } else if (labels.length === 1) {
    validateNamespace(authority);
    namespace = authority;
    if (segments.length === 2 && segments[0] === "id") {
      targetKind = "capsuleId";
      capsuleId = parseCanonicalUuid(segments[1], "URI_INVALID_PATH");
    } else if (segments.length === 4 && segments[0] === "id" && segments[2] === "nodes") {
      targetKind = "capsuleId";
      capsuleId = parseCanonicalUuid(segments[1], "URI_INVALID_PATH");
      validateSafeId(segments[3], "URI_INVALID_PATH");
      nodeId = segments[3];
    } else if (segments.length === 1) {
      targetKind = "alias";
      alias = segments[0].toLowerCase();
      validateAlias(alias);
    } else if (segments.length === 3 && segments[1] === "nodes") {
      targetKind = "alias";
      alias = segments[0].toLowerCase();
      validateAlias(alias);
      validateSafeId(segments[2], "URI_INVALID_PATH");
      nodeId = segments[2];
    } else {
      throw new ProtocolError(
        "URI_INVALID_PATH",
        "namespace URI requires /<alias>[/nodes/<id>] or /id/<uuid>[/nodes/<id>]",
      );
    }
  } else {
    throw new ProtocolError(
      "URI_INVALID_AUTHORITY",
      "authority must be a single-label namespace or three-label alias",
    );
  }

  let rev: string | null = null;
  let lens: string | null = null;
  let budget: number | null = null;
  let byteBudget: number | null = null;
  const extraHints: Record<string, string> = {};
  const seenKeys = new Set<string>();

  if (queryStr !== null) {
    if (queryStr.length === 0) {
      throw new ProtocolError("URI_INVALID_SYNTAX", "empty query string '?' is not allowed");
    }
    for (const pair of queryStr.split("&")) {
      if (pair.length === 0) {
        throw new ProtocolError("URI_INVALID_SYNTAX", "empty query parameter segment");
      }
      const eq = pair.indexOf("=");
      if (eq <= 0 || eq === pair.length - 1) {
        throw new ProtocolError("URI_INVALID_SYNTAX", "query parameter must be non-empty key=value");
      }
      const key = pair.slice(0, eq).toLowerCase();
      const val = pair.slice(eq + 1);
      if (seenKeys.has(key)) {
        throw new ProtocolError("URI_DUPLICATE_PARAM", `duplicate query parameter '${key}'`);
      }
      seenKeys.add(key);

      if (key.startsWith("sec_") || key.startsWith("req_") || FORBIDDEN_SECURITY_PARAMS.has(key)) {
        throw new ProtocolError(
          "URI_FORBIDDEN_SECURITY_PARAM",
          `security-critical query parameter '${key}' is forbidden`,
        );
      }

      if (key === "rev") {
        rev = parseCanonicalUuid(val, "URI_INVALID_SYNTAX");
      } else if (key === "lens") {
        if (!LENS_RE.test(val)) {
          throw new ProtocolError("URI_INVALID_SYNTAX", "invalid lens identifier");
        }
        lens = val;
      } else if (key === "budget") {
        budget = parsePositiveInt(val, MAX_TOKEN_BUDGET, "budget");
      } else if (key === "byte_budget") {
        byteBudget = parsePositiveInt(val, MAX_BYTE_BUDGET, "byte_budget");
      } else if (key.startsWith("x_")) {
        if (Buffer.byteLength(val, "utf8") > 256) {
          throw new ProtocolError("LIMIT_EXCEEDED", `x_ parameter '${key}' exceeds 256 bytes`);
        }
        if (!X_KEY_RE.test(key) || !X_VAL_RE.test(val)) {
          throw new ProtocolError("URI_INVALID_SYNTAX", `invalid x_ parameter '${key}'`);
        }
        extraHints[key] = val;
      } else {
        throw new ProtocolError("URI_UNKNOWN_PARAM", `unknown query parameter '${key}'`);
      }
    }
  }

  return {
    namespace,
    targetKind,
    ...(alias !== undefined ? { alias } : {}),
    ...(capsuleId !== undefined ? { capsuleId } : {}),
    nodeId,
    rev,
    lens,
    budget,
    byteBudget,
    extraHints,
    fragment,
  };
}

export function toCanonicalUri(uri: CtxUri): string {
  let out = "ctx://";
  if (uri.targetKind === "alias") {
    if (uri.namespace === "local" && uri.rev === null && uri.nodeId === null) {
      out += uri.alias;
    } else {
      out += `${uri.namespace}/${uri.alias}`;
      if (uri.nodeId !== null) {
        out += `/nodes/${uri.nodeId}`;
      }
    }
  } else {
    out += `${uri.namespace}/id/${uri.capsuleId}`;
    if (uri.nodeId !== null) {
      out += `/nodes/${uri.nodeId}`;
    }
  }

  const params: Array<[string, string]> = [];
  if (uri.budget !== null) params.push(["budget", String(uri.budget)]);
  if (uri.byteBudget !== null) params.push(["byte_budget", String(uri.byteBudget)]);
  if (uri.lens !== null) params.push(["lens", uri.lens]);
  if (uri.rev !== null) params.push(["rev", uri.rev]);
  for (const [k, v] of Object.entries(uri.extraHints)) {
    params.push([k, v]);
  }
  params.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));

  if (params.length > 0) {
    out += "?" + params.map(([k, v]) => `${k}=${v}`).join("&");
  }
  if (uri.fragment !== null) {
    out += `#${uri.fragment}`;
  }
  return out;
}

export function resolutionIdentity(uri: CtxUri): string {
  return toCanonicalUri({
    ...uri,
    lens: null,
    budget: null,
    byteBudget: null,
    extraHints: {},
    fragment: null,
  });
}

export function toCopyableFallback(uri: CtxUri): string {
  return `CTX[${toCanonicalUri(uri)}]`;
}

export function parseCtxUriWithFallback(input: string): CtxUri {
  const trimmed = input.trim();
  if (trimmed.startsWith("CTX[") && trimmed.endsWith("]")) {
    return parseCtxUri(trimmed.slice(4, -1));
  }
  return parseCtxUri(trimmed);
}
