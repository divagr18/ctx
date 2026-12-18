#!/usr/bin/env node
/**
 * Standalone, zero-dependency .ctxpack reader for users leaving the ecosystem (Phase 17).
 * Uses ONLY Node.js standard library modules (node:fs, node:zlib, node:crypto).
 * Parses ZIP local/central directory entries, validates paths & SHA-256 digests, and prints JSON.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { inflateRawSync } from "node:zlib";

const MAX_ENTRY_BYTES = 128 * 1024 * 1024;
const MAX_TOTAL_BYTES = 256 * 1024 * 1024;
const MAX_ENTRIES = 10_000;
const SAFE_OBJECT_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const WINDOWS_RESERVED_NAMES = new Set([
  "CON", "PRN", "AUX", "NUL",
  "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
  "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
]);

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function isSafeArchiveEntryName(name) {
  if (name === "manifest.json") {
    return true;
  }
  if (!name.startsWith("objects/")) {
    return false;
  }
  const objId = name.slice("objects/".length);
  if (!SAFE_OBJECT_ID_RE.test(objId) || objId === "." || objId === "..") {
    return false;
  }
  const stem = objId.split(".")[0].trimEnd().toUpperCase();
  return !WINDOWS_RESERVED_NAMES.has(stem);
}

export function readCtxPackStandalone(bundlePath) {
  const buf = readFileSync(bundlePath);
  if (buf.length < 22) {
    throw new Error("Not a valid ZIP/.ctxpack archive (file too short)");
  }

  // Locate End of Central Directory (EOCD) signature 0x06054b50 with exact comment-length match
  let eocdOffset = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      const commentLen = buf.readUInt16LE(i + 20);
      if (i + 22 + commentLen === buf.length) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset < 0) {
    throw new Error("Not a valid ZIP/.ctxpack archive (missing EOCD)");
  }

  const totalEntries = buf.readUInt16LE(eocdOffset + 10);
  const cdSize = buf.readUInt32LE(eocdOffset + 12);
  const cdOffset = buf.readUInt32LE(eocdOffset + 16);
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new Error("ZIP64 archives are not supported by standalone reader");
  }
  if (totalEntries > MAX_ENTRIES) {
    throw new Error(`Archive entry count ${totalEntries} exceeds limit ${MAX_ENTRIES}`);
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw new Error("Corrupt ZIP central directory bounds");
  }

  const files = new Map();
  let pos = cdOffset;
  let totalUncompressed = 0;
  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > cdOffset + cdSize || buf.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error("Corrupt ZIP central directory header");
    }
    const gpFlags = buf.readUInt16LE(pos + 8);
    if ((gpFlags & 0x1) !== 0) {
      throw new Error("Encrypted ZIP entries are not permitted in .ctxpack");
    }
    const method = buf.readUInt16LE(pos + 10);
    const expectedCrc = buf.readUInt32LE(pos + 16);
    const compSize = buf.readUInt32LE(pos + 20);
    const uncompSize = buf.readUInt32LE(pos + 24);
    const nameLen = buf.readUInt16LE(pos + 28);
    const extraLen = buf.readUInt16LE(pos + 30);
    const commentLen = buf.readUInt16LE(pos + 32);
    const extAttrs = buf.readUInt32LE(pos + 38);
    const localHeaderOffset = buf.readUInt32LE(pos + 42);
    if (((extAttrs >>> 16) & 0o170000) === 0o120000) {
      throw new Error("Symbolic link entries are forbidden in .ctxpack");
    }
    if (compSize === 0xffffffff || uncompSize === 0xffffffff || localHeaderOffset === 0xffffffff) {
      throw new Error("ZIP64 entry fields are not supported");
    }
    const entryEnd = pos + 46 + nameLen + extraLen + commentLen;
    if (entryEnd > cdOffset + cdSize) {
      throw new Error("Corrupt ZIP central directory entry bounds");
    }
    const name = buf.subarray(pos + 46, pos + 46 + nameLen).toString("utf8");
    pos = entryEnd;

    if (!isSafeArchiveEntryName(name)) {
      throw new Error(`Unsafe or disallowed archive entry path: ${name}`);
    }
    if (files.has(name)) {
      throw new Error(`Duplicate archive entry: ${name}`);
    }
    if (uncompSize > MAX_ENTRY_BYTES) {
      throw new Error(`Archive entry '${name}' exceeds per-entry size limit`);
    }
    const remainingBudget = MAX_TOTAL_BYTES - totalUncompressed;
    if (uncompSize > remainingBudget) {
      throw new Error("Archive total uncompressed size exceeds budget");
    }

    if (localHeaderOffset + 30 > buf.length || buf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error("Corrupt ZIP local file header");
    }
    const lhFlags = buf.readUInt16LE(localHeaderOffset + 6);
    if ((lhFlags & 0x1) !== 0) {
      throw new Error("Encrypted ZIP local entry is not permitted");
    }
    const lhNameLen = buf.readUInt16LE(localHeaderOffset + 26);
    const lhExtraLen = buf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + lhNameLen + lhExtraLen;
    if (dataStart + compSize > buf.length) {
      throw new Error("Corrupt ZIP entry data bounds");
    }
    const rawData = buf.subarray(dataStart, dataStart + compSize);

    let data;
    if (method === 0) {
      if (compSize !== uncompSize) {
        throw new Error(`Stored ZIP entry '${name}' size mismatch`);
      }
      data = Buffer.from(rawData);
    } else if (method === 8) {
      data = inflateRawSync(rawData, {
        maxOutputLength: Math.max(1, Math.min(MAX_ENTRY_BYTES, remainingBudget)),
      });
    } else {
      throw new Error(`Unsupported ZIP compression method ${method}`);
    }

    if (data.length !== uncompSize) {
      throw new Error(`Uncompressed size mismatch for '${name}'`);
    }
    if (crc32(data) !== expectedCrc) {
      throw new Error(`CRC-32 mismatch for '${name}'`);
    }
    totalUncompressed += data.length;
    if (totalUncompressed > MAX_TOTAL_BYTES) {
      throw new Error("Archive total uncompressed size exceeds budget");
    }
    if (totalUncompressed > 1024 * 1024 && totalUncompressed / Math.max(1, buf.length) > 100) {
      throw new Error("Archive compression ratio exceeds zip-bomb safety threshold");
    }
    files.set(name, data);
  }

  const manifestBuf = files.get("manifest.json");
  if (!manifestBuf) {
    throw new Error("Missing root manifest.json in .ctxpack");
  }
  const manifest = JSON.parse(manifestBuf.toString("utf8"));
  if (!manifest || typeof manifest !== "object" || !Array.isArray(manifest.nodes)) {
    throw new Error("Invalid manifest.json structure in .ctxpack");
  }

  // Verify every ObjectRef digest and reject unreferenced files
  const verifiedObjects = Object.create(null);
  const referencedEntries = new Set(["manifest.json"]);
  for (const node of manifest.nodes) {
    if (
      node &&
      typeof node === "object" &&
      node.payload &&
      typeof node.payload === "object" &&
      "objectId" in node.payload
    ) {
      const objId = node.payload.objectId;
      if (typeof objId !== "string" || !isSafeArchiveEntryName(`objects/${objId}`)) {
        throw new Error(`Invalid objectId in manifest: ${String(objId)}`);
      }
      const entryKey = `objects/${objId}`;
      const objBuf = files.get(entryKey);
      if (!objBuf) {
        throw new Error(`Missing bundled object ${entryKey}`);
      }
      const digest = `sha256:${createHash("sha256").update(objBuf).digest("hex")}`;
      if (digest !== node.payload.digest || objBuf.length !== node.payload.size) {
        throw new Error(`Integrity mismatch for object ${objId}`);
      }
      referencedEntries.add(entryKey);
      Object.defineProperty(verifiedObjects, objId, {
        value: { size: objBuf.length, digest },
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }

  for (const entryName of files.keys()) {
    if (!referencedEntries.has(entryName)) {
      throw new Error(`Unreferenced object in archive: ${entryName}`);
    }
  }

  return { manifest, verifiedObjects };
}

if (process.argv[1] && process.argv[1].endsWith("read-ctxpack.mjs") && process.argv[2]) {
  const result = readCtxPackStandalone(process.argv[2]);
  console.log(JSON.stringify(result, null, 2));
}
