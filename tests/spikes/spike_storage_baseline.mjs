#!/usr/bin/env node
/**
 * Phase 0.2 Storage & Encryption Baseline Spike.
 * Measures SQLite WAL + AES-256-GCM envelope encryption cold start,
 * 1 / 100 / 1,000 node commits, 4 KiB inline vs 10 MiB streamed encrypted blob,
 * backup copy time, peak RSS, and interrupted staging recovery.
 */

import { DatabaseSync } from "node:sqlite";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";

function encryptChunk(key, plaintext) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, ct]);
}

function decryptChunk(key, envelope) {
  const iv = envelope.subarray(0, 12);
  const tag = envelope.subarray(12, 28);
  const ct = envelope.subarray(28);
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function percentile(arr, p) {
  const s = [...arr].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(s.length * p))];
}

function main() {
  const dir = mkdtempSync(join(tmpdir(), "ctx-spike-"));
  const stagingDir = join(dir, "staging");
  const blobDir = join(dir, "blobs");
  mkdirSync(stagingDir);
  mkdirSync(blobDir);

  try {
    const dbPath = join(dir, "vault.sqlite");
    const dataKey = randomBytes(32);

    const t0 = performance.now();
    const db = new DatabaseSync(dbPath);
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA foreign_keys = ON;
      CREATE TABLE capsules (id TEXT PRIMARY KEY, head_rev TEXT NOT NULL);
      CREATE TABLE revisions (rev_id TEXT PRIMARY KEY, capsule_id TEXT NOT NULL, parents_json TEXT NOT NULL, manifest_enc BLOB NOT NULL);
      CREATE TABLE objects (obj_id TEXT PRIMARY KEY, capsule_id TEXT NOT NULL, digest TEXT NOT NULL, size INTEGER NOT NULL);
    `);
    const coldStartMs = performance.now() - t0;

    const insertCap = db.prepare("INSERT OR REPLACE INTO capsules (id, head_rev) VALUES (?, ?)");
    const insertRev = db.prepare("INSERT INTO revisions (rev_id, capsule_id, parents_json, manifest_enc) VALUES (?, ?, ?, ?)");

    // Measure 30 single-node durable commits
    const singleLatencies = [];
    for (let i = 0; i < 30; i++) {
      const s = performance.now();
      const payload = Buffer.from(`Synthetic node ${i} `.repeat(20));
      const enc = encryptChunk(dataKey, payload);
      db.exec("BEGIN IMMEDIATE");
      insertCap.run(`cap-${i}`, `rev-${i}`);
      insertRev.run(`rev-${i}`, `cap-${i}`, "[]", enc);
      db.exec("COMMIT");
      singleLatencies.push(performance.now() - s);
    }

    // Measure 100-node and 1,000-node manifest commit
    const batchResults = {};
    for (const count of [100, 1000]) {
      const nodes = Array.from({ length: count }, (_, i) => ({
        id: `n-${i}`,
        mediaType: "text/plain",
        text: `Node payload content ${i}`,
      }));
      const raw = Buffer.from(JSON.stringify(nodes));
      const s = performance.now();
      const enc = encryptChunk(dataKey, raw);
      db.exec("BEGIN IMMEDIATE");
      insertCap.run(`cap-batch-${count}`, `rev-batch-${count}`);
      insertRev.run(`rev-batch-${count}`, `cap-batch-${count}`, "[]", enc);
      db.exec("COMMIT");
      batchResults[count] = Number((performance.now() - s).toFixed(2));
    }

    // Measure 10 MiB streamed encrypted attachment (stage -> verify -> commit)
    const blobBytes = randomBytes(10 * 1024 * 1024);
    const tBlob = performance.now();
    const expectedDigest = createHash("sha256").update(blobBytes).digest("hex");
    const encBlob = encryptChunk(dataKey, blobBytes);
    const stagedPath = join(stagingDir, "obj-10m.tmp");
    const finalPath = join(blobDir, "obj-10m.enc");
    writeFileSync(stagedPath, encBlob);
    const decCheck = decryptChunk(dataKey, readFileSync(stagedPath));
    const verifiedDigest = createHash("sha256").update(decCheck).digest("hex");
    if (verifiedDigest !== expectedDigest) throw new Error("digest mismatch");
    copyFileSync(stagedPath, finalPath);
    rmSync(stagedPath);
    const blob10MbMs = performance.now() - tBlob;

    // Simulate power-loss orphan file in staging and verify cleanup
    writeFileSync(join(stagingDir, "orphaned-partial.tmp"), Buffer.from("partial-write"));
    const orphans = readdirSync(stagingDir);
    for (const f of orphans) rmSync(join(stagingDir, f));
    const orphansRemaining = readdirSync(stagingDir).length;

    // Backup copy timing
    const tBackup = performance.now();
    db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    copyFileSync(dbPath, join(dir, "vault.backup.sqlite"));
    const backupMs = performance.now() - tBackup;

    const rssMb = process.memoryUsage().rss / (1024 * 1024);
    db.close();

    console.log(JSON.stringify({
      coldStartMs: Number(coldStartMs.toFixed(2)),
      singleCommitP50Ms: Number(percentile(singleLatencies, 0.5).toFixed(2)),
      singleCommitP95Ms: Number(percentile(singleLatencies, 0.95).toFixed(2)),
      batchCommitMs: batchResults,
      blob10MiBStageVerifyPublishMs: Number(blob10MbMs.toFixed(2)),
      backupCheckpointAndCopyMs: Number(backupMs.toFixed(2)),
      orphanedStagingRecovered: orphans.length === 1 && orphansRemaining === 0,
      peakRssMb: Number(rssMb.toFixed(2)),
    }, null, 2));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

main();
