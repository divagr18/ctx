import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  parsePickupLink,
  decryptPickupHeader,
  decryptPickupPiece,
} from "./pickup-receiver.mjs";

test("pickup-receiver parses ctxlink://v1 fragment keys and decrypts chunked AES-256-GCM", async () => {
  const keyBytes = webcrypto.getRandomValues(new Uint8Array(32));
  const pickupId = "test_pickup_id_1234";
  const downloadToken = "tok_secret_value_abc";
  const b64u = (buf) =>
    Buffer.from(buf).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  const uri = `ctxlink://v1/${pickupId}#k=${b64u(keyBytes)}&t=${b64u(Buffer.from(downloadToken, "utf8"))}`;
  const parsed = parsePickupLink(uri);
  assert.equal(parsed.pickupId, pickupId);
  assert.equal(parsed.downloadToken, downloadToken);
  assert.equal(parsed.contentKey.length, 32);

  const key = await webcrypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const encryptPiece = async (seq, isLast, plainBytes) => {
    const iv = new Uint8Array(12);
    iv.set(new TextEncoder().encode("ctxlnk1"), 0);
    iv[7] = isLast ? 1 : 0;
    new DataView(iv.buffer).setUint32(8, seq >>> 0, false);
    const aad = new TextEncoder().encode(`ctx:pickup:v1:${pickupId}:${seq}:${isLast ? 1 : 0}`);
    const ct = await webcrypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plainBytes);
    return Buffer.from(ct).toString("base64");
  };

  const hdrObj = { transferId: "tx-1", itemCount: 2, packedBytes: 42 };
  const hdrCt = await encryptPiece(0xffffffff, true, new TextEncoder().encode(JSON.stringify(hdrObj)));
  const decodedHdr = await decryptPickupHeader(parsed.contentKey, pickupId, hdrCt);
  assert.deepEqual(decodedHdr, hdrObj);

  const chunkCt = await encryptPiece(0, true, new TextEncoder().encode("hello offline pickup"));
  const plainChunk = await decryptPickupPiece(parsed.contentKey, pickupId, 0, true, chunkCt);
  assert.equal(new TextDecoder().decode(plainChunk), "hello offline pickup");
});
