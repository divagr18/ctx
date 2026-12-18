/**
 * Phase 10.3: Zero-dependency browser & Node.js WebCrypto pickup link receiver.
 *
 * Security boundaries:
 * - Extracts the 256-bit AES-256-GCM key strictly from the URL fragment (`#k=...&t=...`).
 * - Never sends `#k` over the network.
 * - Preview (`stat`) is non-consuming; explicit user action triggers download.
 * - Trust boundary: a compromised web origin serving this script could access fragment keys;
 *   prefer CLI `ctx receive` for highest assurance.
 */

function b64UrlToBytes(input) {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(padded, 'base64'));
  }
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64StdToBytes(input) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(input, 'base64'));
  }
  const bin = atob(input);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function parsePickupLink(uri) {
  const trimmed = String(uri || '').trim();
  if (!trimmed.startsWith('ctxlink://v1/')) {
    throw new Error('Expected ctxlink://v1/<id>#k=...&t=...');
  }
  const rest = trimmed.slice('ctxlink://v1/'.length);
  const hashIdx = rest.indexOf('#');
  if (hashIdx < 1) {
    throw new Error('Pickup link is missing fragment capability');
  }
  const pickupId = rest.slice(0, hashIdx);
  const params = new URLSearchParams(rest.slice(hashIdx + 1));
  const k = params.get('k');
  const t = params.get('t');
  if (!k || !t) {
    throw new Error('Pickup link fragment must include k and t');
  }
  const contentKey = b64UrlToBytes(k);
  if (contentKey.length !== 32) {
    throw new Error('Content key must be 32 bytes');
  }
  const downloadToken = new TextDecoder().decode(b64UrlToBytes(t));
  return { pickupId, contentKey, downloadToken };
}

function buildNonce(seq, isLast) {
  const nonce = new Uint8Array(12);
  nonce.set(new TextEncoder().encode('ctxlnk1'), 0);
  nonce[7] = isLast ? 1 : 0;
  const view = new DataView(nonce.buffer);
  view.setUint32(8, seq >>> 0, false);
  return nonce;
}

function buildAad(pickupId, seq, isLast) {
  return new TextEncoder().encode(`ctx:pickup:v1:${pickupId}:${seq}:${isLast ? 1 : 0}`);
}

export async function decryptPickupPiece(contentKey, pickupId, seq, isLast, ciphertextB64) {
  const key = await crypto.subtle.importKey('raw', contentKey, { name: 'AES-GCM' }, false, ['decrypt']);
  const iv = buildNonce(seq, isLast);
  const additionalData = buildAad(pickupId, seq, isLast);
  const ciphertext = b64StdToBytes(ciphertextB64);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData }, key, ciphertext);
  return new Uint8Array(plain);
}

export async function decryptPickupHeader(contentKey, pickupId, headerCiphertextB64) {
  const plain = await decryptPickupPiece(contentKey, pickupId, 0xffffffff, true, headerCiphertextB64);
  return JSON.parse(new TextDecoder().decode(plain));
}
