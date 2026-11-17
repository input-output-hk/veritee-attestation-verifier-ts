// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { concatBytes } from './transcript.js';

/**
 * HPKE (RFC 9180) — sender side + secret export only, for the suite
 * `DHKEM(X25519, HKDF-SHA256)` / `HKDF-SHA256` / `AES-256-GCM` (mode Base).
 *
 * Client-side mirror of `akx::session`'s HPKE use (veritee-vm PR #16), spelled
 * out over WebCrypto primitives — exactly like the Python reference
 * (`deployment/veritee/attested_channel.py`) — so the same code runs in Node
 * (≥20) and Chromium (Secure Curves in WebCrypto). Only the pieces the client
 * needs exist: encapsulate to the enclave's session key and export the two
 * directional record keys.
 */

const KEM_ID = 0x0020; // DHKEM(X25519, HKDF-SHA256)
const KDF_ID = 0x0001; // HKDF-SHA256
const AEAD_ID = 0x0002; // AES-256-GCM
const N_SECRET = 32;
const N_H = 32;

const ascii = (s: string) => new TextEncoder().encode(s);

function u16be(value: number): Uint8Array {
  return new Uint8Array([(value >> 8) & 0xff, value & 0xff]);
}

/** `"HPKE" ‖ kem_id ‖ kdf_id ‖ aead_id` — the full-suite domain separator. */
export const HPKE_SUITE_ID: Uint8Array = concatBytes(
  ascii('HPKE'),
  u16be(KEM_ID),
  u16be(KDF_ID),
  u16be(AEAD_ID),
);

/** `"KEM" ‖ kem_id` — the KEM-level domain separator. */
export const KEM_SUITE_ID: Uint8Array = concatBytes(ascii('KEM'), u16be(KEM_ID));

/** Exporter context for the client→server record key (`akx::session`). */
export const EXPORT_C2S: Uint8Array = ascii('temenos-akx-v1 c2s');
/** Exporter context for the server→client record key (`akx::session`). */
export const EXPORT_S2C: Uint8Array = ascii('temenos-akx-v1 s2c');

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  // HMAC zero-pads keys shorter than the block size, so an empty key (used by
  // HPKE's labeled extract with an empty salt) is equivalent to 32 zero bytes —
  // which WebCrypto, unlike an empty key, accepts.
  const keyBytes = key.length === 0 ? new Uint8Array(32) : key;
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    keyBytes.slice().buffer,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, data.slice().buffer);
  return new Uint8Array(mac);
}

function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array> {
  return hmacSha256(salt, ikm);
}

async function hkdfExpand(prk: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  const blocks: Uint8Array[] = [];
  let block: Uint8Array = new Uint8Array(0);
  let counter = 1;
  let total = 0;
  while (total < length) {
    block = await hmacSha256(prk, concatBytes(block, info, new Uint8Array([counter])));
    blocks.push(block);
    total += block.length;
    counter += 1;
  }
  return concatBytes(...blocks).subarray(0, length);
}

/** RFC 9180 §4 `LabeledExtract`. */
export function labeledExtract(
  salt: Uint8Array,
  suiteId: Uint8Array,
  label: string,
  ikm: Uint8Array,
): Promise<Uint8Array> {
  return hkdfExtract(salt, concatBytes(ascii('HPKE-v1'), suiteId, ascii(label), ikm));
}

/** RFC 9180 §4 `LabeledExpand`. */
export function labeledExpand(
  prk: Uint8Array,
  suiteId: Uint8Array,
  label: string,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  return hkdfExpand(prk, concatBytes(u16be(length), ascii('HPKE-v1'), suiteId, ascii(label), info), length);
}

/** Generates a fresh ephemeral X25519 key pair for encapsulation. */
export function generateX25519KeyPair(): Promise<CryptoKeyPair> {
  return globalThis.crypto.subtle.generateKey({ name: 'X25519' }, true, [
    'deriveBits',
  ]) as Promise<CryptoKeyPair>;
}

/**
 * Imports a raw 32-byte X25519 private/public key pair as a CryptoKeyPair.
 * Test-only escape hatch for known-answer vectors; production callers let
 * {@link setupBaseS} generate a fresh ephemeral (forward secrecy).
 */
export async function importX25519KeyPair(
  privateKey: Uint8Array,
  publicKey: Uint8Array,
): Promise<CryptoKeyPair> {
  const b64url = (b: Uint8Array) =>
    btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const jwk: JsonWebKey = {
    kty: 'OKP',
    crv: 'X25519',
    d: b64url(privateKey),
    x: b64url(publicKey),
  };
  const priv = await globalThis.crypto.subtle.importKey('jwk', jwk, { name: 'X25519' }, true, [
    'deriveBits',
  ]);
  const { d: _d, ...publicJwk } = jwk;
  const pub = await globalThis.crypto.subtle.importKey('jwk', publicJwk, { name: 'X25519' }, true, []);
  return { privateKey: priv, publicKey: pub };
}

/** RFC 9180 §4.1 DHKEM `Encap` for X25519. Returns the shared secret and `enc`. */
async function dhkemEncap(
  recipientPublic: Uint8Array,
  ephemeral: CryptoKeyPair,
): Promise<{ sharedSecret: Uint8Array; enc: Uint8Array }> {
  const enc = new Uint8Array(
    await globalThis.crypto.subtle.exportKey('raw', ephemeral.publicKey),
  );
  const pkR = await globalThis.crypto.subtle.importKey(
    'raw',
    recipientPublic.slice().buffer,
    { name: 'X25519' },
    false,
    [],
  );
  // WebCrypto rejects an all-zero X25519 output (small-order peer key) with an
  // OperationError — the fail-closed behaviour HPKE wants.
  const dh = new Uint8Array(
    await globalThis.crypto.subtle.deriveBits({ name: 'X25519', public: pkR }, ephemeral.privateKey, 256),
  );
  const kemContext = concatBytes(enc, recipientPublic);
  const eaePrk = await labeledExtract(new Uint8Array(0), KEM_SUITE_ID, 'eae_prk', dh);
  const sharedSecret = await labeledExpand(eaePrk, KEM_SUITE_ID, 'shared_secret', kemContext, N_SECRET);
  return { sharedSecret, enc };
}

/** Result of {@link setupBaseS}: the encapsulated key and the exporter secret. */
export interface HpkeSenderContext {
  /** Encapsulated ephemeral public key — sent to the enclave (`/session/complete`). */
  enc: Uint8Array;
  /** Exporter secret; feed to {@link hpkeExport} to derive record keys. */
  exporterSecret: Uint8Array;
}

/**
 * RFC 9180 `SetupBaseS`, reduced to what the AKX client needs (secret export
 * only — no HPKE seal/open; the record layer derives its own AEAD keys).
 *
 * @param recipientPublic the enclave's fresh session X25519 public key.
 * @param info the handshake transcript hash.
 * @param ephemeral injectable for known-answer testing; omit in production so
 *   a fresh ephemeral key is generated (forward secrecy).
 */
export async function setupBaseS(
  recipientPublic: Uint8Array,
  info: Uint8Array,
  ephemeral?: CryptoKeyPair,
): Promise<HpkeSenderContext> {
  const { sharedSecret, enc } = await dhkemEncap(
    recipientPublic,
    ephemeral ?? (await generateX25519KeyPair()),
  );
  // Key schedule, mode_base = 0x00, empty psk / psk_id.
  const empty = new Uint8Array(0);
  const pskIdHash = await labeledExtract(empty, HPKE_SUITE_ID, 'psk_id_hash', empty);
  const infoHash = await labeledExtract(empty, HPKE_SUITE_ID, 'info_hash', info);
  const ksContext = concatBytes(new Uint8Array([0x00]), pskIdHash, infoHash);
  const secret = await labeledExtract(sharedSecret, HPKE_SUITE_ID, 'secret', empty);
  const exporterSecret = await labeledExpand(secret, HPKE_SUITE_ID, 'exp', ksContext, N_H);
  return { enc, exporterSecret };
}

/** RFC 9180 §5.3 secret export (`context.export`). */
export function hpkeExport(
  exporterSecret: Uint8Array,
  context: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  return labeledExpand(exporterSecret, HPKE_SUITE_ID, 'sec', context, length);
}
