// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { bytesToHex, sha256 } from '../../pcr15.js';
import type { HexString } from '../../types.js';
import type { HclAkPub } from './binding.js';

/**
 * Checks 6–7 primitives: parse the vTPM quote (TPMS_ATTEST + TPMT_SIGNATURE),
 * verify its RSA signature with the HCL AK, and validate the returned PCR bank
 * against the quote's pcrDigest.
 *
 * TPM structures are big-endian (TPM 2.0 spec, Part 2). The `pcr` blob is the
 * tpm2-tools `-o` serialization (little-endian size prefixes) and is parsed
 * defensively, guarded by the pcrDigest oracle.
 */

const TPM_GENERATED_VALUE = 0xff544347;
const TPM_ST_ATTEST_QUOTE = 0x8018;
const TPM_ALG_RSASSA = 0x0014;
const TPM_ALG_SHA256 = 0x000b;

export interface TpmsAttest {
  /** extraData (qualifying data); empty for these quotes. */
  extraData: Uint8Array;
  /** The SHA-256 PCR bank bitmap selected by the quote (LE bytes). */
  pcrSelectBitmap: Uint8Array;
  /** The quote's composite PCR digest. */
  pcrDigest: Uint8Array;
}

export interface TpmtSignature {
  /** Raw RSA signature bytes. */
  signature: Uint8Array;
}

/** Parses a TPMS_ATTEST (quote `msg`). Throws on a non-quote structure. */
export function parseTpmsAttest(msg: Uint8Array): TpmsAttest {
  const dv = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
  let o = 0;
  const need = (n: number) => {
    if (o + n > msg.length) throw new Error('TPMS_ATTEST truncated');
  };

  need(6);
  if (dv.getUint32(o) !== TPM_GENERATED_VALUE) throw new Error('bad TPM_GENERATED magic');
  o += 4;
  if (dv.getUint16(o) !== TPM_ST_ATTEST_QUOTE) throw new Error('TPMS_ATTEST is not a quote');
  o += 2;

  // qualifiedSigner (TPM2B), extraData (TPM2B).
  need(2);
  const qsSize = dv.getUint16(o);
  o += 2 + qsSize;
  need(2);
  const edSize = dv.getUint16(o);
  o += 2;
  need(edSize);
  const extraData = msg.subarray(o, o + edSize).slice();
  o += edSize;

  // TPMS_CLOCK_INFO (17) + firmwareVersion (8).
  o += 17 + 8;

  // TPMS_QUOTE_INFO: TPML_PCR_SELECTION + pcrDigest (TPM2B).
  need(4);
  const selCount = dv.getUint32(o);
  o += 4;
  let pcrSelectBitmap = new Uint8Array(0);
  for (let i = 0; i < selCount; i++) {
    need(3);
    o += 2; // hashAlg
    const size = msg[o]!;
    o += 1;
    need(size);
    if (i === 0) pcrSelectBitmap = msg.subarray(o, o + size).slice();
    o += size;
  }
  need(2);
  const digSize = dv.getUint16(o);
  o += 2;
  need(digSize);
  const pcrDigest = msg.subarray(o, o + digSize).slice();

  return { extraData, pcrSelectBitmap, pcrDigest };
}

/** Parses a TPMT_SIGNATURE (quote `sig`); requires RSASSA-PKCS1-v1_5/SHA-256. */
export function parseTpmtSignature(sig: Uint8Array): TpmtSignature {
  const dv = new DataView(sig.buffer, sig.byteOffset, sig.byteLength);
  if (sig.length < 6) throw new Error('TPMT_SIGNATURE truncated');
  if (dv.getUint16(0) !== TPM_ALG_RSASSA) throw new Error('quote signature is not RSASSA');
  if (dv.getUint16(2) !== TPM_ALG_SHA256) throw new Error('quote signature hash is not SHA-256');
  const size = dv.getUint16(4);
  if (6 + size > sig.length) throw new Error('TPMT_SIGNATURE signature overruns buffer');
  return { signature: sig.subarray(6, 6 + size).slice() };
}

/** Imports the HCL AK (RSA, base64url n/e) for WebCrypto RSASSA verification. */
export async function importAkPublicKey(ak: HclAkPub): Promise<CryptoKey> {
  return globalThis.crypto.subtle.importKey(
    'jwk',
    { kty: 'RSA', n: ak.n, e: ak.e, alg: 'RS256', ext: true },
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['verify'],
  );
}

/**
 * Check 6 — verify the quote signature over the TPMS_ATTEST (`msg`) with the AK.
 */
export async function verifyTpmQuoteSignature(
  msg: Uint8Array,
  sig: Uint8Array,
  ak: HclAkPub,
): Promise<{ ok: boolean; detail: string }> {
  let signature: Uint8Array;
  try {
    signature = parseTpmtSignature(sig).signature;
  } catch (e) {
    return { ok: false, detail: (e as Error).message };
  }
  let key: CryptoKey;
  try {
    key = await importAkPublicKey(ak);
  } catch (e) {
    return { ok: false, detail: `AK import failed: ${(e as Error).message}` };
  }
  const ok = await globalThis.crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    key,
    signature as BufferSource,
    msg as BufferSource,
  );
  return { ok, detail: ok ? 'quote signature valid under HCLAkPub' : 'quote signature invalid' };
}

/**
 * Extracts the SHA-256 PCR digests from a tpm2-tools `-o` PCR blob, in index
 * order. Each digest is a 32-byte TPM2B (little-endian size 0x0020). The result
 * is only trustworthy once cross-checked against the quote's pcrDigest (check 7).
 */
export function parsePcrDigests(pcrBlob: Uint8Array): Uint8Array[] {
  const digests: Uint8Array[] = [];
  for (let o = 0; o + 34 <= pcrBlob.length; o++) {
    if (pcrBlob[o] === 0x20 && pcrBlob[o + 1] === 0x00) {
      digests.push(pcrBlob.subarray(o + 2, o + 34).slice());
      o += 33; // advance past this entry
    }
  }
  return digests;
}

/**
 * Check 7 — the quote's pcrDigest must equal SHA-256 of the concatenated PCR
 * bank (index order), proving the returned PCRs are the ones the AK signed.
 * Returns the verified, index-keyed bank on success.
 */
export async function verifyPcrBank(
  attest: TpmsAttest,
  pcrBlob: Uint8Array,
): Promise<{ ok: boolean; detail: string; bank?: Map<number, HexString> }> {
  const indices = bitmapToIndices(attest.pcrSelectBitmap);
  const digests = parsePcrDigests(pcrBlob);
  if (digests.length < indices.length) {
    return {
      ok: false,
      detail: `pcr blob has ${digests.length} digests, quote selects ${indices.length}`,
    };
  }
  const selected = digests.slice(0, indices.length);
  const concat = concatBytes(selected);
  const computed = await sha256(concat);
  if (bytesToHex(computed) !== bytesToHex(attest.pcrDigest)) {
    return { ok: false, detail: 'pcr bank does not match the quote pcrDigest' };
  }
  const bank = new Map<number, HexString>();
  indices.forEach((idx, i) => bank.set(idx, bytesToHex(selected[i]!)));
  return { ok: true, detail: `pcr bank matches quote pcrDigest (${indices.length} PCRs)`, bank };
}

/** Expands a PCR selection bitmap (LE bytes) into ascending PCR indices. */
export function bitmapToIndices(bitmap: Uint8Array): number[] {
  const indices: number[] = [];
  for (let byte = 0; byte < bitmap.length; byte++) {
    for (let bit = 0; bit < 8; bit++) {
      if ((bitmap[byte]! >> bit) & 1) indices.push(byte * 8 + bit);
    }
  }
  return indices;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
