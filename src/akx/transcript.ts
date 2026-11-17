// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { sha256 } from '../pcr15.js';

/**
 * AKX transcript hashing — mirror of `akx::transcript` (veritee-vm PR #16).
 *
 * Domain-separated, length-prefixed hashing over the handshake fields. Every
 * byte layout here MUST match the Rust `akx` crate (and its Python mirror,
 * `deployment/veritee/attested_channel.py`); drift is caught by the vectors in
 * test/akx.test.ts, captured from the Rust crate's `enclave_stub vectors`.
 */

/**
 * Protocol + version domain-separation label. Bumping this string is how the
 * protocol is versioned; a client and enclave that disagree on the label
 * derive different transcripts and abort.
 */
export const AKX_LABEL = 'temenos-akx-v1';

export const AKX_LABEL_BYTES: Uint8Array = new TextEncoder().encode(AKX_LABEL);

/** Concatenates byte arrays into one. */
export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** 8-byte big-endian encoding of an unsigned integer (u64). */
export function u64be(value: number | bigint): Uint8Array {
  const v = BigInt(value);
  if (v < 0n || v > 0xffffffffffffffffn) throw new Error(`u64be: value out of range: ${v}`);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, v);
  return out;
}

/**
 * A single variable-length field with an 8-byte big-endian length prefix, so
 * distinct field boundaries can never be confused (the encoding is injective
 * over the tuple of inputs).
 */
function absorb(field: Uint8Array): Uint8Array {
  return concatBytes(u64be(field.length), field);
}

/**
 * The handshake transcript hash (32 bytes) that the enclave signs with its
 * epoch key and that both parties feed into the HPKE key schedule as `info`.
 * Commits to the session id, the client nonce (freshness) and the enclave's
 * per-session public key (server authentication / anti-splicing).
 */
export async function transcriptHash(
  sid: Uint8Array,
  nonceC: Uint8Array,
  enclaveSessionPub: Uint8Array,
): Promise<Uint8Array> {
  return sha256(
    concatBytes(absorb(AKX_LABEL_BYTES), absorb(sid), absorb(nonceC), absorb(enclaveSessionPub)),
  );
}
