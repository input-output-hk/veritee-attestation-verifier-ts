// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { sha256 } from '../pcr15.js';
import { AKX_LABEL_BYTES, concatBytes, u64be } from './transcript.js';

/**
 * Epoch-tier key binding and signature verification — client-side mirror of
 * `akx::epoch` (veritee-vm PR #16).
 *
 * The enclave generates a medium-lived Ed25519 "epoch" key inside the TEE,
 * commits its public half into the SEV-SNP attestation via `report_data`
 * (computed here by {@link reportDataFor}), and signs each per-session
 * handshake transcript with it (verified here by {@link verifyEpochSig}).
 */

const EPOCH_CONTEXT = new TextEncoder().encode('epoch');

/** Ed25519 public keys and signatures are raw 32 / 64 bytes. */
export const EPOCH_PUBLIC_LENGTH = 32;
export const EPOCH_SIGNATURE_LENGTH = 64;

/**
 * The 64-byte SEV-SNP `report_data` that binds an epoch public key:
 * `SHA-256("temenos-akx-v1" ‖ "epoch" ‖ epoch_be8 ‖ pk_e)` zero-padded to 64.
 * The client recomputes this from the received epoch key and checks it against
 * the attestation before trusting the key.
 */
export async function reportDataFor(
  epoch: number | bigint,
  epochPublic: Uint8Array,
): Promise<Uint8Array> {
  if (epochPublic.length !== EPOCH_PUBLIC_LENGTH) {
    throw new Error(`epoch public key must be ${EPOCH_PUBLIC_LENGTH} bytes, got ${epochPublic.length}`);
  }
  const digest = await sha256(concatBytes(AKX_LABEL_BYTES, EPOCH_CONTEXT, u64be(epoch), epochPublic));
  const out = new Uint8Array(64);
  out.set(digest, 0);
  return out;
}

/**
 * Verifies an Ed25519 epoch signature over `message` (in practice, a
 * transcript hash). Returns false for any invalid key or signature.
 *
 * Note: the server verifies its own inputs with `verify_strict`
 * (ed25519-dalek); WebCrypto performs standard RFC 8032 verification. The
 * difference (non-canonical / small-order edge cases) does not weaken the
 * client: the epoch key is only trusted after the attestation bound it, so a
 * signature accepted here still originates from the attested enclave.
 */
export async function verifyEpochSig(
  epochPublic: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (epochPublic.length !== EPOCH_PUBLIC_LENGTH || signature.length !== EPOCH_SIGNATURE_LENGTH) {
    return false;
  }
  let key: CryptoKey;
  try {
    key = await globalThis.crypto.subtle.importKey(
      'raw',
      epochPublic.slice().buffer,
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
  } catch {
    return false;
  }
  try {
    return await globalThis.crypto.subtle.verify(
      'Ed25519',
      key,
      signature.slice().buffer,
      message.slice().buffer,
    );
  } catch {
    return false;
  }
}
