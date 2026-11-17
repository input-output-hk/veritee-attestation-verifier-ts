// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * AKX — client side of the Veritee two-tier attested key exchange
 * (veritee-vm PR #16 / issue #15, `docs/tls-channel-binding.md` §6.1).
 *
 * Transport-free crypto core, byte-compatible with the Rust `akx` crate and
 * its Python reference client. Uses only WebCrypto primitives (Ed25519,
 * X25519, HKDF-SHA256 via HMAC, AES-256-GCM, SHA-256) so the same code runs
 * in Node ≥20 and Chromium (Secure Curves).
 */

export { AKX_LABEL, transcriptHash, concatBytes, u64be } from './transcript.js';
export {
  reportDataFor,
  verifyEpochSig,
  EPOCH_PUBLIC_LENGTH,
  EPOCH_SIGNATURE_LENGTH,
} from './epoch.js';
export {
  setupBaseS,
  hpkeExport,
  generateX25519KeyPair,
  importX25519KeyPair,
  labeledExtract,
  labeledExpand,
  EXPORT_C2S,
  EXPORT_S2C,
  HPKE_SUITE_ID,
  KEM_SUITE_ID,
  type HpkeSenderContext,
} from './hpke.js';
export { RecordKey, AkxRecordError, DIR_C2S, DIR_S2C } from './record.js';
