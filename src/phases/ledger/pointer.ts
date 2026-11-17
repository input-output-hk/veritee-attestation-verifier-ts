// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { ContractState } from '@midnight-ntwrk/compact-runtime';
import { AttestationVerificationError } from '../../errors.js';
import { bytesToHex, hexToBytes } from '../../pcr15.js';
import type { HexString } from '../../types.js';
import { ledger as pointerLedger } from '../../vendor/pointer/contract.js';

/**
 * Decoded state of the Veritee pointer contract (sc-pointer): the one
 * never-redeployed address Lace bakes. Its `current` cell names the attestation
 * ledger contract to read; `history` is the append-only lineage of every
 * address it has ever named, indexed by sequence number.
 */
export interface PointerState {
  /** Address of the attestation ledger contract currently in force (64 hex). */
  current: HexString;
  /** Number of addresses recorded so far (initial deployment counts as one). */
  updateCount: number;
  /** Every address ever named, `history[i]` being the i-th (0 = initial). */
  history: HexString[];
}

/** A 32-byte contract address as lowercase hex. */
export const CONTRACT_ADDRESS_RE = /^[0-9a-f]{64}$/;
const ZERO_ADDRESS = '0'.repeat(64);

/**
 * Decodes a hex-encoded serialized ContractState of the pointer contract.
 *
 * Fail-closed by design (sc-pointer §6.1): a pointer that cannot be read,
 * decoded, or that names no address is a verification failure. Callers must
 * never fall back to a cached or baked ledger address.
 */
export function decodePointerFromStateHex(stateHex: string): PointerState {
  const hex = stateHex.startsWith('0x') ? stateHex.slice(2) : stateHex;
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(hex);
  } catch (cause) {
    throw new AttestationVerificationError(
      'fetch-expected-values',
      'indexer returned a non-hex pointer contract state',
      { cause },
    );
  }

  let current: string;
  let updateCount: number;
  const history: HexString[] = [];
  try {
    const ledger = pointerLedger(ContractState.deserialize(bytes).data);
    current = bytesToHex(ledger.current);
    updateCount = Number(ledger.update_count);
    for (const [seq, addr] of ledger.history) {
      history[Number(seq)] = bytesToHex(addr);
    }
  } catch (cause) {
    throw new AttestationVerificationError(
      'fetch-expected-values',
      'failed to decode pointer contract state (contract/bindings version mismatch?)',
      { cause },
    );
  }

  if (!CONTRACT_ADDRESS_RE.test(current) || current === ZERO_ADDRESS) {
    throw new AttestationVerificationError(
      'fetch-expected-values',
      'pointer contract names no ledger address',
    );
  }
  // The lineage is append-only and `current` is always its newest entry; a
  // mismatch means the state we decoded is not a pointer contract we
  // understand, so refuse rather than trust `current` on its own.
  if (updateCount < 1 || history.length !== updateCount || history[updateCount - 1] !== current) {
    throw new AttestationVerificationError(
      'fetch-expected-values',
      'pointer contract lineage is inconsistent with its current address',
    );
  }
  return { current, updateCount, history };
}
