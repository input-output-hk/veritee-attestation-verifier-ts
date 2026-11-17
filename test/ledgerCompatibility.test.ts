// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { ContractState, ChargedState, StateValue, CompactTypeUnsignedInteger } from '@midnight-ntwrk/compact-runtime';
import { describe, expect, it } from 'vitest';
import { AttestationVerificationError, decodeLedgerFromStateHex, decodePointerFromStateHex } from '../src/index.js';

const registryHex = readFileSync(new URL('./fixtures/contract-state.hex', import.meta.url), 'utf8').trim();
const legacyPointerHex = readFileSync(new URL('./fixtures/legacy-pointer-state.hex', import.meta.url), 'utf8').trim();

function changedState(change: (cells: StateValue[]) => StateValue[]): string {
  const state = ContractState.deserialize(Buffer.from(registryHex, 'hex'));
  let array = StateValue.newArray();
  for (const cell of change(state.data.state.asArray()!)) array = array.arrayPush(cell);
  state.data = new ChargedState(array);
  return Buffer.from(state.serialize()).toString('hex');
}

describe('ledger 9 and OS registry schema requirements', () => {
  it('accepts schema 1 with the new envelope and retains revocations', () => {
    const ledger = decodeLedgerFromStateHex(registryHex);
    expect(ledger.attestations).toHaveLength(16);
    expect(ledger.revocations).toHaveLength(4);
  });

  it('rejects a valid legacy envelope for both pointer and registry reads', () => {
    expect(() => decodeLedgerFromStateHex(legacyPointerHex)).toThrow(AttestationVerificationError);
    expect(() => decodePointerFromStateHex(legacyPointerHex)).toThrow(AttestationVerificationError);
  });

  it('rejects the old registration layout even in a ledger 9 envelope', () => {
    const oldLayout = changedState((cells) => [cells[1]!, cells[4]!, cells[5]!, cells[6]!]);
    expect(() => decodeLedgerFromStateHex(oldLayout)).toThrow(/OS registry/);
  });

  it('rejects unknown schema versions without attempting another layout', () => {
    const integer = new CompactTypeUnsignedInteger(4294967295n, 4);
    for (const schema of [0n, 2n]) {
      const state = changedState((cells) => {
        cells[0] = StateValue.newCell({ value: integer.toValue(schema), alignment: integer.alignment() });
        return cells;
      });
      expect(() => decodeLedgerFromStateHex(state)).toThrow(/schema 1 required/);
    }
  });

  it('rejects an unexpected extra storage slot', () => {
    const state = changedState((cells) => [...cells, StateValue.newNull()]);
    expect(() => decodeLedgerFromStateHex(state)).toThrow(/OS registry/);
  });

  it('fails closed if the attestations map is malformed', () => {
    const state = changedState((cells) => { cells[1] = StateValue.newNull(); return cells; });
    expect(() => decodeLedgerFromStateHex(state)).toThrow(/on-chain attestations/);
  });

  it('fails closed if the revocations map is malformed', () => {
    const state = changedState((cells) => { cells[5] = StateValue.newNull(); return cells; });
    expect(() => decodeLedgerFromStateHex(state)).toThrow(/on-chain revocations/);
  });
});
