// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AttestationVerificationError,
  GraphQlContractStateSource,
  RealLedgerClient,
  decodePointerFromStateHex,
} from '../src/index.js';

// Public pointer values captured on 30 Sep 2026, re-encoded for ledger 9.
const POINTER = 'a58974f1cacda177edfea3bdc76c1cd48d5e3107b9a543b9d65cee6b454c9122';
const LEDGER = 'b49a06484fd5c286f821e77586006fbf8a5dfcd93991a0eb13b6a2f6d1aab18a';
const PREVIOUS_LEDGER = '70e684c6c66826c81966f2c65fb9e8f4ab3dddb58773a0f5679852e34241f0f3';

const pointerHex = readFileSync(
  fileURLToPath(new URL('./fixtures/pointer-state.hex', import.meta.url)),
  'utf8',
).trim();
const ledgerHex = readFileSync(
  fileURLToPath(new URL('./fixtures/contract-state.hex', import.meta.url)),
  'utf8',
).trim();

describe('decodePointerFromStateHex (ledger 9 OS-registry fixture)', () => {
  it('reads current, update_count and the lineage', () => {
    const p = decodePointerFromStateHex(pointerHex);
    expect(p.current).toBe(LEDGER);
    expect(p.updateCount).toBe(2);
    expect(p.history).toEqual([PREVIOUS_LEDGER, LEDGER]);
  });

  it('accepts a 0x prefix', () => {
    expect(decodePointerFromStateHex('0x' + pointerHex).current).toBe(LEDGER);
  });

  it('fails closed on non-hex, truncated, or foreign state', () => {
    expect(() => decodePointerFromStateHex('zz')).toThrow(/non-hex/);
    expect(() => decodePointerFromStateHex(pointerHex.slice(0, 200))).toThrow(
      AttestationVerificationError,
    );
    // A perfectly valid *ledger* contract state is not a pointer.
    expect(() => decodePointerFromStateHex(ledgerHex)).toThrow(AttestationVerificationError);
  });

  it('reports phase fetch-expected-values on every failure', () => {
    for (const bad of ['zz', pointerHex.slice(0, 200), ledgerHex]) {
      try {
        decodePointerFromStateHex(bad);
        expect.unreachable();
      } catch (e) {
        expect(e).toBeInstanceOf(AttestationVerificationError);
        expect((e as AttestationVerificationError).phase).toBe('fetch-expected-values');
      }
    }
  });
});

// ---------------------------------------------------------------------------
// GraphQL source: two-step resolution with a fake indexer, no network
// ---------------------------------------------------------------------------

function fakeIndexer(states: Record<string, string | null>, calls: string[] = []): typeof fetch {
  return (async (_url, init) => {
    const body = JSON.parse(String(init?.body)) as { variables: { address: string } };
    const address = body.variables.address;
    calls.push(address);
    const state = states[address];
    return new Response(
      JSON.stringify({ data: { contractAction: state === undefined || state === null ? null : { state } } }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  }) as typeof fetch;
}

describe('GraphQlContractStateSource', () => {
  it('rejects a plain-http indexer URL at construction', () => {
    expect(
      () => new GraphQlContractStateSource({ indexerUrl: 'http://indexer.test/graphql', fetchImpl: fakeIndexer({}) }),
    ).toThrow(/indexerUrl must be an https: URL/);
  });
});

describe('GraphQlContractStateSource.readPointer', () => {
  it('decodes the pointer at the given address', async () => {
    const calls: string[] = [];
    const source = new GraphQlContractStateSource({
      indexerUrl: 'https://indexer.test/graphql',
      fetchImpl: fakeIndexer({ [POINTER]: pointerHex }, calls),
    });
    const p = await source.readPointer(POINTER);
    expect(p.current).toBe(LEDGER);
    expect(calls).toEqual([POINTER]);
  });

  it('fails closed when the pointer contract is missing', async () => {
    const source = new GraphQlContractStateSource({
      indexerUrl: 'https://indexer.test/graphql',
      fetchImpl: fakeIndexer({}),
    });
    await expect(source.readPointer(POINTER)).rejects.toThrow(/pointer contract not found/);
  });
});

describe('RealLedgerClient pointer resolution', () => {
  const APP = 'afe48970b7083e1b2855acce95a488e93a7c257a34f6275e77ac26f79ac7ad05';

  it('resolves pointer → ledger, in that order, and reports the source', async () => {
    const calls: string[] = [];
    const client = RealLedgerClient.fromConfig(
      { indexerUrl: 'https://indexer.test/graphql', pointerContractAddress: POINTER },
      { fetchImpl: fakeIndexer({ [POINTER]: pointerHex, [LEDGER]: ledgerHex }, calls) },
    );
    const { record, revocation, ledger } = await client.fetchExpectedValues(APP);
    expect(calls).toEqual([POINTER, LEDGER]);
    expect(ledger).toEqual({ pointerAddress: POINTER, ledgerAddress: LEDGER, pointerUpdateCount: 2 });
    expect(revocation.revoked).toBe(false);
    expect(record.applicationId).toBe(APP);
  });

  it('never reads a ledger when the pointer is unreadable', async () => {
    const calls: string[] = [];
    const client = RealLedgerClient.fromConfig(
      { indexerUrl: 'https://indexer.test/graphql', pointerContractAddress: POINTER },
      { fetchImpl: fakeIndexer({ [LEDGER]: ledgerHex }, calls) },
    );
    await expect(client.fetchExpectedValues(APP)).rejects.toThrow(/pointer contract not found/);
    expect(calls).toEqual([POINTER]);
  });

  it('never reads a ledger when the pointer state does not decode', async () => {
    const calls: string[] = [];
    const client = RealLedgerClient.fromConfig(
      { indexerUrl: 'https://indexer.test/graphql', pointerContractAddress: POINTER },
      // The address holds a ledger contract, not a pointer.
      { fetchImpl: fakeIndexer({ [POINTER]: ledgerHex, [LEDGER]: ledgerHex }, calls) },
    );
    await expect(client.fetchExpectedValues(APP)).rejects.toThrow(AttestationVerificationError);
    expect(calls).toEqual([POINTER]);
  });

  it('follows the pointer when it names a different ledger', async () => {
    // The pointer fixture names LEDGER; a source that serves the ledger state
    // only under LEDGER proves the client used the resolved address, not a
    // baked one: with the pointer's `current` ignored, nothing would be found.
    const client = RealLedgerClient.fromConfig(
      { indexerUrl: 'https://indexer.test/graphql', pointerContractAddress: POINTER },
      { fetchImpl: fakeIndexer({ [POINTER]: pointerHex, [PREVIOUS_LEDGER]: ledgerHex }) },
    );
    await expect(client.fetchExpectedValues(APP)).rejects.toThrow(/contract not found/);
  });

  it('rejects a malformed pointer address at construction', () => {
    for (const bad of ['', 'a5', POINTER + '00', POINTER.slice(0, 63) + 'g']) {
      expect(
        () => new RealLedgerClient({ pointerContractAddress: bad, stateSource: { readPointer: async () => { throw new Error('x'); }, readLedger: async () => { throw new Error('x'); } } }),
      ).toThrow(/pointerContractAddress/);
    }
    expect(
      () => new RealLedgerClient({ pointerContractAddress: POINTER.toUpperCase(), stateSource: { readPointer: async () => { throw new Error('x'); }, readLedger: async () => { throw new Error('x'); } } }),
    ).not.toThrow();
  });
});
