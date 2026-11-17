// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest';
import { RealLedgerClient } from '../src/index.js';

/**
 * Live smoke test against the preprod indexer: resolves the pointer contract
 * and reads the ledger it names. Read-only. Opt in with:
 *
 *   LEDGER_LIVE=1 npm test
 *
 * Against the Blockfrost Midnight indexer (which requires a project token)
 * set LEDGER_LIVE_INDEXER to its endpoint and LEDGER_LIVE_INDEXER_PROJECT_ID
 * to a Midnight Preprod project token; the test sends it in the `project_id`
 * header through the injectable fetch. Test-only: the library itself never
 * sends credentials and Lace's configuration is unaffected.
 */
const LIVE = process.env['LEDGER_LIVE'];
const POINTER = process.env['LEDGER_LIVE_POINTER'] ?? 'a58974f1cacda177edfea3bdc76c1cd48d5e3107b9a543b9d65cee6b454c9122';
const INDEXER = process.env['LEDGER_LIVE_INDEXER'] ?? 'https://midnight-preprod.blockfrost.io/api/v3/graphql';
const APP = process.env['LEDGER_LIVE_APP'] ?? 'afe48970b7083e1b2855acce95a488e93a7c257a34f6275e77ac26f79ac7ad05';
const PROJECT_ID = process.env['LEDGER_LIVE_INDEXER_PROJECT_ID'];

// Blockfrost wants the project token in a `project_id` header. Injected here
// rather than configured, so no credential handling lands in the library.
// The header is only ever attached to a blockfrost.io host, so an exported
// token can't leak to the default public indexer, and the merge goes through
// `Headers` so any HeadersInit shape keeps its content-type. Without a token
// no fetch is injected and the library binds globalThis.fetch itself.
const isBlockfrost = (input: RequestInfo | URL): boolean => {
  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
  const host = new URL(url).hostname;
  return host === 'blockfrost.io' || host.endsWith('.blockfrost.io');
};
const fetchImpl: typeof fetch | undefined = PROJECT_ID
  ? (input, init) => {
      if (!isBlockfrost(input)) return fetch(input, init);
      const headers = new Headers(init?.headers);
      headers.set('project_id', PROJECT_ID);
      return fetch(input, { ...init, headers });
    }
  : undefined;

describe.skipIf(!LIVE)('ledger live (preprod pointer → ledger)', () => {
  it('resolves the pointer and finds an active registration', { timeout: 120_000 }, async () => {
    const client = RealLedgerClient.fromConfig(
      { indexerUrl: INDEXER, pointerContractAddress: POINTER },
      fetchImpl ? { fetchImpl } : {},
    );
    const source = await client.resolveLedger();
    expect(source.pointerAddress).toBe(POINTER);
    expect(source.ledgerAddress).toMatch(/^[0-9a-f]{64}$/);
    expect(source.pointerUpdateCount).toBeGreaterThanOrEqual(1);

    const { record, revocation, ledger } = await client.fetchExpectedValues(APP);
    expect(ledger?.ledgerAddress).toBe(source.ledgerAddress);
    expect(revocation.revoked).toBe(false);
    expect(record.applicationId).toBe(APP);
  });
});
