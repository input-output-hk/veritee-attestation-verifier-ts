import { describe, expect, it } from 'vitest';
import { RealLedgerClient } from '../src/index.js';

/**
 * Live smoke test against the preprod indexer: resolves the pointer contract
 * and reads the ledger it names. Read-only. Opt in with:
 *
 *   LEDGER_LIVE=1 npm test
 */
const LIVE = process.env['LEDGER_LIVE'];
const POINTER = process.env['LEDGER_LIVE_POINTER'] ?? 'a58974f1cacda177edfea3bdc76c1cd48d5e3107b9a543b9d65cee6b454c9122';
const INDEXER = process.env['LEDGER_LIVE_INDEXER'] ?? 'https://indexer.preprod.midnight.network/api/v3/graphql';
const APP = process.env['LEDGER_LIVE_APP'] ?? 'afe48970b7083e1b2855acce95a488e93a7c257a34f6275e77ac26f79ac7ad05';

describe.skipIf(!LIVE)('ledger live (preprod pointer → ledger)', () => {
  it('resolves the pointer and finds an active registration', { timeout: 120_000 }, async () => {
    const client = RealLedgerClient.fromConfig({ indexerUrl: INDEXER, pointerContractAddress: POINTER });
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
