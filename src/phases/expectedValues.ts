import type { ExpectedValues } from '../types.js';

/**
 * Phase 2 — Fetch expected values.
 *
 * Real implementation will query the Midnight attestation contract (via the
 * configured indexer) for the proof server's registered measurement record,
 * and check the revocation map for its dapp_id.
 *
 * The on-chain record — not the Warden — is the source of expected values.
 */
export interface LedgerClient {
  /**
   * Fetches the registered measurement record and revocation status for a
   * dapp_id. Implementations must not throw on `revoked: true` — the
   * orchestrator turns that into a DappRevokedError so callers get a
   * consistent failure type.
   */
  fetchExpectedValues(dappId: string): Promise<ExpectedValues>;
}
