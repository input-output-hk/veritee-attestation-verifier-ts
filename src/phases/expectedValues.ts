// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ExpectedValues, HexString } from '../types.js';

/**
 * Phase 2 — Fetch expected values.
 *
 * Queries the Midnight attestation contract (via the configured indexer) for
 * the registrations grouped under an application id, and resolves the latest
 * non-revoked one. The on-chain record — not the Warden — is the source of
 * expected values.
 */
export interface LedgerClient {
  /**
   * Resolves the latest non-revoked registration under `applicationId`
   * (hex `SHA256(temenos_app_key)`) and returns its measurement record plus
   * revocation status.
   *
   * Implementations must NOT throw on `revoked: true` — the orchestrator turns
   * that into a DappRevokedError so callers get a consistent failure type.
   * Implementations SHOULD throw `NotRegisteredError` when no registration
   * exists for the application id at all.
   */
  fetchExpectedValues(applicationId: HexString): Promise<ExpectedValues>;
}
