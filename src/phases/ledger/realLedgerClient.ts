// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { AttestationVerificationError, NotRegisteredError } from '../../errors.js';
import type { ExpectedValues, HexString, LedgerSource, VerifierConfig } from '../../types.js';
import type { LedgerClient } from '../expectedValues.js';
import {
  GraphQlContractStateSource,
  type ContractStateSource,
} from './contractState.js';
import { readApplicationId, toMeasurementRecord } from './decode.js';
import { CONTRACT_ADDRESS_RE } from './pointer.js';

export interface RealLedgerClientOptions {
  /**
   * Pointer contract address — the one baked constant (sc-pointer §6.1). Its
   * `current` cell names the attestation ledger contract to read.
   */
  pointerContractAddress: string;
  /** Source of decoded contract state (indexer-backed by default; injectable for tests). */
  stateSource: ContractStateSource;
}

/**
 * Real {@link LedgerClient}. Resolves the attestation ledger address through
 * the pointer contract, reads the ledger, groups registrations by application
 * id, and resolves the latest non-revoked one — the active registration for
 * that application.
 *
 * Fail-closed: if the pointer cannot be read or decoded, or names no address,
 * phase 2 fails. There is deliberately no fallback to a baked or previously
 * seen ledger address — the pointer is what makes a ledger redeploy safe.
 */
export class RealLedgerClient implements LedgerClient {
  readonly #pointerAddress: HexString;
  readonly #source: ContractStateSource;

  constructor(options: RealLedgerClientOptions) {
    const pointer = options.pointerContractAddress.toLowerCase();
    if (!CONTRACT_ADDRESS_RE.test(pointer)) {
      throw new AttestationVerificationError(
        'fetch-expected-values',
        'pointerContractAddress must be a 32-byte hex contract address',
      );
    }
    this.#pointerAddress = pointer;
    this.#source = options.stateSource;
  }

  /**
   * Builds a client from the shared config, so the indexer URL and pointer
   * address are single-sourced (no divergence between config and client).
   */
  static fromConfig(
    config: Pick<VerifierConfig, 'indexerUrl' | 'pointerContractAddress'>,
    options: { fetchImpl?: typeof fetch } = {},
  ): RealLedgerClient {
    const sourceOpts: ConstructorParameters<typeof GraphQlContractStateSource>[0] = {
      indexerUrl: config.indexerUrl,
    };
    if (options.fetchImpl) sourceOpts.fetchImpl = options.fetchImpl;
    return new RealLedgerClient({
      pointerContractAddress: config.pointerContractAddress,
      stateSource: new GraphQlContractStateSource(sourceOpts),
    });
  }

  /**
   * Resolves the ledger contract address through the pointer. Exposed so a
   * UI can show which ledger was consulted; `fetchExpectedValues` calls it on
   * every run (the pointer state is a few KB).
   */
  async resolveLedger(): Promise<LedgerSource> {
    const pointer = await this.#source.readPointer(this.#pointerAddress);
    return {
      pointerAddress: this.#pointerAddress,
      ledgerAddress: pointer.current,
      pointerUpdateCount: pointer.updateCount,
    };
  }

  async fetchExpectedValues(applicationId: HexString): Promise<ExpectedValues> {
    // The application id is SHA256(temenos_app_key): exactly 32 bytes of hex.
    // Anything else — in particular the empty string — must not reach the
    // filter below: entries whose app_details lack an application_id decode
    // to '' and would otherwise match an empty query and be returned as the
    // "active registration".
    if (!/^[0-9a-fA-F]{64}$/.test(applicationId)) {
      throw new AttestationVerificationError(
        'fetch-expected-values',
        'applicationId must be the 64-hex SHA-256 of the temenos_app_key',
      );
    }
    const ledger = await this.resolveLedger();
    const { attestations, revocations } = await this.#source.readLedger(ledger.ledgerAddress);

    const revokedById = new Map(revocations.map((r) => [r.id.toLowerCase(), r.value]));
    const wanted = applicationId.toLowerCase();

    // Filter by application id first (cheap — only parses app_details), then
    // fully decode just the matches; newest first.
    const matches = attestations
      .filter((entry) => readApplicationId(entry).toLowerCase() === wanted)
      .map(toMeasurementRecord)
      .sort((a, b) => b.issuedAt - a.issuedAt);

    if (matches.length === 0) {
      throw new NotRegisteredError(applicationId);
    }

    const latestActive = matches.find(
      (record) => !revokedById.has(record.registrationId.toLowerCase()),
    );
    if (latestActive) {
      return { record: latestActive, revocation: { revoked: false }, ledger };
    }

    // Every registration under this application is revoked. Return the latest
    // (revoked) so the orchestrator can raise DappRevokedError with context.
    const latest = matches[0]!;
    const revocation = revokedById.get(latest.registrationId.toLowerCase());
    return {
      record: latest,
      ledger,
      revocation: {
        revoked: true,
        ...(revocation ? { revokedAt: Number(revocation.revoked_at) } : {}),
        reason: 'all registrations under this application id are revoked',
      },
    };
  }
}
