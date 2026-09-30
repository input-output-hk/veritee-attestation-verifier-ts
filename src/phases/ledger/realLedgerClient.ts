import { AttestationVerificationError, NotRegisteredError } from '../../errors.js';
import type { ExpectedValues, HexString, VerifierConfig } from '../../types.js';
import type { LedgerClient } from '../expectedValues.js';
import {
  GraphQlContractStateSource,
  type ContractStateSource,
} from './contractState.js';
import { readApplicationId, toMeasurementRecord } from './decode.js';

export interface RealLedgerClientOptions {
  /** Attestation contract address to read. */
  contractAddress: string;
  /** Source of decoded ledger state (indexer-backed by default; injectable for tests). */
  stateSource: ContractStateSource;
}

/**
 * Real {@link LedgerClient}. Reads the attestation contract, groups
 * registrations by application id, and resolves the latest non-revoked one —
 * the active registration for that application.
 */
export class RealLedgerClient implements LedgerClient {
  readonly #contractAddress: string;
  readonly #source: ContractStateSource;

  constructor(options: RealLedgerClientOptions) {
    this.#contractAddress = options.contractAddress;
    this.#source = options.stateSource;
  }

  /**
   * Builds a client from the shared config, so the indexer URL and contract
   * address are single-sourced (no divergence between config and client).
   */
  static fromConfig(
    config: Pick<VerifierConfig, 'indexerUrl' | 'attestationContractAddress'>,
    options: { fetchImpl?: typeof fetch } = {},
  ): RealLedgerClient {
    const sourceOpts: ConstructorParameters<typeof GraphQlContractStateSource>[0] = {
      indexerUrl: config.indexerUrl,
    };
    if (options.fetchImpl) sourceOpts.fetchImpl = options.fetchImpl;
    return new RealLedgerClient({
      contractAddress: config.attestationContractAddress,
      stateSource: new GraphQlContractStateSource(sourceOpts),
    });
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
    const { attestations, revocations } = await this.#source.readLedger(this.#contractAddress);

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
      return { record: latestActive, revocation: { revoked: false } };
    }

    // Every registration under this application is revoked. Return the latest
    // (revoked) so the orchestrator can raise DappRevokedError with context.
    const latest = matches[0]!;
    const revocation = revokedById.get(latest.registrationId.toLowerCase());
    return {
      record: latest,
      revocation: {
        revoked: true,
        ...(revocation ? { revokedAt: Number(revocation.revoked_at) } : {}),
        reason: 'all registrations under this application id are revoked',
      },
    };
  }
}
