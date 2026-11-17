// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { ContractState } from '@midnight-ntwrk/compact-runtime';
import { AttestationVerificationError } from '../../errors.js';
import { bytesToHex, hexToBytes } from '../../pcr15.js';
import { requireHttpsUrl } from '../../url.js';
import { ledger as attestationLedger } from '../../vendor/attestation/contract.js';
import type { DecodedLedger } from './decode.js';
import { decodePointerFromStateHex, type PointerState } from './pointer.js';

/**
 * Reads decoded contract state for phase 2 — the pointer contract (which names
 * the ledger) and the attestation ledger itself. The seam that
 * RealLedgerClient depends on — swap it for a fake in tests.
 */
export interface ContractStateSource {
  /** Decode the pointer contract at `pointerAddress` (fail-closed, see `decodePointerFromStateHex`). */
  readPointer(pointerAddress: string): Promise<PointerState>;
  /** Decode the attestation ledger contract at `contractAddress`. */
  readLedger(contractAddress: string): Promise<DecodedLedger>;
}

/**
 * Decodes a hex-encoded serialized ContractState into the attestations +
 * revocations we consume. The `anchors` map (batch Merkle roots over off-chain
 * verification records) is not read here: it is not part of the registration
 * trust decision. Uses the vendored Compact bindings + compact-runtime,
 * exactly as the veritee-explorer backend does. Exported so tests can decode a
 * captured on-chain state fixture without any network.
 */
export function decodeLedgerFromStateHex(stateHex: string): DecodedLedger {
  const hex = stateHex.startsWith('0x') ? stateHex.slice(2) : stateHex;
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(hex);
  } catch (cause) {
    throw new AttestationVerificationError(
      'fetch-expected-values',
      'indexer returned a non-hex contract state',
      { cause },
    );
  }
  let ledger: ReturnType<typeof attestationLedger>;
  try {
    const contractState = ContractState.deserialize(bytes);
    // Schema 1 has seven storage slots. Reject a different layout before
    // reading its maps; there is deliberately no legacy decoder fallback.
    if (contractState.data.state.asArray()?.length !== 7) {
      throw new Error('unsupported registration contract layout');
    }
    ledger = attestationLedger(contractState.data);
    if (ledger.registry_schema !== 1n) {
      throw new Error('unsupported OS registry schema');
    }
  } catch (cause) {
    throw new AttestationVerificationError(
      'fetch-expected-values',
      'failed to decode ledger 9 OS registry state (schema 1 required)',
      { cause },
    );
  }

  // The vendored iterator decodes all entries eagerly. Surface a clear error
  // (not a cryptic CompactError) if the bindings don't match the deployed
  // contract layout. We do NOT silently skip: an empty attestations list would
  // be wrongly read downstream as "application not registered".
  const attestations: DecodedLedger['attestations'] = [];
  try {
    for (const [id, value] of ledger.attestations) {
      attestations.push({ id: bytesToHex(id), value });
    }
  } catch (cause) {
    throw new AttestationVerificationError(
      'fetch-expected-values',
      'failed to decode on-chain attestations (contract/bindings version mismatch?)',
      { cause },
    );
  }

  // Revocations decide whether a registration may still be trusted, so a
  // decode failure here is a verification failure — never "nothing revoked".
  // (Every ledger contract this package targets carries the map; the
  // pre-revocation layout is no longer deployed anywhere.)
  const revocations: DecodedLedger['revocations'] = [];
  try {
    for (const [id, value] of ledger.revocations) {
      revocations.push({ id: bytesToHex(id), value });
    }
  } catch (cause) {
    throw new AttestationVerificationError(
      'fetch-expected-values',
      'failed to decode on-chain revocations (contract/bindings version mismatch?)',
      { cause },
    );
  }

  return { attestations, revocations };
}

/** GraphQL query for the current indexer's serialized public contract state. */
const STATE_QUERY =
  'query ContractState($address: String!) { contractAction(address: $address) { state } }';

interface GraphQlStateResponse {
  data?: { contractAction?: { state?: string } | null };
  errors?: unknown[];
}

export interface GraphQlContractStateSourceOptions {
  /** Indexer GraphQL endpoint, e.g. https://indexer.example/api/v4/graphql */
  indexerUrl: string;
  /** Injectable fetch (defaults to a bound globalThis.fetch). */
  fetchImpl?: typeof fetch;
}

/** Reads ledger state from a Midnight indexer over GraphQL, then decodes it. */
export class GraphQlContractStateSource implements ContractStateSource {
  readonly #indexerUrl: string;
  readonly #fetch: typeof fetch;

  constructor(options: GraphQlContractStateSourceOptions) {
    this.#indexerUrl = requireHttpsUrl(options.indexerUrl, 'indexerUrl', 'fetch-expected-values');
    const defaultFetch = globalThis.fetch;
    this.#fetch =
      options.fetchImpl ?? (defaultFetch ? defaultFetch.bind(globalThis) : defaultFetch);
  }

  async readPointer(pointerAddress: string): Promise<PointerState> {
    return decodePointerFromStateHex(await this.#fetchStateHex(pointerAddress, 'pointer contract'));
  }

  async readLedger(contractAddress: string): Promise<DecodedLedger> {
    return decodeLedgerFromStateHex(await this.#fetchStateHex(contractAddress, 'contract'));
  }

  /** One `contractAction(address) { state }` query; `what` only labels errors. */
  async #fetchStateHex(address: string, what: string): Promise<string> {
    let response: Response;
    try {
      response = await this.#fetch(this.#indexerUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ query: STATE_QUERY, variables: { address } }),
      });
    } catch (cause) {
      throw new AttestationVerificationError(
        'fetch-expected-values',
        `failed to reach indexer ${this.#indexerUrl}`,
        { cause },
      );
    }
    if (!response.ok) {
      throw new AttestationVerificationError(
        'fetch-expected-values',
        `indexer returned HTTP ${response.status}`,
      );
    }

    let body: GraphQlStateResponse;
    try {
      body = (await response.json()) as GraphQlStateResponse;
    } catch (cause) {
      throw new AttestationVerificationError(
        'fetch-expected-values',
        'failed to parse indexer response',
        { cause },
      );
    }
    if (body.errors?.length) {
      throw new AttestationVerificationError(
        'fetch-expected-values',
        `indexer GraphQL error: ${JSON.stringify(body.errors)}`,
      );
    }
    const stateHex = body.data?.contractAction?.state;
    if (!stateHex) {
      throw new AttestationVerificationError(
        'fetch-expected-values',
        `${what} not found at address ${address}`,
      );
    }
    return stateHex;
  }
}
