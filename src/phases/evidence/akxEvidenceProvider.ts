// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { AttestationVerificationError } from '../../errors.js';
import { base64ToBytes } from '../../pcr15.js';
import { requireHostname, requireHttpsUrl } from '../../url.js';
import { EPOCH_PUBLIC_LENGTH } from '../../akx/index.js';
import type { AttestationEvidence, HexString, VerifierConfig } from '../../types.js';
import {
  parseAttestationJsonWire,
  parseRawSnpWireResponse,
  type AttestationJsonWire,
  type EvidenceProvider,
  type RawSnpWireResponse,
} from '../evidence.js';

/**
 * Phase 1 for the AKX attested-channel flow (veritee-vm PR #16).
 *
 * Fetches, per verification session:
 *   - GET <akxServerUrl>/enclave-key → `{ epoch, epochPublic, attestation }`,
 *     where `attestation` is base64 of the same raw-SEV-SNP `ResponseStruct`
 *     JSON that `/tee_attestation` serves — except its `report_data` binds the
 *     epoch Ed25519 key instead of a client nonce. The bundle is epoch-cached
 *     server-side (the ~3 s attestation cost is amortized); per-run freshness
 *     comes from the signed `nonce_c` in phase 5's handshake.
 *   - GET https://<attestationHost>/attestation.json (unchanged — the SPKI/
 *     roothash material that feeds the PCR15 recompute and roothash checks).
 *
 * Gathers evidence only; every cryptographic check lives in phase 3
 * (`epoch-key-binding` replaces `nonce-freshness` there).
 */

/** Wire shape of `GET /enclave-key` (`EnclaveKeyResponse`, camelCase serde). */
interface EnclaveKeyWireResponse {
  epoch?: number;
  epochPublic?: string;
  attestation?: string;
}

export interface AkxEvidenceProviderOptions {
  /**
   * Base URL of the AKX endpoints, HTTPS only — the Veritee VM exposes the
   * attestation server solely through Caddy on 443; on the current veritee-vm
   * `main` that is the `/tee_attestation` route, e.g.
   * "https://attestation.<domain>/tee_attestation". Plain `http:` is rejected.
   */
  akxServerUrl: string;
  /**
   * The Veritee attestation host serving attestation.json, e.g.
   * "attestation.proofserver.wastedp.io" (same field as the classic provider).
   */
  attestationHost?: string;
  /** Override the enclave-key endpoint. Default: `<akxServerUrl>/enclave-key`. */
  enclaveKeyUrl?: string;
  /** Override the attestation.json endpoint. Default: `https://<attestationHost>/attestation.json`. */
  attestationJsonUrl?: string;
  /** Fetch implementation. Defaults to a bound `globalThis.fetch`. */
  fetchImpl?: typeof fetch;
  /** Per-request timeout in ms. Default 30000. */
  requestTimeoutMs?: number;
  /**
   * TEST ONLY: accept `http:` URLs (e.g. a local enclave stub). Never derived
   * from `VerifierConfig` — `fromConfig` cannot set it.
   */
  allowInsecureHttp?: boolean;
}

/** Real {@link EvidenceProvider} for the AKX flow. */
export class AkxEvidenceProvider implements EvidenceProvider {
  readonly #enclaveKeyUrl: string;
  readonly #attestationJsonUrl: string;
  readonly #fetch: typeof fetch;
  readonly #timeoutMs: number;

  constructor(options: AkxEvidenceProviderOptions) {
    if (!options.akxServerUrl && !options.enclaveKeyUrl) {
      throw new AttestationVerificationError(
        'obtain-evidence',
        'AkxEvidenceProvider requires `akxServerUrl` (or an `enclaveKeyUrl` override)',
      );
    }
    if (!options.attestationHost && !options.attestationJsonUrl) {
      throw new AttestationVerificationError(
        'obtain-evidence',
        'AkxEvidenceProvider requires `attestationHost` (or an `attestationJsonUrl` override)',
      );
    }
    const insecure = { allowInsecureHttp: options.allowInsecureHttp === true };
    this.#enclaveKeyUrl = options.enclaveKeyUrl
      ? requireHttpsUrl(options.enclaveKeyUrl, 'enclaveKeyUrl', 'obtain-evidence', insecure)
      : `${requireHttpsUrl(options.akxServerUrl, 'akxServerUrl', 'obtain-evidence', insecure)}/enclave-key`;
    this.#attestationJsonUrl = options.attestationJsonUrl
      ? requireHttpsUrl(options.attestationJsonUrl, 'attestationJsonUrl', 'obtain-evidence', insecure)
      : `https://${requireHostname(options.attestationHost!, 'attestationHost', 'obtain-evidence')}/attestation.json`;
    const defaultFetch = globalThis.fetch;
    this.#fetch =
      options.fetchImpl ?? (defaultFetch ? defaultFetch.bind(globalThis) : defaultFetch);
    this.#timeoutMs = options.requestTimeoutMs ?? 30_000;
  }

  /** Constructs a provider from the shared {@link VerifierConfig}. */
  static fromConfig(
    config: Pick<VerifierConfig, 'akxServerUrl' | 'attestationHost'>,
    options: Omit<AkxEvidenceProviderOptions, 'akxServerUrl' | 'attestationHost' | 'allowInsecureHttp'> = {},
  ): AkxEvidenceProvider {
    if (!config.akxServerUrl) {
      throw new AttestationVerificationError(
        'obtain-evidence',
        'VerifierConfig.akxServerUrl is required for the AKX evidence provider',
      );
    }
    return new AkxEvidenceProvider({
      akxServerUrl: config.akxServerUrl,
      attestationHost: config.attestationHost,
      ...options,
    });
  }

  /**
   * The `nonce` is stored on the evidence but not sent: the epoch attestation
   * is cached across clients and cannot bind it (see the field's doc on
   * {@link AttestationEvidence}).
   */
  async obtainEvidence(nonce: HexString): Promise<AttestationEvidence> {
    const [enclaveKey, attestationJson] = await Promise.all([
      this.#fetchEnclaveKey(),
      this.#getJson<AttestationJsonWire>(this.#attestationJsonUrl).then(parseAttestationJsonWire),
    ]);
    return { nonce, ...enclaveKey, attestationJson };
  }

  async #fetchEnclaveKey(): Promise<
    Pick<AttestationEvidence, 'snpResponse' | 'tpmQuote'> & {
      enclaveKey: NonNullable<AttestationEvidence['enclaveKey']>;
    }
  > {
    const body = await this.#getJson<EnclaveKeyWireResponse>(this.#enclaveKeyUrl);

    const epoch = body.epoch;
    if (typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || epoch < 0) {
      throw new AttestationVerificationError(
        'obtain-evidence',
        `enclave-key 'epoch' is not a non-negative integer: ${String(epoch)}`,
      );
    }
    if (typeof body.epochPublic !== 'string' || typeof body.attestation !== 'string') {
      throw new AttestationVerificationError(
        'obtain-evidence',
        "enclave-key response is missing 'epochPublic' or 'attestation'",
      );
    }
    const epochPublic = decode(body.epochPublic, 'epochPublic');
    if (epochPublic.length !== EPOCH_PUBLIC_LENGTH) {
      throw new AttestationVerificationError(
        'obtain-evidence',
        `enclave-key 'epochPublic' is ${epochPublic.length} bytes, expected ${EPOCH_PUBLIC_LENGTH}`,
      );
    }

    let rawAttestation: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(new TextDecoder().decode(decode(body.attestation, 'attestation')));
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('not a JSON object');
      }
      rawAttestation = parsed as Record<string, unknown>;
    } catch (cause) {
      throw new AttestationVerificationError(
        'obtain-evidence',
        "enclave-key 'attestation' is not a base64-encoded JSON object",
        { cause },
      );
    }

    return {
      ...parseRawSnpWireResponse(rawAttestation as RawSnpWireResponse),
      enclaveKey: { epoch, epochPublic, rawAttestation },
    };
  }

  async #getJson<T>(url: string): Promise<T> {
    let response: Response;
    try {
      response = await this.#fetch(url, { signal: AbortSignal.timeout(this.#timeoutMs) });
    } catch (cause) {
      throw new AttestationVerificationError('obtain-evidence', `failed to reach ${url}`, {
        cause,
      });
    }
    if (!response.ok) {
      throw new AttestationVerificationError(
        'obtain-evidence',
        `${url} returned HTTP ${response.status}`,
      );
    }
    try {
      return (await response.json()) as T;
    } catch (cause) {
      throw new AttestationVerificationError(
        'obtain-evidence',
        `failed to parse JSON from ${url}`,
        { cause },
      );
    }
  }
}

function decode(b64: string, field: string): Uint8Array {
  try {
    return base64ToBytes(b64);
  } catch (cause) {
    throw new AttestationVerificationError(
      'obtain-evidence',
      `enclave-key field '${field}' is not valid base64`,
      { cause },
    );
  }
}
