import { AttestationVerificationError } from '../../errors.js';
import type { AttestationEvidence, VerifierConfig, WardenVerdict } from '../../types.js';
import type { WardenClient } from '../warden.js';

/**
 * Phase 4 — Warden verification (defense-in-depth). POSTs the session evidence
 * to the Warden's `/dapps/verify_attestation` and maps the answer to a
 * WardenVerdict. Strictly additive: Lace's trust is rooted in phase-3's local
 * AMD-rooted verification, never in the Warden's answer.
 */

export interface RealWardenClientOptions {
  /** Warden base URL, e.g. "https://warden.<domain>". */
  wardenUrl: string;
  /**
   * Fetch implementation. Defaults to a bound `globalThis.fetch`. To pin the
   * Warden's TLS certificate (VerifierConfig.wardenTlsCertificate), supply a
   * fetch bound to a transport that enforces the pin — the same transport hook
   * as phase 5. Plain fetch validates the Warden cert against system roots.
   */
  fetchImpl?: typeof fetch;
}

/** Shape of the Warden's 202 verify_attestation response we consume. */
interface VerifyAttestationResponse {
  verified?: boolean;
  call_id?: string;
  verification_recording?: { job_id?: string; status_url?: string };
  error?: string;
}

export class RealWardenClient implements WardenClient {
  readonly #verifyUrl: string;
  readonly #fetch: typeof fetch;

  constructor(options: RealWardenClientOptions) {
    this.#verifyUrl = `${options.wardenUrl.replace(/\/+$/, '')}/dapps/verify_attestation`;
    const defaultFetch = globalThis.fetch;
    this.#fetch =
      options.fetchImpl ?? (defaultFetch ? defaultFetch.bind(globalThis) : defaultFetch);
  }

  /** Builds a client from the shared config (single-sourced Warden URL). */
  static fromConfig(
    config: Pick<VerifierConfig, 'wardenUrl'>,
    options: { fetchImpl?: typeof fetch } = {},
  ): RealWardenClient {
    const opts: RealWardenClientOptions = { wardenUrl: config.wardenUrl };
    if (options.fetchImpl) opts.fetchImpl = options.fetchImpl;
    return new RealWardenClient(opts);
  }

  async verifyAttestation(
    registrationId: string,
    evidence: AttestationEvidence,
  ): Promise<WardenVerdict> {
    const body = {
      dapp_id: registrationId,
      tee_attestation: reconstructTeeAttestation(evidence),
      nonce: evidence.nonce,
      payload: {},
    };

    let response: Response;
    try {
      response = await this.#fetch(this.#verifyUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
    } catch (cause) {
      throw new AttestationVerificationError(
        'warden-verify',
        `failed to reach the Warden at ${this.#verifyUrl}`,
        { cause },
      );
    }

    let parsed: VerifyAttestationResponse = {};
    try {
      parsed = (await response.json()) as VerifyAttestationResponse;
    } catch {
      /* keep parsed = {} — a non-JSON body is reflected in the detail below */
    }

    if (!response.ok || parsed.verified !== true) {
      const detail = parsed.error ?? `Warden returned HTTP ${response.status}`;
      return { verified: false, detail };
    }

    const recordId = parsed.verification_recording?.job_id ?? parsed.call_id;
    const verdict: WardenVerdict = { verified: true };
    if (recordId) verdict.onChainRecordId = recordId;
    verdict.detail = 'Warden verified the attestation';
    return verdict;
  }
}

/** Standard base64 (matches the server's BASE64_STANDARD encoding). */
function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
}

/**
 * Rebuilds the raw `tee_attestation` object from the parsed evidence, in the
 * shape the Warden's raw-SEV-SNP verify path expects. The Warden hashes and
 * re-verifies whatever it receives, so re-encoding the parsed bytes is faithful
 * for verification (the exact JSON layout only affects the Warden's own
 * attestation_hash commitment).
 */
function reconstructTeeAttestation(evidence: AttestationEvidence): Record<string, unknown> {
  const { snpResponse, tpmQuote } = evidence;
  return {
    version: '1',
    attestation: {
      mode: 'raw_sev_snp',
      evidence: {
        report: toBase64(snpResponse.report),
        vcek: snpResponse.vcek,
        runtime_data: toBase64(snpResponse.runtimeData),
      },
    },
    msg: toBase64(tpmQuote.message),
    sig: toBase64(tpmQuote.signature),
    pcr: toBase64(tpmQuote.pcr),
  };
}
