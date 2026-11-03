import { AttestationVerificationError } from '../../errors.js';
import { bytesToBase64 } from '../../pcr15.js';
import type { AttestationEvidence, VerifierConfig, WardenVerdict } from '../../types.js';
import { requireHttpsUrl } from '../../url.js';
import type { WardenClient } from '../warden.js';

/**
 * Phase 4 — Warden verification (defense-in-depth). POSTs the session evidence
 * to the Warden's `POST /dapps/verify_attestation` and maps the answer to a
 * WardenVerdict. Strictly additive: Lace's trust is rooted in phase-3's local
 * AMD-rooted verification, never in the Warden's answer.
 *
 * What the Warden checks (veritee-warden `main`, Sep 2026): the SNP report
 * chain and measurements, the PCR bundle and application root hash against
 * the registration named by `dapp_id`, and — only when a `nonce` is supplied —
 * the nonce/payload binding in `report_data`. It records every decision
 * (approved or rejected) as an off-chain verification record that is anchored
 * on-chain per batch; the response carries the recording job, not a record
 * id. The Warden signs nothing: its Schnorr surface was removed.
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

/**
 * Shape of the Warden's `verify_attestation` response we consume.
 *  - 202 `{ verified: true, dapp_id, call_id, payload, [nonce], [webserver_rootca],
 *           verification_recording: { status: "queued", job_id, status_url } }`
 *  - 4xx/5xx `{ error, [verification_recording] }` — 404 unknown registration,
 *    410 revoked, 400 verification failure (all also recorded as rejections).
 */
interface VerifyAttestationResponse {
  verified?: boolean;
  call_id?: string;
  verification_recording?: { job_id?: string; status_url?: string; status?: string };
  error?: string;
}

export class RealWardenClient implements WardenClient {
  readonly #verifyUrl: string;
  readonly #fetch: typeof fetch;

  constructor(options: RealWardenClientOptions) {
    this.#verifyUrl = `${requireHttpsUrl(options.wardenUrl, 'wardenUrl', 'warden-verify')}/dapps/verify_attestation`;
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
    const body = buildVerifyRequestBody(registrationId, evidence);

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

    const verdict: WardenVerdict = { verified: true };
    const jobId = parsed.verification_recording?.job_id;
    if (jobId) verdict.recordingJobId = jobId;
    if (parsed.call_id) verdict.callId = parsed.call_id;
    verdict.detail = 'Warden verified the attestation';
    return verdict;
  }
}

/**
 * Builds the `VerifyAttestationRequest` (`{ dapp_id, tee_attestation, nonce?,
 * payload }`). Two shapes:
 *  - classic: `tee_attestation` is reconstructed from the parsed evidence and
 *    `nonce` is sent — the Warden recomputes the nonce/payload binding in
 *    `report_data` ("[9/10] nonce/payload binding").
 *  - AKX (evidence.enclaveKey present): the served bundle is forwarded
 *    VERBATIM with no nonce. The epoch attestation binds
 *    `H("temenos-akx-v1" ‖ epoch ‖ pk_e)` — not a client nonce — and the
 *    Warden has no field to receive that expectation (an earlier
 *    `expected_report_data` was never part of its request model and was
 *    silently dropped), so it explicitly skips the binding check and verifies
 *    measurements only. The epoch-key binding is enforced locally in phase 3
 *    (`epoch-key-binding`), which is where Lace's trust lives anyway.
 */
function buildVerifyRequestBody(
  registrationId: string,
  evidence: AttestationEvidence,
): Record<string, unknown> {
  if (evidence.enclaveKey) {
    return {
      dapp_id: registrationId,
      tee_attestation: evidence.enclaveKey.rawAttestation,
      payload: {},
    };
  }
  return {
    dapp_id: registrationId,
    tee_attestation: reconstructTeeAttestation(evidence),
    nonce: evidence.nonce,
    payload: {},
  };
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
        report: bytesToBase64(snpResponse.report),
        vcek: snpResponse.vcek,
        runtime_data: bytesToBase64(snpResponse.runtimeData),
      },
    },
    msg: bytesToBase64(tpmQuote.message),
    sig: bytesToBase64(tpmQuote.signature),
    pcr: bytesToBase64(tpmQuote.pcr),
  };
}
