// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * Domain types for the Proof Server × Veritee attestation verification flow.
 *
 * Terminology follows the design document "Proof Server × Veritee:
 * Attestation Verification Flow (Lace)" and veritee-warden#47.
 */

/** Lowercase hex string, no 0x prefix. */
export type HexString = string;

/** PEM-encoded certificate (or certificate bundle). */
export type PemString = string;

/** The six runtime phases of the verification flow, in execution order. */
export type VerificationPhase =
  | 'obtain-evidence'
  | 'fetch-expected-values'
  | 'verify-locally'
  | 'warden-verify'
  | 'bind-channel'
  | 'prove';

export const VERIFICATION_PHASES: readonly VerificationPhase[] = [
  'obtain-evidence',
  'fetch-expected-values',
  'verify-locally',
  'warden-verify',
  'bind-channel',
  'prove',
];

// ---------------------------------------------------------------------------
// Phase 1 — evidence obtained from the VM
// ---------------------------------------------------------------------------

/**
 * Response of `GET https://<attestation-host>/tee_attestation?nonce=<nonce>` on
 * the Veritee attestation server built with ATTESTATION_MODE=raw-sev-snp.
 */
export interface RawSnpAttestationResponse {
  /** Raw 1184-byte AMD SEV-SNP attestation report. */
  report: Uint8Array;
  /**
   * VCEK leaf certificate as returned by the VM (sourced from Azure THIM).
   * Trusted only as a leaf: it must chain to the AMD ARK certificate
   * shipped in Lace — never to a chain that arrived with the response.
   */
  vcek: PemString;
  /**
   * Raw HCL runtime-data bytes (JSON). Bound to the SNP report via
   * report_data = SHA-256(runtime_data); carries the HCLAkPub key and the
   * user-data field that proves nonce freshness.
   */
  runtimeData: Uint8Array;
}

/**
 * The subset of attestation.json (Caddy attestation hostname) that raw mode
 * consumes. The real file also carries `cert_chain` and `quote` (the Azure
 * vTPM-rooted attestation path); those are ignored here because raw mode
 * roots trust in AMD via the SNP report and the HCLAkPub in runtime_data.
 */
export interface AttestationJson {
  /**
   * Static attestation document version. Absent on legacy deployments; "1"
   * since the generator added domain separation to the PCR15 TLS-evidence
   * hash (`temenos-tls-spki-v1\0` prefix) — the pcr15-recompute check keys
   * off its presence.
   */
  version?: string;
  /**
   * TLS channel-binding descriptor. Since the servers moved to publicly-valid
   * (Let's Encrypt) certificates, binding is by SPKI public-key pin rather
   * than by an ephemeral root CA: the pin(s) here are sealed into PCR15, and
   * phase 5 confirms the connection's cert SPKI matches. See {@link WebserverTls}.
   */
  webserverTls: WebserverTls;
  /** dm-verity root hash of the proof-server app disk. */
  applicationDiskRoothash: HexString;
}

/** The `webserver_tls` object from attestation.json (SPKI-pinning mode). */
export interface WebserverTls {
  /** Binding mode; currently always "spki". */
  mode: string;
  /** Internal Caddy host the pin was measured against. */
  connectHost: string;
  /** Internal Caddy port the pin was measured against. */
  connectPort: number;
  /** Per-role endpoint descriptors (e.g. "attestation", "api"). */
  endpoints: Record<string, WebserverTlsEndpoint>;
}

export interface WebserverTlsEndpoint {
  /** Public hostname of this endpoint. */
  host: string;
  /** SHA-256 of the endpoint certificate's SubjectPublicKeyInfo (hex). */
  spkiSha256: HexString;
}

/** Everything gathered in phase 1 for a single verification session. */
export interface AttestationEvidence {
  /**
   * The fresh client-generated nonce this evidence was requested with. In the
   * AKX flow ({@link AttestationEvidence.enclaveKey} present) the attestation
   * is epoch-cached and does not bind this nonce — freshness moves to the
   * per-session `nonce_c` in the signed handshake transcript (phase 5).
   */
  nonce: HexString;
  snpResponse: RawSnpAttestationResponse;
  attestationJson: AttestationJson;
  /**
   * TPM quote material produced by the vTPM, as included in the raw-mode
   * attestation server response (the `msg`/`sig`/`pcr` fields).
   */
  tpmQuote: TpmQuote;
  /**
   * AKX epoch key served alongside the attestation (`GET /enclave-key`,
   * veritee-vm PR #16). Present iff the evidence came from the attested-channel
   * flow; switches phase 3's freshness check from `nonce-freshness` to
   * `epoch-key-binding` and phase 5 from SPKI pinning to the AKX handshake.
   */
  enclaveKey?: EnclaveKeyEvidence;
}

/** The epoch-tier key material from `GET /enclave-key` (AKX flow). */
export interface EnclaveKeyEvidence {
  /** Epoch counter the key belongs to (incremented per boot / rotation). */
  epoch: number;
  /** 32-byte Ed25519 epoch public key (`pk_e`). */
  epochPublic: Uint8Array;
  /**
   * The attestation bundle exactly as served (parsed `ResponseStruct` JSON).
   * Forwarded verbatim to the Warden in phase 4 so its `attestation_hash`
   * commitment covers the very bytes the enclave produced.
   */
  rawAttestation: Record<string, unknown>;
}

export interface TpmQuote {
  /** TPMS_ATTEST structure, raw bytes (the `msg` field). */
  message: Uint8Array;
  /** Signature over `message` by the HCL AK (the `sig` field). */
  signature: Uint8Array;
  /**
   * Raw `tpm2_quote` PCR blob (the `pcr` field), exactly as received. Phase 1
   * carries it verbatim; parsing it into a per-index bank and matching it
   * against the quote's pcrDigest is phase-3 work (LocalVerifier).
   */
  pcr: Uint8Array;
}

/** PCR index → SHA-256 PCR value. */
export type PcrBank = Partial<Record<number, HexString>>;

/**
 * PCR indices packed into the on-chain record's `extra_pcrs` (Bytes<224> =
 * 7 × 32). PCR15 is NOT stored — it is per-boot dynamic and recomputed in
 * phase 3 from attestation.json.
 */
export const REGISTERED_PCR_INDICES = [0, 1, 2, 3, 4, 12, 13] as const;

// ---------------------------------------------------------------------------
// Phase 2 — expected values from the ledger
// ---------------------------------------------------------------------------

/**
 * A registration's measurement record, decoded from the on-chain `Attestation`
 * struct in the schema-1 OS registry. This — not the Warden — is
 * the source of expected values for Lace.
 */
export interface MeasurementRecord {
  /** 32-byte on-chain entry id (hex) — the key in the `attestations` map. */
  registrationId: HexString;
  /**
   * SHA-256 of the dapp's temenos_app_key (hex), from `app_details`. Groups an
   * application's registrations; Lace ships this baked in and looks up by it.
   */
  applicationId: HexString;
  /** On-chain record version. */
  version: number;
  /** When this registration was written on-chain (ms since epoch). */
  issuedAt: number;
  /** Expected policy parsed from the on-chain `attestation` blob. */
  policy: AttestationPolicy;
  /** Golden PCR values for indices [0,1,2,3,4,12,13] (PCR15 is dynamic). */
  pcrs: PcrBank;
  /** Registered dm-verity root hash of the app disk (`application_root_hash`). */
  applicationDiskRoothash: HexString;
  /** SHA-256 of the policy document (`maa_hash`). */
  policyHash: HexString;
  /** SHA-256 of the PCRs document (`pcrs_hash`). */
  pcrsHash: HexString;
  /** SHA-256 of `app_details` (`app_hash`). */
  appHash: HexString;
  /**
   * Public URL the runtime attestation is fetched from, as written by the
   * Warden into `app_details.attestation_url`; empty on entries that predate
   * it. Informational only — the verifier fetches evidence from the baked
   * `attestationHost`, never from an on-chain URL.
   */
  attestationUrl: string;
  /**
   * TLS mode from `app_details.tls_mode`: "internal" | "acme" | "azure_vault";
   * empty on entries that predate it.
   */
  tlsMode: string;
  /** App metadata parsed from the on-chain `app_details` JSON. */
  appDetails: AppDetails;
  /** The raw `attestation` blob bytes exactly as stored on-chain. */
  attestationBlob: Uint8Array;
}

/**
 * Shape of the on-chain `attestation` blob. The contract stores different
 * envelopes across registrations, so consumers must not assume one:
 *  - `bare-policy`  — a hydrated policy JSON with top-level `launch_measurement`,
 *                     `imageId`, `microcode-svn`, `snpfw-svn` (older entries).
 *  - `raw-sev-snp`  — the raw tee_attestation response `{ attestation, msg, sig, … }`;
 *                     expected SNP values are derived by parsing the report in
 *                     phase 3, NOT read from a top-level policy.
 *  - `maa`          — a MAA envelope `{ maa_resp, … }`.
 *  - `unknown`      — anything else (including binary that isn't JSON).
 */
export type AttestationBlobFormat = 'bare-policy' | 'raw-sev-snp' | 'maa' | 'unknown';

/**
 * Expected values parsed from the on-chain `attestation` blob. The typed
 * fields are populated only for `format === 'bare-policy'`; for every other
 * format they are null (by design — see {@link AttestationBlobFormat}), and
 * `format` tells the consumer why, rather than leaving a silent gap. `raw`
 * always holds the parsed JSON (or `{}` if the blob isn't JSON).
 */
export interface AttestationPolicy {
  /** Which envelope the on-chain blob uses; determines where expected values live. */
  format: AttestationBlobFormat;
  /** Expected launch measurement (48-byte SHA-384, hex) — `launch_measurement`. */
  launchMeasurement: HexString | null;
  /** Expected image id — `imageId`. */
  imageId: HexString | null;
  /** Minimum acceptable microcode SVN — `microcode-svn`. */
  microcodeSvn: number | null;
  /** Minimum acceptable SNP firmware SVN — `snpfw-svn`. */
  snpfwSvn: number | null;
  /** The full policy JSON exactly as stored on-chain (or `{}` if not JSON). */
  raw: Record<string, unknown>;
}

/** App metadata from the on-chain `app_details` JSON. */
export interface AppDetails {
  name: string | null;
  description: string | null;
  deploymentUrl: string | null;
  applicationId: string | null;
  attestationDomainName: string | null;
  /** Public URL the runtime attestation is served from (`attestation_url`). */
  attestationUrl: string | null;
  /** The application's own service address (`address`), informational. */
  address: string | null;
  /** TLS mode the Warden registered: "internal" | "acme" | "azure_vault" (`tls_mode`). */
  tlsMode: string | null;
  publicKey: string | null;
  /** The full app_details JSON exactly as stored on-chain. */
  raw: Record<string, unknown>;
}

export interface RevocationStatus {
  revoked: boolean;
  /** On-chain revocation time (ms since epoch), when revoked. */
  revokedAt?: number;
  reason?: string;
}

/**
 * Where phase 2's expected values came from: the baked pointer contract and
 * the attestation ledger contract its `current` cell named at read time.
 */
export interface LedgerSource {
  pointerAddress: HexString;
  ledgerAddress: HexString;
  /** The pointer's `update_count` — how many ledger addresses it has named so far. */
  pointerUpdateCount: number;
}

export interface ExpectedValues {
  record: MeasurementRecord;
  revocation: RevocationStatus;
  /**
   * PCR indices, besides 0–4, that phase 3 must find in the quote and compare
   * to `record.pcrs`. The local pin sets `[12]`. Absent for a ledger record,
   * where only PCR 0–4 are compared.
   */
  requiredPcrIndices?: readonly number[];
  /** Set by `RealLedgerClient` (resolved through the pointer); absent from mocks. */
  ledger?: LedgerSource;
}

// ---------------------------------------------------------------------------
// Phase 3 — local verification (rooted in AMD)
// ---------------------------------------------------------------------------

/**
 * The individual checks performed during local verification, in the order
 * defined by step 3 of the design document.
 */
export type LocalCheckId =
  /** 3.1 SNP report signature → VCEK → shipped AMD ARK. */
  | 'snp-signature-chain'
  /** 3.2(a) report_data[0..32] == SHA-256(raw runtime_data bytes). */
  | 'report-data-binding'
  /** 3.2(b) user-data in runtime_data == SHA-256 of canonical nonce encoding. */
  | 'nonce-freshness'
  /**
   * 3.2(b') AKX flow only — user-data binds the epoch key instead of a client
   * nonce: SHA-256 of the canonical encoding of the fixed AKX nonce and
   * base64(report_data_for(epoch, pk_e)). Replaces `nonce-freshness`; per-run
   * freshness is provided by the signed `nonce_c` in the phase-5 handshake.
   */
  | 'epoch-key-binding'
  /** 3.2(c) AK public key extracted exclusively from runtime_data["keys"] (kid HCLAkPub). */
  | 'ak-extraction'
  /** 3.3 launch measurement, imageId, SVNs, debug bits vs the on-chain record. */
  | 'report-fields-vs-record'
  /** 3.4 TPM quote signature verifies against the AK from runtime data. */
  | 'tpm-quote-signature'
  /** 3.4 quote's PCR digest covers the returned PCR bank. */
  | 'tpm-quote-pcr-digest'
  /** 3.5 PCR 0–4, and any index in `requiredPcrIndices`, equal the expected record. */
  | 'pcrs-0-4-vs-record'
  /** 3.6 recomputed PCR15 from attestation.json matches the quoted PCR15. */
  | 'pcr15-recompute';

export const LOCAL_CHECK_IDS: readonly LocalCheckId[] = [
  'snp-signature-chain',
  'report-data-binding',
  'nonce-freshness',
  'ak-extraction',
  'report-fields-vs-record',
  'tpm-quote-signature',
  'tpm-quote-pcr-digest',
  'pcrs-0-4-vs-record',
  'pcr15-recompute',
];

/** The nine checks of the AKX flow: `nonce-freshness` → `epoch-key-binding`. */
export const AKX_LOCAL_CHECK_IDS: readonly LocalCheckId[] = LOCAL_CHECK_IDS.map((id) =>
  id === 'nonce-freshness' ? 'epoch-key-binding' : id,
);

export type CheckStatus = 'passed' | 'failed';

export interface CheckResult {
  id: LocalCheckId;
  status: CheckStatus;
  /** Human-readable detail, suitable for logs / a debug panel in Lace. */
  detail: string;
  /** True while the check is a mock/placeholder rather than a real verification. */
  mocked: boolean;
}

export interface LocalVerificationResult {
  checks: CheckResult[];
  /** True iff every check passed. */
  ok: boolean;
}

// ---------------------------------------------------------------------------
// Phase 4 — Warden defense-in-depth
// ---------------------------------------------------------------------------

/** Verdict from the Warden's POST /dapps/verify_attestation endpoint. */
export interface WardenVerdict {
  verified: boolean;
  /**
   * Id of the Warden job recording this decision as an off-chain verification
   * record (anchored on-chain per batch); pollable at `/jobs/{id}`. Absent when
   * the Warden returned no `verification_recording`.
   */
  recordingJobId?: string;
  /** The Warden's `call_id` for this verification, if returned. */
  callId?: string;
  detail?: string;
}

// ---------------------------------------------------------------------------
// Phase 5/6 — channel binding and proving
// ---------------------------------------------------------------------------

/**
 * The attested material a phase-5 channel is bound to. Two implementations
 * exist side by side while the deployment migrates:
 *  - `spki-pin`       — TLS SPKI pinning against the PCR15-attested pin from
 *                       attestation.json (`NodeTlsChannelBinder`).
 *  - `akx-epoch-key`  — the application-layer attested key exchange from
 *                       veritee-vm PR #16: the epoch Ed25519 key, already
 *                       bound by the verified attestation (`epoch-key-binding`
 *                       check), authenticates the session handshake
 *                       (`AkxChannelBinder`).
 */
export type ChannelBindingMaterial =
  | { kind: 'spki-pin'; spkiSha256: HexString }
  | { kind: 'akx-epoch-key'; epoch: number; epochPublic: Uint8Array };

/**
 * A channel to the proof server bound to attested material — either a TLS
 * connection whose certificate SPKI matches the attested pin, or an AKX
 * session whose handshake was signed by the attested epoch key. The binding
 * is fixed for the lifetime of this channel.
 */
export interface BoundChannel {
  /** The attested material this channel is bound to. */
  readonly binding: ChannelBindingMaterial;
  /**
   * SPKI SHA-256 the channel is pinned to. Present only for `spki-pin`
   * channels (convenience accessor for `binding.spkiSha256`).
   */
  readonly pinnedSpkiSha256?: HexString;
  /**
   * Whether the channel can still be used — the pinned SPKI still matches the
   * connection's certificate, or the AKX session is still established. False
   * (e.g. after a cert rotation / session drop) is the signal to re-run
   * phases 1–5.
   */
  isUsable(): Promise<boolean>;
  /**
   * The prove call: POST /prove over the pinned connection, or an AEAD record
   * tunneled through POST /proxy (AKX). Shorthand for
   * `request({ method: 'POST', path: '/prove', ... })`.
   */
  prove(request: ProveRequest): Promise<ProveResponse>;
  /**
   * Sends one HTTP request to the application over the bound channel: on the
   * pinned connection (SPKI), or as an AEAD record through POST /proxy (AKX).
   * On AKX the enclave forwards only paths in the deployment's measured
   * allowlist, and requests on one channel are sent one at a time, in call
   * order.
   */
  request(request: ChannelRequest): Promise<ChannelResponse>;
  close(): Promise<void>;
}

export interface ProveRequest {
  /** Opaque proving payload; Lace owns this shape. */
  body: Uint8Array;
  /** AKX forwards only Content-Type (default application/octet-stream). */
  headers?: Record<string, string>;
  /** Time allowed for this call, in ms. Defaults to the binder's timeout. */
  timeoutMs?: number;
}

export interface ProveResponse {
  status: number;
  body: Uint8Array;
  headers?: Record<string, string>;
}

/** HTTP methods the enclave-side proxy forwards. */
export const CHANNEL_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
export type ChannelMethod = (typeof CHANNEL_METHODS)[number];

/** One HTTP request to the application behind a bound channel. */
export interface ChannelRequest {
  /** Default `POST`. */
  method?: ChannelMethod;
  /** Absolute path on the application, e.g. `/check`. No query string or fragment. */
  path: string;
  /** Query parameters, in order. */
  query?: ReadonlyArray<readonly [string, string]>;
  /** Request payload. Default empty. */
  body?: Uint8Array;
  /** AKX forwards only Content-Type (default application/octet-stream). */
  headers?: Record<string, string>;
  /**
   * Time allowed for this request, in ms. Defaults to the binder's timeout.
   * On AKX it bounds the network call and not the wait behind earlier requests
   * on the same channel.
   */
  timeoutMs?: number;
}

/** The application's response: status, supported headers, and binary body. */
export type ChannelResponse = ProveResponse;

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

export type PhaseEvent =
  | { phase: VerificationPhase; status: 'started' }
  | { phase: VerificationPhase; status: 'completed'; detail?: string }
  | { phase: VerificationPhase; status: 'failed'; error: Error }
  /**
   * Per-check progress: emitted once for each local check as it settles,
   * between phase 3's 'started' and its terminal event, in the documented
   * check order ({@link LOCAL_CHECK_IDS} / {@link AKX_LOCAL_CHECK_IDS}), so a
   * checklist UI can animate the nine rows individually. On a failing run the
   * failing check's event (status 'failed' inside `check`) is delivered
   * before the pipeline throws `LocalCheckFailedError`. Additive: phase
   * events are unchanged and `report.localVerification` still carries the
   * full batch.
   */
  | { phase: 'verify-locally'; status: 'check'; check: CheckResult };

export type PhaseListener = (event: PhaseEvent) => void;

/**
 * Static configuration; trust anchors here are shipped in Lace, never fetched.
 *
 * Two kinds of fields live here: those the `AttestationVerifier` orchestrator
 * reads directly (`applicationId`, `amdRootCertificates`, `proofServerApiUrl`,
 * `sessionTtlMs`), and those that are inputs for constructing the phase
 * dependencies — consumed by the corresponding provider factory (e.g.
 * `RawSnpEvidenceProvider.fromConfig` reads `attestationHost`), not by the
 * orchestrator itself. Build your dependencies from this same config so the
 * two never diverge.
 */
export interface VerifierConfig {
  /**
   * Veritee attestation host, e.g. "attestation.<domain>". The evidence
   * provider derives both endpoints from it — `https://<host>/tee_attestation`
   * and `https://<host>/attestation.json` (see `RawSnpEvidenceProvider.fromConfig`).
   */
  attestationHost: string;
  /** Proof-server API base URL (Caddy API hostname → :6300). */
  proofServerApiUrl: string;
  /** Warden base URL (input for the WardenClient). */
  wardenUrl: string;
  /**
   * The application id (hex `SHA256(temenos_app_key)`) baked into Lace. Phase 2
   * resolves the latest non-revoked registration grouped under it on-chain.
   */
  applicationId: HexString;
  /**
   * Base URL of the AKX attested-channel endpoints (`/enclave-key`,
   * `/session`, `/session/complete`, `/proxy`), **HTTPS only**. The Veritee VM
   * exposes the attestation server solely through Caddy on 443 (plaintext
   * `:8000` is firewalled); on veritee-vm `main` the route is
   * `https://attestation.<domain>/tee_attestation`. Consumed by
   * `AkxEvidenceProvider` / `AkxChannelBinder`, which reject `http:`; leave
   * unset for the SPKI-pin flow.
   */
  akxServerUrl?: string;
  /**
   * Pointer contract address (input for the LedgerClient) — the single baked
   * on-chain constant. Phase 2 reads its `current` cell to find the attestation
   * ledger contract, so a ledger redeploy needs no Lace release. Resolution is
   * fail-closed: an unreadable pointer fails verification; nothing falls back
   * to a baked ledger address.
   */
  pointerContractAddress: string;
  /** Indexer GraphQL endpoint used to query the pointer and ledger contracts (LedgerClient). */
  indexerUrl: string;
  /**
   * AMD root certificates the SNP chain must terminate at — the ARK per
   * product line, shipped in the Lace binary. Use `AMD_ROOT_CERTIFICATES`
   * from this package (ARK-Milan + ARK-Genoa, KDS-sourced and fingerprint-
   * tested; see TRUST_ANCHORS.md). The ASK is not needed here: the VCEK bundle
   * supplies it and the chain verifier treats it as an intermediate only.
   */
  amdRootCertificates: PemString[];
  /** Pinned Warden TLS certificate (input for the WardenClient). */
  wardenTlsCertificate: PemString;
  /**
   * Session TTL in milliseconds. A verified session re-runs phases 1–5 when
   * the TTL elapses, even if the pinned SPKI still matches. Default: 1 hour.
   */
  sessionTtlMs?: number;
}

/** Aggregated outcome of one full run of phases 1–5. */
export interface VerificationReport {
  phases: PhaseEvent[];
  evidence: AttestationEvidence;
  expected: ExpectedValues;
  localVerification: LocalVerificationResult;
  wardenVerdict: WardenVerdict;
  /** Milliseconds-since-epoch timestamp at which the session was established. */
  establishedAt: number;
}
