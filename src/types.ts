/**
 * Domain types for the Proof Server × Temenos attestation verification flow.
 *
 * Terminology follows the design document "Proof Server × Temenos:
 * Attestation Verification Flow (Lace)" and temenos-warden#47.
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
 * the Temenos attestation server built with ATTESTATION_MODE=raw-sev-snp.
 */
export interface RawSnpAttestationResponse {
  /** Raw 1184-byte AMD SEV-SNP attestation report. */
  report: Uint8Array;
  /**
   * VCEK leaf certificate as returned by the VM (sourced from Azure THIM).
   * Trusted only as a leaf: it must chain to the AMD ARK/ASK certificates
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
  /** The fresh client-generated nonce this evidence was requested with. */
  nonce: HexString;
  snpResponse: RawSnpAttestationResponse;
  attestationJson: AttestationJson;
  /**
   * TPM quote material produced by the vTPM, as included in the raw-mode
   * attestation server response (the `msg`/`sig`/`pcr` fields).
   */
  tpmQuote: TpmQuote;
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

/** PCR indices packed into the on-chain measurement record. */
export const REGISTERED_PCR_INDICES = [0, 1, 2, 3, 4, 12, 13, 15] as const;

// ---------------------------------------------------------------------------
// Phase 2 — expected values from the ledger
// ---------------------------------------------------------------------------

/**
 * Measurement record written on-chain by the Warden at registration (P5).
 * This is the source of expected values for Lace — never the Warden itself.
 */
export interface MeasurementRecord {
  dappId: string;
  /** Raw SNP report captured at registration. */
  snpReport: Uint8Array;
  /** Expected launch measurement (48-byte SHA-384, hex). */
  launchMeasurement: HexString;
  /** Expected image id. */
  imageId: HexString;
  /** Minimum acceptable microcode SVN. */
  minMicrocodeSvn: number;
  /** Minimum acceptable SNP firmware SVN. */
  minSnpFwSvn: number;
  /** Golden PCR values for indices [0,1,2,3,4,12,13,15]. */
  pcrs: PcrBank;
  /** Registered dm-verity root hash of the app disk. */
  applicationDiskRoothash: HexString;
  /** Registered policy (security intent, e.g. debug-allowed: false). */
  policy: AttestationPolicy;
}

export interface AttestationPolicy {
  debugAllowed: boolean;
  /** Additional policy fields from policy.json, kept open for now. */
  [key: string]: unknown;
}

export interface RevocationStatus {
  revoked: boolean;
  reason?: string;
}

export interface ExpectedValues {
  record: MeasurementRecord;
  revocation: RevocationStatus;
}

// ---------------------------------------------------------------------------
// Phase 3 — local verification (rooted in AMD)
// ---------------------------------------------------------------------------

/**
 * The individual checks performed during local verification, in the order
 * defined by step 3 of the design document.
 */
export type LocalCheckId =
  /** 3.1 SNP report signature → VCEK → shipped AMD ARK/ASK. */
  | 'snp-signature-chain'
  /** 3.2(a) report_data[0..32] == SHA-256(raw runtime_data bytes). */
  | 'report-data-binding'
  /** 3.2(b) user-data in runtime_data == SHA-256 of canonical nonce encoding. */
  | 'nonce-freshness'
  /** 3.2(c) AK public key extracted exclusively from runtime_data["keys"] (kid HCLAkPub). */
  | 'ak-extraction'
  /** 3.3 launch measurement, imageId, SVNs, debug bits vs the on-chain record. */
  | 'report-fields-vs-record'
  /** 3.4 TPM quote signature verifies against the AK from runtime data. */
  | 'tpm-quote-signature'
  /** 3.4 quote's PCR digest covers the returned PCR bank. */
  | 'tpm-quote-pcr-digest'
  /** 3.5 PCR 0–4 equal the on-chain record. */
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
  /** Identifier of the on-chain verification record written by the call, if any. */
  onChainRecordId?: string;
  detail?: string;
}

// ---------------------------------------------------------------------------
// Phase 5/6 — channel binding and proving
// ---------------------------------------------------------------------------

/**
 * A TLS connection to the proof-server API hostname whose presented
 * certificate's SPKI matches the attested pin (verified inside PCR15). The
 * pin is fixed for the lifetime of this channel.
 */
export interface BoundChannel {
  /** SPKI SHA-256 the channel is pinned to (from attestation.json, PCR15-verified). */
  pinnedSpkiSha256: HexString;
  /**
   * Whether the pinned SPKI still matches the connection's certificate.
   * Returns false after the cert rotates (e.g. VM reboot / renewal) — the
   * signal to re-run phases 1–5.
   */
  isUsable(): Promise<boolean>;
  /** POST /prove over the pinned connection (never /prove-tx). */
  prove(request: ProveRequest): Promise<ProveResponse>;
  close(): Promise<void>;
}

export interface ProveRequest {
  /** Opaque proving payload; Lace owns this shape. */
  body: Uint8Array;
  headers?: Record<string, string>;
}

export interface ProveResponse {
  status: number;
  body: Uint8Array;
  headers?: Record<string, string>;
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

export type PhaseEvent =
  | { phase: VerificationPhase; status: 'started' }
  | { phase: VerificationPhase; status: 'completed'; detail?: string }
  | { phase: VerificationPhase; status: 'failed'; error: Error };

export type PhaseListener = (event: PhaseEvent) => void;

/**
 * Static configuration; trust anchors here are shipped in Lace, never fetched.
 *
 * Two kinds of fields live here: those the `AttestationVerifier` orchestrator
 * reads directly (`dappId`, `amdRootCertificates`, `proofServerApiUrl`,
 * `sessionTtlMs`), and those that are inputs for constructing the phase
 * dependencies — consumed by the corresponding provider factory (e.g.
 * `RawSnpEvidenceProvider.fromConfig` reads `attestationHost`), not by the
 * orchestrator itself. Build your dependencies from this same config so the
 * two never diverge.
 */
export interface VerifierConfig {
  /**
   * Temenos attestation host, e.g. "attestation.<domain>". The evidence
   * provider derives both endpoints from it — `https://<host>/tee_attestation`
   * and `https://<host>/attestation.json` (see `RawSnpEvidenceProvider.fromConfig`).
   */
  attestationHost: string;
  /** Proof-server API base URL (Caddy API hostname → :6300). */
  proofServerApiUrl: string;
  /** Warden base URL (input for the WardenClient). */
  wardenUrl: string;
  /** The proof server's dapp id on the attestation contract. */
  dappId: string;
  /** Attestation contract address (input for the LedgerClient). */
  attestationContractAddress: string;
  /** Indexer endpoint used to query the attestation contract (input for the LedgerClient). */
  indexerUrl: string;
  /** AMD KDS root certificates (ARK/ASK), shipped in the Lace binary. */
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
