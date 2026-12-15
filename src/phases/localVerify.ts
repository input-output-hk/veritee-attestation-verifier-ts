// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import type {
  AttestationEvidence,
  CheckResult,
  ExpectedValues,
  LocalVerificationResult,
  PemString,
} from '../types.js';

/**
 * Phase 3 — Verify locally (rooted in AMD).
 *
 * Runs the nine checks defined by `LocalCheckId`, in order:
 *
 *  1. snp-signature-chain    — SNP report signature → VCEK → shipped ARK.
 *                              The VCEK from the response is trusted only as
 *                              a leaf; never trust the chain it arrived with.
 *  2. report-data-binding    — report_data[0..32] == SHA-256(raw runtime_data).
 *  3. nonce-freshness        — user-data in runtime_data == hex SHA-256 of the
 *                              canonical { nonce, payload } encoding, zero-
 *                              padded to 64 bytes. A missing or unmatched
 *                              user-data is a HARD failure (the server still
 *                              allows nonce-less requests for dev convenience;
 *                              the client must enforce this).
 *  4. ak-extraction          — AK public key taken exclusively from
 *                              runtime_data["keys"] (kid HCLAkPub).
 *  5. report-fields-vs-record— launch measurement, imageId, microcode/SNP-fw
 *                              SVNs (>= registered minimums), debug-disabled
 *                              policy bits vs the on-chain record.
 *  6. tpm-quote-signature    — quote signature verifies against the AK from
 *                              runtime data (WebCrypto RSASSA-PKCS1-v1_5).
 *  7. tpm-quote-pcr-digest   — TPMS_ATTEST pcrDigest covers the returned bank.
 *  8. pcrs-0-4-vs-record     — PCR 0–4 equal the expected record; so does PCR 12 for a local pin.
 *  9. pcr15-recompute        — expected_pcr15 = extend(extend(extend(0^32,
 *                              app_disk_roothash), 0^32), SHA256(boundValue))
 *                              from attestation.json, with the roothash
 *                              cross-checked against the on-chain value. Since
 *                              the redeploy, the binding is the webserver_tls
 *                              SPKI pin rather than a root-CA PEM — exact input
 *                              to be confirmed here against the generator.
 *
 * Real implementation notes (Option B, pure TypeScript):
 *   - WebCrypto (crypto.subtle) for all signature verification;
 *   - a manual TPMS_ATTEST parser (DataView) per TPM 2.0 spec Part 2;
 *   - pkijs for X.509/ASN.1 (VCEK chain, AK certificate handling).
 */
export interface LocalVerifier {
  /**
   * Returns the per-check results. Returns (rather than throws) failed
   * checks so Lace can display the full checklist; the orchestrator throws
   * LocalCheckFailedError on the first failed check.
   *
   * @param onCheck optional progress callback, invoked once per check as it
   *   settles, in the documented order (including failed checks — the run
   *   continues through all checks). The orchestrator forwards these to the
   *   PhaseListener as `{ phase: 'verify-locally', status: 'check', check }`.
   */
  verify(
    evidence: AttestationEvidence,
    expected: ExpectedValues,
    amdRootCertificates: PemString[],
    onCheck?: (check: CheckResult) => void,
  ): Promise<LocalVerificationResult>;
}
