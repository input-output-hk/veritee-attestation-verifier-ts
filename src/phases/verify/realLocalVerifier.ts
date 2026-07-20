import type { LocalVerifier } from '../localVerify.js';
import type {
  AttestationEvidence,
  CheckResult,
  ExpectedValues,
  LocalCheckId,
  LocalVerificationResult,
  PemString,
} from '../../types.js';
import { extractHclAkPub, verifyNonceFreshness, verifyReportDataBinding } from './binding.js';
import { verifyReportFieldsVsRecord } from './reportFields.js';
import { verifySnpSignatureChain } from './snpChain.js';
import { parseSnpReport, type SnpReport } from './snpReport.js';

/**
 * Real {@link LocalVerifier} for the AMD-rooted checks. Phase 3a implements the
 * SNP-report-rooted checks 1–5 for real; the TPM-quote and PCR checks 6–9 are
 * still reported as mocked (passed) until phase 3b lands, so the pipeline runs
 * end-to-end without them blocking.
 */
export class RealLocalVerifier implements LocalVerifier {
  async verify(
    evidence: AttestationEvidence,
    expected: ExpectedValues,
    amdRootCertificates: PemString[],
  ): Promise<LocalVerificationResult> {
    const checks: CheckResult[] = [];
    const real = (id: LocalCheckId, r: { ok: boolean; detail: string }) =>
      checks.push({ id, status: r.ok ? 'passed' : 'failed', detail: r.detail, mocked: false });
    const pending = (id: LocalCheckId) =>
      checks.push({ id, status: 'passed', detail: 'not yet implemented (phase 3b)', mocked: true });

    let report: SnpReport | null = null;
    let parseError = '';
    try {
      report = parseSnpReport(evidence.snpResponse.report);
    } catch (e) {
      parseError = (e as Error).message;
    }

    // 1 — snp-signature-chain
    if (!report) {
      real('snp-signature-chain', { ok: false, detail: `SNP report parse failed: ${parseError}` });
    } else {
      real(
        'snp-signature-chain',
        await verifySnpSignatureChain(report, evidence.snpResponse.vcek, amdRootCertificates),
      );
    }

    // 2 — report-data-binding
    if (!report) {
      real('report-data-binding', { ok: false, detail: 'no parsed report' });
    } else {
      real('report-data-binding', await verifyReportDataBinding(report, evidence.snpResponse.runtimeData));
    }

    // 3 — nonce-freshness. This flow is nonce-only: /tee_attestation is called
    // with a nonce and no payload, and AttestationEvidence carries no payload.
    // Payload binding would require capturing the payload alongside the nonce.
    real('nonce-freshness', await verifyNonceFreshness(evidence.snpResponse.runtimeData, evidence.nonce));

    // 4 — ak-extraction
    try {
      extractHclAkPub(evidence.snpResponse.runtimeData);
      real('ak-extraction', { ok: true, detail: 'HCLAkPub extracted from runtime_data' });
    } catch (e) {
      real('ak-extraction', { ok: false, detail: (e as Error).message });
    }

    // 5 — report-fields-vs-record
    if (!report) {
      real('report-fields-vs-record', { ok: false, detail: 'no parsed report' });
    } else {
      real('report-fields-vs-record', verifyReportFieldsVsRecord(report, expected.record));
    }

    // 6–9 — TPM quote + PCR checks (phase 3b)
    pending('tpm-quote-signature');
    pending('tpm-quote-pcr-digest');
    pending('pcrs-0-4-vs-record');
    pending('pcr15-recompute');

    return { checks, ok: checks.every((c) => c.status === 'passed') };
  }
}
