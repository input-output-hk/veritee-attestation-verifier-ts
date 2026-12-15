// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { computeExpectedPcr15, TLS_SPKI_EVIDENCE_DOMAIN } from '../../pcr15.js';
import type { LocalVerifier } from '../localVerify.js';
import type {
  AttestationEvidence,
  CheckResult,
  ExpectedValues,
  HexString,
  LocalCheckId,
  LocalVerificationResult,
  PemString,
  WebserverTls,
} from '../../types.js';
import {
  extractHclAkPub,
  verifyEpochKeyBinding,
  verifyNonceFreshness,
  verifyReportDataBinding,
  type HclAkPub,
} from './binding.js';
import { verifyReportFieldsVsRecord } from './reportFields.js';
import { verifySnpSignatureChain } from './snpChain.js';
import { parseSnpReport, type SnpReport } from './snpReport.js';
import { parseTpmsAttest, verifyPcrBank, verifyTpmQuoteSignature } from './tpmQuote.js';

/** PCR indices always compared against the expected record (PCR15 is checked separately). */
const STATIC_PCR_INDICES = [0, 1, 2, 3, 4] as const;

/** Real {@link LocalVerifier} — the nine AMD-rooted checks (issue #3). */
export class RealLocalVerifier implements LocalVerifier {
  async verify(
    evidence: AttestationEvidence,
    expected: ExpectedValues,
    amdRootCertificates: PemString[],
    onCheck?: (check: CheckResult) => void,
  ): Promise<LocalVerificationResult> {
    const checks: CheckResult[] = [];
    const real = (id: LocalCheckId, r: { ok: boolean; detail: string }) => {
      const check: CheckResult = { id, status: r.ok ? 'passed' : 'failed', detail: r.detail, mocked: false };
      checks.push(check);
      onCheck?.(check);
    };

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

    // 3 — the freshness/binding check depends on the flow. AKX evidence
    // (epoch-cached attestation from /enclave-key) binds the epoch key; the
    // per-run freshness is the signed nonce_c in phase 5's handshake. Classic
    // evidence binds the client nonce directly (nonce-only: /tee_attestation
    // is called with a nonce and no payload).
    if (evidence.enclaveKey) {
      real(
        'epoch-key-binding',
        await verifyEpochKeyBinding(
          evidence.snpResponse.runtimeData,
          evidence.enclaveKey.epoch,
          evidence.enclaveKey.epochPublic,
        ),
      );
    } else {
      real('nonce-freshness', await verifyNonceFreshness(evidence.snpResponse.runtimeData, evidence.nonce));
    }

    // 4 — ak-extraction
    let ak: HclAkPub | null = null;
    try {
      ak = extractHclAkPub(evidence.snpResponse.runtimeData);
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

    // 6 — tpm-quote-signature (against the HCLAkPub from check 4)
    if (!ak) {
      real('tpm-quote-signature', { ok: false, detail: 'no HCLAkPub available' });
    } else {
      real(
        'tpm-quote-signature',
        await verifyTpmQuoteSignature(evidence.tpmQuote.message, evidence.tpmQuote.signature, ak),
      );
    }

    // 7 — tpm-quote-pcr-digest: parse the quote + PCR bank and prove the bank is
    // the one the AK signed. The verified bank feeds checks 8 and 9.
    let bank: Map<number, HexString> | null = null;
    try {
      const attest = parseTpmsAttest(evidence.tpmQuote.message);
      const result = await verifyPcrBank(attest, evidence.tpmQuote.pcr);
      real('tpm-quote-pcr-digest', result);
      if (result.ok && result.bank) bank = result.bank;
    } catch (e) {
      real('tpm-quote-pcr-digest', { ok: false, detail: (e as Error).message });
    }

    // 8 — pcrs-0-4-vs-record: PCR 0–4, plus any index the expected values
    // require (the local pin requires PCR 12).
    real(
      'pcrs-0-4-vs-record',
      compareStaticPcrs(bank, expected.record.pcrs, expected.requiredPcrIndices ?? []),
    );

    // 9 — pcr15-recompute
    real('pcr15-recompute', await verifyPcr15(bank, evidence, expected));

    return { checks, ok: checks.every((c) => c.status === 'passed') };
  }
}

function compareStaticPcrs(
  bank: Map<number, HexString> | null,
  recordPcrs: Partial<Record<number, HexString>>,
  requiredIndices: readonly number[],
): { ok: boolean; detail: string } {
  if (!bank) return { ok: false, detail: 'no verified PCR bank (pcr-digest check failed)' };
  const extra = requiredIndices.filter((idx) => !(STATIC_PCR_INDICES as readonly number[]).includes(idx));
  for (const idx of [...STATIC_PCR_INDICES, ...extra]) {
    const quoted = bank.get(idx);
    const expected = recordPcrs[idx];
    if (!quoted) return { ok: false, detail: `quote is missing PCR${idx}` };
    if (!expected) return { ok: false, detail: `expected record is missing PCR${idx}` };
    if (quoted.toLowerCase() !== expected.toLowerCase()) {
      return { ok: false, detail: `PCR${idx} mismatch (quoted ${quoted}, record ${expected})` };
    }
  }
  return {
    ok: true,
    detail: extra.length
      ? `PCR 0–4 and ${extra.join(', ')} match the expected record`
      : 'PCR 0–4 match the on-chain record',
  };
}

async function verifyPcr15(
  bank: Map<number, HexString> | null,
  evidence: AttestationEvidence,
  expected: ExpectedValues,
): Promise<{ ok: boolean; detail: string }> {
  if (!bank) return { ok: false, detail: 'no verified PCR bank (pcr-digest check failed)' };
  const quoted = bank.get(15);
  if (!quoted) return { ok: false, detail: 'quote is missing PCR15' };

  // Cross-check the app-disk roothash in attestation.json against the on-chain record.
  const ajRoot = evidence.attestationJson.applicationDiskRoothash.toLowerCase();
  const recordRoot = expected.record.applicationDiskRoothash.toLowerCase();
  if (ajRoot !== recordRoot) {
    return { ok: false, detail: 'attestation.json app-disk roothash != on-chain record' };
  }

  const tls = evidence.attestationJson.webserverTls;
  if (tls.mode !== 'spki') {
    return { ok: false, detail: `PCR15 recompute unsupported for webserver_tls mode '${tls.mode}'` };
  }
  // computeExpectedPcr15 rejects a malformed (non-hex) roothash; keep that a
  // failed check rather than letting it throw out of verify() (the LocalVerifier
  // contract is to return failed checks, never throw).
  let expectedPcr15: HexString;
  try {
    const boundValue = new TextEncoder().encode(canonicalWebserverTls(tls));
    // Versioned documents ("1") hash the evidence with the temenos-tls-spki-v1
    // domain prefix; legacy documents (no version field) hash it bare.
    const domain = evidence.attestationJson.version !== undefined ? TLS_SPKI_EVIDENCE_DOMAIN : undefined;
    expectedPcr15 = await computeExpectedPcr15(ajRoot, boundValue, domain);
  } catch (e) {
    return { ok: false, detail: `PCR15 recompute failed: ${(e as Error).message}` };
  }
  if (expectedPcr15.toLowerCase() !== quoted.toLowerCase()) {
    return { ok: false, detail: `PCR15 mismatch (recomputed ${expectedPcr15}, quoted ${quoted})` };
  }
  return { ok: true, detail: 'PCR15 matches the recomputed value from attestation.json' };
}

/**
 * Rebuilds the exact canonical JSON the TEE hashed into PCR15: the original
 * snake_case `webserver_tls` object serialized with sorted keys and compact
 * separators (matching Python `json.dumps(sort_keys=True, separators=(",",":"))`).
 */
function canonicalWebserverTls(tls: WebserverTls): string {
  const endpoints: Record<string, { host: string; spki_sha256: string }> = {};
  for (const [role, ep] of Object.entries(tls.endpoints)) {
    endpoints[role] = { host: ep.host, spki_sha256: ep.spkiSha256 };
  }
  return canonicalize({
    mode: tls.mode,
    connect_host: tls.connectHost,
    connect_port: tls.connectPort,
    endpoints,
  });
}

/** Deterministic JSON with recursively sorted keys and no whitespace. */
function canonicalize(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    return `{${Object.keys(obj)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}
