// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { base64ToBytes } from '../../pcr15.js';
import type { MeasurementRecord } from '../../types.js';
import { parseSnpReport, type SnpReport } from './snpReport.js';

/**
 * Check 5 — report-fields-vs-record: the runtime report's launch measurement,
 * imageId and TCB SVNs must match/meet the registered values, and debug must be
 * disabled.
 *
 * Where the expected values come from depends on the on-chain blob shape:
 *  - `bare-policy`  — the typed policy fields on the record.
 *  - `raw-sev-snp`  — parsed from the SNP report embedded in the registered
 *                     evidence blob (the on-chain record stores the registered
 *                     tee_attestation response, not a hydrated policy).
 */

interface ExpectedFields {
  measurement: string | null;
  imageId: string | null;
  minMicrocodeSvn: number | null;
  minSnpFwSvn: number | null;
  /** Registered debug-allowed intent, if known. */
  debugAllowed: boolean | null;
  source: 'policy' | 'registered-report';
}

/** Extracts the SNP report embedded in a raw-sev-snp registration blob. */
function registeredReportFrom(record: MeasurementRecord): SnpReport | null {
  const blob = record.policy.raw as {
    attestation?: { evidence?: { report?: unknown } };
  };
  const reportB64 = blob.attestation?.evidence?.report;
  if (typeof reportB64 !== 'string') return null;
  try {
    return parseSnpReport(base64ToBytes(reportB64));
  } catch {
    return null;
  }
}

function expectedFields(record: MeasurementRecord): ExpectedFields | null {
  if (record.policy.format === 'bare-policy' && record.policy.launchMeasurement) {
    return {
      measurement: record.policy.launchMeasurement,
      imageId: record.policy.imageId,
      minMicrocodeSvn: record.policy.microcodeSvn,
      minSnpFwSvn: record.policy.snpfwSvn,
      debugAllowed: null,
      source: 'policy',
    };
  }
  const registered = registeredReportFrom(record);
  if (registered) {
    return {
      measurement: registered.measurement,
      imageId: registered.imageId,
      minMicrocodeSvn: registered.reportedTcb.microcode,
      minSnpFwSvn: registered.reportedTcb.snp,
      debugAllowed: registered.debugAllowed,
      source: 'registered-report',
    };
  }
  return null;
}

export function verifyReportFieldsVsRecord(
  report: SnpReport,
  record: MeasurementRecord,
): { ok: boolean; detail: string } {
  const expected = expectedFields(record);
  if (!expected) {
    return {
      ok: false,
      detail: 'on-chain record has no comparable expected values (unrecognized policy blob)',
    };
  }

  // Debug must be disabled on the runtime report (security intent; never
  // trusted from the VM), and must match the registered intent when known.
  if (report.debugAllowed) {
    return { ok: false, detail: 'runtime report has debug enabled' };
  }
  if (expected.debugAllowed === true) {
    return { ok: false, detail: 'registered report has debug enabled' };
  }

  const eqHex = (a: string | null, b: string) =>
    a !== null && a.toLowerCase() === b.toLowerCase();

  if (!eqHex(expected.measurement, report.measurement)) {
    return {
      ok: false,
      detail: `launch measurement mismatch (expected ${expected.measurement}, got ${report.measurement})`,
    };
  }
  if (expected.imageId !== null && !eqHex(expected.imageId, report.imageId)) {
    return {
      ok: false,
      detail: `imageId mismatch (expected ${expected.imageId}, got ${report.imageId})`,
    };
  }
  if (
    expected.minMicrocodeSvn !== null &&
    report.reportedTcb.microcode < expected.minMicrocodeSvn
  ) {
    return {
      ok: false,
      detail: `microcode SVN ${report.reportedTcb.microcode} < minimum ${expected.minMicrocodeSvn}`,
    };
  }
  if (expected.minSnpFwSvn !== null && report.reportedTcb.snp < expected.minSnpFwSvn) {
    return {
      ok: false,
      detail: `SNP firmware SVN ${report.reportedTcb.snp} < minimum ${expected.minSnpFwSvn}`,
    };
  }

  return { ok: true, detail: `report fields match on-chain record (via ${expected.source})` };
}
