import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  RealLocalVerifier,
  extractHclAkPub,
  parseSnpReport,
  verifyNonceFreshness,
  verifyReportDataBinding,
  type AttestationEvidence,
  type ExpectedValues,
  type MeasurementRecord,
} from '../src/index.js';

const tee = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/tee_attestation.json', import.meta.url)), 'utf8'),
) as {
  attestation: { evidence: { report: string; vcek: string; runtime_data: string } };
  msg: string;
  sig: string;
  pcr: string;
};
const attestationJson = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/attestation.json', import.meta.url)), 'utf8'),
) as { webserver_tls: unknown; application_disk_roothash: string; cert_chain: string[] };

// The tee_attestation fixture was captured with nonce = "ab" repeated 32 times.
const NONCE = 'ab'.repeat(32);

const b64 = (s: string) => {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const pemBlocks = (bundle: string) =>
  bundle.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];

const reportBytes = b64(tee.attestation.evidence.report);
const runtimeData = b64(tee.attestation.evidence.runtime_data);
const vcekBundle = tee.attestation.evidence.vcek;
// The genuine AMD ASK/ARK from the response bundle stand in for the certs Lace ships.
const amdRoots = pemBlocks(vcekBundle).slice(1); // [ASK, ARK]

function buildEvidence(overrides: Partial<{ report: Uint8Array; runtime: Uint8Array; nonce: string }> = {}): AttestationEvidence {
  return {
    nonce: overrides.nonce ?? NONCE,
    snpResponse: {
      report: overrides.report ?? reportBytes,
      vcek: vcekBundle,
      runtimeData: overrides.runtime ?? runtimeData,
    },
    tpmQuote: { message: b64(tee.msg), signature: b64(tee.sig), pcr: b64(tee.pcr) },
    attestationJson: {
      webserverTls: attestationJson.webserver_tls as never,
      applicationDiskRoothash: attestationJson.application_disk_roothash,
    },
  };
}

// A registration whose embedded report is exactly this runtime report (so the
// report-fields check compares like-for-like).
function buildExpected(): ExpectedValues {
  const record: MeasurementRecord = {
    registrationId: 'ab'.repeat(32),
    applicationId: 'cd'.repeat(32),
    version: 1,
    issuedAt: 1_780_000_000_000,
    policy: {
      format: 'raw-sev-snp',
      launchMeasurement: null,
      imageId: null,
      microcodeSvn: null,
      snpfwSvn: null,
      raw: { attestation: { evidence: { report: tee.attestation.evidence.report } } },
    },
    pcrs: {},
    applicationDiskRoothash: attestationJson.application_disk_roothash,
    policyHash: '',
    pcrsHash: '',
    appHash: '',
    attestationUrl: '',
    tlsMode: 'spki',
    appDetails: {
      name: null, description: null, deploymentUrl: null,
      applicationId: 'cd'.repeat(32), attestationDomainName: null, publicKey: null, raw: {},
    },
    attestationBlob: new Uint8Array(0),
  };
  return { record, revocation: { revoked: false } };
}

describe('parseSnpReport (live report)', () => {
  it('parses version, fields, and signature at the correct offsets', () => {
    const r = parseSnpReport(reportBytes);
    expect(r.version).toBe(5);
    expect(r.debugAllowed).toBe(false);
    expect(r.imageId).toBe('02000000000000000000000000000000');
    expect(r.measurement).toHaveLength(96); // 48 bytes
    expect(r.reportData).toHaveLength(64);
    expect(r.signatureRawRS).toHaveLength(96);
    expect(r.reportedTcb.snp).toBeGreaterThan(0);
  });

  it('rejects a wrong-size buffer', () => {
    expect(() => parseSnpReport(new Uint8Array(100))).toThrow(/1184/);
  });
});

describe('binding checks (live evidence)', () => {
  it('report_data binds SHA-256(runtime_data)', async () => {
    const r = await verifyReportDataBinding(parseSnpReport(reportBytes), runtimeData);
    expect(r.ok).toBe(true);
  });

  it('nonce-freshness matches the canonical binding, rejects a wrong nonce', async () => {
    expect((await verifyNonceFreshness(runtimeData, NONCE)).ok).toBe(true);
    expect((await verifyNonceFreshness(runtimeData, 'deadbeef')).ok).toBe(false);
  });

  it('extracts HCLAkPub (RSA) from runtime_data', () => {
    const ak = extractHclAkPub(runtimeData);
    expect(ak.e.length).toBeGreaterThan(0);
    expect(ak.n.length).toBeGreaterThan(0);
  });
});

describe('RealLocalVerifier — checks 1-5 against live evidence', () => {
  let checks: Awaited<ReturnType<RealLocalVerifier['verify']>>['checks'];
  beforeAll(async () => {
    const result = await new RealLocalVerifier().verify(buildEvidence(), buildExpected(), amdRoots);
    checks = result.checks;
  });

  const check = (id: string) => checks.find((c) => c.id === id)!;

  it('checks 1-5 pass and are real (mocked:false)', () => {
    for (const id of [
      'snp-signature-chain',
      'report-data-binding',
      'nonce-freshness',
      'ak-extraction',
      'report-fields-vs-record',
    ]) {
      expect(check(id).mocked, `${id} should be real`).toBe(false);
      expect(check(id).status, `${id}: ${check(id).detail}`).toBe('passed');
    }
  });

  it('checks 6-9 remain mocked (deferred to phase 3b)', () => {
    for (const id of ['tpm-quote-signature', 'tpm-quote-pcr-digest', 'pcrs-0-4-vs-record', 'pcr15-recompute']) {
      expect(check(id).mocked).toBe(true);
    }
  });
});

describe('RealLocalVerifier — negative vectors', () => {
  const run = (ev: AttestationEvidence, exp = buildExpected()) =>
    new RealLocalVerifier().verify(ev, exp, amdRoots);
  const check = (checks: { id: string; status: string }[], id: string) =>
    checks.find((c) => c.id === id)!;

  it('a flipped report byte breaks the SNP signature', async () => {
    const tampered = reportBytes.slice();
    tampered[0x200] ^= 0xff; // inside the signed body
    const { checks } = await run(buildEvidence({ report: tampered }));
    expect(check(checks, 'snp-signature-chain').status).toBe('failed');
  });

  it('a wrong nonce fails freshness', async () => {
    const { checks } = await run(buildEvidence({ nonce: 'f'.repeat(64) }));
    expect(check(checks, 'nonce-freshness').status).toBe('failed');
  });

  it('tampered runtime_data breaks the report_data binding', async () => {
    const bad = new TextEncoder().encode(new TextDecoder().decode(runtimeData).replace('HCLAkPub', 'HCLAkPuB'));
    const { checks } = await run(buildEvidence({ runtime: bad }));
    expect(check(checks, 'report-data-binding').status).toBe('failed');
  });

  it('shipping only the ARK still validates (response ASK used as intermediate)', async () => {
    const arkOnly = amdRoots.slice(1); // [ARK]
    const { checks } = await new RealLocalVerifier().verify(buildEvidence(), buildExpected(), arkOnly);
    expect(check(checks, 'snp-signature-chain').status).toBe('passed');
  });

  it('an unrelated (non-AMD) trust anchor fails the chain', async () => {
    // A genuine but unrelated CA (Azure vTPM cert) is not in the VCEK's path.
    const wrongAnchor = attestationJson.cert_chain[attestationJson.cert_chain.length - 1]!;
    const { checks } = await new RealLocalVerifier().verify(buildEvidence(), buildExpected(), [wrongAnchor]);
    expect(check(checks, 'snp-signature-chain').status).toBe('failed');
  });

  it('a mismatched registered measurement fails report-fields', async () => {
    const exp = buildExpected();
    exp.record.policy = {
      format: 'bare-policy',
      launchMeasurement: '00'.repeat(48),
      imageId: null,
      microcodeSvn: null,
      snpfwSvn: null,
      raw: {},
    };
    const { checks } = await run(buildEvidence(), exp);
    expect(check(checks, 'report-fields-vs-record').status).toBe('failed');
  });
});
