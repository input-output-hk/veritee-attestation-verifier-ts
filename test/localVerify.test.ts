// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  AKX_EPOCH_ATTESTATION_NONCE,
  RealLocalVerifier,
  TLS_SPKI_EVIDENCE_DOMAIN,
  bytesToBase64,
  bytesToHex,
  computeExpectedPcr15,
  extractHclAkPub,
  parsePcrDigests,
  parseSnpReport,
  parseTpmsAttest,
  parseTpmtSignature,
  verifyEpochKeyBinding,
  verifyNonceFreshness,
  verifyReportDataBinding,
  verifyTpmQuoteSignature,
  type AttestationEvidence,
  type ExpectedValues,
  type MeasurementRecord,
} from '../src/index.js';
import { reportDataFor } from '../src/akx/index.js';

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
// The genuine AMD ARK from the response bundle stands in for the anchor Lace ships
// (the package's AMD_ARK_MILAN is byte-identical; see test/amdAnchors.test.ts).
const bundleCerts = pemBlocks(vcekBundle); // [VCEK, ASK, ARK]
const amdRoots = bundleCerts.slice(2); // [ARK]

// Real PCR digests from the live quote, index-ordered (PCR0..15).
const livePcrs = parsePcrDigests(b64(tee.pcr)).map((d) => bytesToHex(d));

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
      webserverTls: typedWebserverTls(),
      applicationDiskRoothash: attestationJson.application_disk_roothash,
    },
  };
}

// Mirror RawSnpEvidenceProvider's snake_case → typed webserver_tls mapping.
function typedWebserverTls() {
  const raw = attestationJson.webserver_tls as {
    mode: string;
    connect_host: string;
    connect_port: number;
    endpoints: Record<string, { host: string; spki_sha256: string }>;
  };
  const endpoints: Record<string, { host: string; spkiSha256: string }> = {};
  for (const [role, ep] of Object.entries(raw.endpoints)) {
    endpoints[role] = { host: ep.host, spkiSha256: ep.spki_sha256 };
  }
  return { mode: raw.mode, connectHost: raw.connect_host, connectPort: raw.connect_port, endpoints };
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
    // PCR 0-4,12,13 from the live quote, as a matching registration would hold.
    pcrs: {
      0: livePcrs[0]!, 1: livePcrs[1]!, 2: livePcrs[2]!, 3: livePcrs[3]!,
      4: livePcrs[4]!, 12: livePcrs[12]!, 13: livePcrs[13]!,
    },
    applicationDiskRoothash: attestationJson.application_disk_roothash,
    policyHash: '',
    pcrsHash: '',
    appHash: '',
    attestationUrl: '',
    tlsMode: 'spki',
    appDetails: {
      name: null, description: null, deploymentUrl: null,
      applicationId: 'cd'.repeat(32), attestationDomainName: null,
      attestationUrl: null, address: null, tlsMode: 'spki', publicKey: null, raw: {},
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

describe('TPM quote parsing (live quote)', () => {
  it('parses TPMS_ATTEST pcrDigest and TPMT_SIGNATURE', () => {
    const attest = parseTpmsAttest(b64(tee.msg));
    expect(attest.pcrDigest).toHaveLength(32);
    expect(attest.extraData).toHaveLength(0); // not nonce-bound
    const sig = parseTpmtSignature(b64(tee.sig));
    expect(sig.signature).toHaveLength(256); // RSA-2048
  });

  it('parses 16 PCR digests from the pcr blob', () => {
    expect(livePcrs).toHaveLength(16);
    expect(livePcrs[15]).toMatch(/^[0-9a-f]{64}$/);
  });

  it('verifies the quote signature against HCLAkPub', async () => {
    const ak = extractHclAkPub(runtimeData);
    const r = await verifyTpmQuoteSignature(b64(tee.msg), b64(tee.sig), ak);
    expect(r.ok, r.detail).toBe(true);
  });
});

describe('RealLocalVerifier — all 9 checks against live evidence', () => {
  let checks: Awaited<ReturnType<RealLocalVerifier['verify']>>['checks'];
  let ok: boolean;
  beforeAll(async () => {
    const result = await new RealLocalVerifier().verify(buildEvidence(), buildExpected(), amdRoots);
    checks = result.checks;
    ok = result.ok;
  });

  const check = (id: string) => checks.find((c) => c.id === id)!;

  it('all nine checks pass and are real (mocked:false)', () => {
    for (const id of [
      'snp-signature-chain',
      'report-data-binding',
      'nonce-freshness',
      'ak-extraction',
      'report-fields-vs-record',
      'tpm-quote-signature',
      'tpm-quote-pcr-digest',
      'pcrs-0-4-vs-record',
      'pcr15-recompute',
    ]) {
      expect(check(id).mocked, `${id} should be real`).toBe(false);
      expect(check(id).status, `${id}: ${check(id).detail}`).toBe('passed');
    }
    expect(ok).toBe(true);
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

  it('pinning the ASK (an intermediate) as an anchor is rejected, even next to the ARK', async () => {
    // Anchors must be self-signed roots; an ASK in `amdRootCertificates` is a
    // misconfiguration that would otherwise silently become a trust root.
    const askAndArk = bundleCerts.slice(1); // [ASK, ARK]
    const { checks } = await new RealLocalVerifier().verify(buildEvidence(), buildExpected(), askAndArk);
    const c = check(checks, 'snp-signature-chain');
    expect(c.status).toBe('failed');
    expect(c.detail).toMatch(/not a self-signed root/);
    expect(c.detail).toMatch(/SEV-Milan/);
  });

  it('pinning the VCEK itself as an anchor is rejected', async () => {
    const { checks } = await new RealLocalVerifier().verify(buildEvidence(), buildExpected(), bundleCerts.slice(0, 1));
    expect(check(checks, 'snp-signature-chain').detail).toMatch(/not a self-signed root/);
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

  it('a tampered quote message fails the quote signature and pcr-digest', async () => {
    const badMsg = b64(tee.msg);
    badMsg[badMsg.length - 1] ^= 0xff; // corrupt the pcrDigest
    const ev = buildEvidence();
    ev.tpmQuote.message = badMsg;
    const { checks } = await run(ev);
    expect(check(checks, 'tpm-quote-signature').status).toBe('failed');
    expect(check(checks, 'tpm-quote-pcr-digest').status).toBe('failed');
  });

  it('a mismatched on-chain PCR fails pcrs-0-4', async () => {
    const exp = buildExpected();
    exp.record.pcrs = { ...exp.record.pcrs, 4: 'ab'.repeat(32) };
    const { checks } = await run(buildEvidence(), exp);
    expect(check(checks, 'pcrs-0-4-vs-record').status).toBe('failed');
  });

  it('PCR 12 is compared when the expected values require it', async () => {
    const exp = buildExpected();
    exp.requiredPcrIndices = [12];
    const ok = await run(buildEvidence(), exp);
    expect(check(ok.checks, 'pcrs-0-4-vs-record').status).toBe('passed');
    expect(check(ok.checks, 'pcrs-0-4-vs-record').detail).toContain('12');

    exp.record.pcrs = { ...exp.record.pcrs, 12: 'ab'.repeat(32) };
    const bad = await run(buildEvidence(), exp);
    expect(check(bad.checks, 'pcrs-0-4-vs-record').status).toBe('failed');
    expect(check(bad.checks, 'pcrs-0-4-vs-record').detail).toContain('PCR12 mismatch');
  });

  it('a required PCR missing from the expected record fails', async () => {
    const exp = buildExpected();
    exp.requiredPcrIndices = [12];
    const { 12: _dropped, ...rest } = exp.record.pcrs;
    exp.record.pcrs = rest;
    const { checks } = await run(buildEvidence(), exp);
    expect(check(checks, 'pcrs-0-4-vs-record').status).toBe('failed');
    expect(check(checks, 'pcrs-0-4-vs-record').detail).toContain('missing PCR12');
  });

  it('a required PCR missing from the quote fails', async () => {
    const exp = buildExpected();
    exp.requiredPcrIndices = [23];
    exp.record.pcrs = { ...exp.record.pcrs, 23: '00'.repeat(32) };
    const { checks } = await run(buildEvidence(), exp);
    expect(check(checks, 'pcrs-0-4-vs-record').status).toBe('failed');
    expect(check(checks, 'pcrs-0-4-vs-record').detail).toContain('quote is missing PCR23');
  });

  it('PCR 12 is not compared for a ledger record', async () => {
    const exp = buildExpected();
    exp.record.pcrs = { ...exp.record.pcrs, 12: 'ab'.repeat(32) };
    const { checks } = await run(buildEvidence(), exp);
    expect(check(checks, 'pcrs-0-4-vs-record').status).toBe('passed');
  });

  it('a wrong app-disk roothash fails PCR15 recompute', async () => {
    const ev = buildEvidence();
    ev.attestationJson = { ...ev.attestationJson, applicationDiskRoothash: 'cd'.repeat(32) };
    const exp = buildExpected();
    exp.record.applicationDiskRoothash = 'cd'.repeat(32); // pass the cross-check…
    const { checks } = await run(ev, exp); // …but PCR15 no longer matches
    expect(check(checks, 'pcr15-recompute').status).toBe('failed');
  });

  it('a malformed (non-hex) roothash fails the check instead of throwing', async () => {
    const ev = buildEvidence();
    ev.attestationJson = { ...ev.attestationJson, applicationDiskRoothash: 'not-hex!' };
    const exp = buildExpected();
    exp.record.applicationDiskRoothash = 'not-hex!'; // pass the cross-check, hit computeExpectedPcr15
    const result = await run(ev, exp); // must resolve, not reject
    expect(check(result.checks, 'pcr15-recompute').status).toBe('failed');
  });
});

describe('epoch-key binding (AKX flow)', () => {
  const EPOCH = 42;
  const EPOCH_PUB = new Uint8Array(32).fill(7);

  /** runtime_data whose user-data commits to the given epoch key, the way the
   *  server's PlatformAttester does (nonce "temenos-akx-v1-epoch", payload =
   *  base64(report_data)). */
  async function epochRuntimeData(epoch: number, epochPub: Uint8Array): Promise<Uint8Array> {
    const reportData = await reportDataFor(epoch, epochPub);
    const payload = bytesToBase64(reportData);
    const canonical = `{"nonce":"${AKX_EPOCH_ATTESTATION_NONCE}","payload":"${payload}"}`;
    const digest = new Uint8Array(
      await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical)),
    );
    const userData = bytesToHex(digest) + '00'.repeat(32); // zero-padded to 64 bytes
    return new TextEncoder().encode(JSON.stringify({ keys: [], 'user-data': userData }));
  }

  it('accepts runtime_data that binds the epoch key', async () => {
    const runtime = await epochRuntimeData(EPOCH, EPOCH_PUB);
    const r = await verifyEpochKeyBinding(runtime, EPOCH, EPOCH_PUB);
    expect(r.ok, r.detail).toBe(true);
  });

  it('rejects a different epoch or key (binding is exact)', async () => {
    const runtime = await epochRuntimeData(EPOCH, EPOCH_PUB);
    expect((await verifyEpochKeyBinding(runtime, EPOCH + 1, EPOCH_PUB)).ok).toBe(false);
    const otherKey = new Uint8Array(32).fill(8);
    expect((await verifyEpochKeyBinding(runtime, EPOCH, otherKey)).ok).toBe(false);
  });

  it('RealLocalVerifier swaps nonce-freshness for epoch-key-binding on AKX evidence', async () => {
    const ev = buildEvidence();
    ev.enclaveKey = { epoch: EPOCH, epochPublic: EPOCH_PUB, rawAttestation: {} };
    const { checks } = await new RealLocalVerifier().verify(ev, buildExpected(), amdRoots);
    const ids = checks.map((c) => c.id);
    expect(ids).toContain('epoch-key-binding');
    expect(ids).not.toContain('nonce-freshness');
    // The live fixture binds a client nonce, not this epoch key → must fail.
    expect(checks.find((c) => c.id === 'epoch-key-binding')!.status).toBe('failed');
  });

  it('passes end-to-end when runtime_data genuinely binds the epoch key', async () => {
    const runtime = await epochRuntimeData(EPOCH, EPOCH_PUB);
    const r = await verifyEpochKeyBinding(runtime, EPOCH, EPOCH_PUB);
    expect(r.detail).toContain('epoch 42');
  });
});

describe('PCR15 domain separation (attestation.json version "1")', () => {
  // Known-answer values captured from the live deployment (2026-07-30):
  // quoted PCR15 from the TPM quote, roothash + webserver_tls from
  // attestation.json. The versioned generator hashes the canonical evidence
  // with the temenos-tls-spki-v1 domain prefix; legacy documents hash it bare.
  const ROOT = 'dfd1e127ddd615914c1eb8dca65db3344647569070d022d2529ec63446042082';
  const SPKI = '38fe85f560acd38be30151d7509db2f233355036f0744ef610ba254e86ee1e97';
  const CANONICAL =
    '{"connect_host":"caddy-in-constrained-attestation-generator-network","connect_port":443,' +
    `"endpoints":{"api":{"host":"api.proofserver.wastedp.io","spki_sha256":"${SPKI}"},` +
    `"attestation":{"host":"attestation.proofserver.wastedp.io","spki_sha256":"${SPKI}"}},"mode":"spki"}`;
  const QUOTED_PCR15 = 'b6fcd0d9c2e5a6d52eee4b9e05125b9e5dc1923b43eb35b91d38cbeaa2eb14e8';

  it('matches the live quoted PCR15 with the domain prefix', async () => {
    const bound = new TextEncoder().encode(CANONICAL);
    expect(await computeExpectedPcr15(ROOT, bound, TLS_SPKI_EVIDENCE_DOMAIN)).toBe(QUOTED_PCR15);
  });

  it('differs without the prefix (legacy encoding is not interchangeable)', async () => {
    const bound = new TextEncoder().encode(CANONICAL);
    expect(await computeExpectedPcr15(ROOT, bound)).not.toBe(QUOTED_PCR15);
  });
});

describe('RealLocalVerifier — per-check streaming (onCheck)', () => {
  it('emits each check as it settles, in order, matching the returned batch', async () => {
    const streamed: { id: string; status: string }[] = [];
    const result = await new RealLocalVerifier().verify(
      buildEvidence(),
      buildExpected(),
      amdRoots,
      (check) => streamed.push(check),
    );
    expect(streamed).toEqual(result.checks);
    expect(streamed.map((c) => c.id)).toEqual([
      'snp-signature-chain',
      'report-data-binding',
      'nonce-freshness',
      'ak-extraction',
      'report-fields-vs-record',
      'tpm-quote-signature',
      'tpm-quote-pcr-digest',
      'pcrs-0-4-vs-record',
      'pcr15-recompute',
    ]);
  });

  it('streams failed checks too (the run continues through all nine)', async () => {
    const streamed: { id: string; status: string }[] = [];
    const tampered = reportBytes.slice();
    tampered[0x200] ^= 0xff;
    await new RealLocalVerifier().verify(
      buildEvidence({ report: tampered }),
      buildExpected(),
      amdRoots,
      (check) => streamed.push(check),
    );
    expect(streamed).toHaveLength(9);
    expect(streamed.find((c) => c.id === 'snp-signature-chain')!.status).toBe('failed');
  });
});
