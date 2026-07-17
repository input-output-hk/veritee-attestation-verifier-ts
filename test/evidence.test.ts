import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AttestationVerificationError,
  RawSnpEvidenceProvider,
} from '../src/index.js';

const rawSnp8000 = readFileSync(
  fileURLToPath(new URL('./fixtures/raw-snp-8000.json', import.meta.url)),
  'utf8',
);
const attestationJson = readFileSync(
  fileURLToPath(new URL('./fixtures/attestation.json', import.meta.url)),
  'utf8',
);

const HOST = 'attestation-endpoint.api.mydapp.midnight.io';

/**
 * A fetch stub that routes by URL to the captured fixtures and records the
 * requests it saw. `overrides` lets a test tweak the response for one URL.
 */
function stubFetch(
  overrides: { report?: Partial<StubResponse>; attestation?: Partial<StubResponse> } = {},
) {
  const calls: string[] = [];
  const impl = (async (input: string | URL) => {
    const url = input.toString();
    calls.push(url);
    if (url.includes(':8000')) {
      return makeResponse(rawSnp8000, overrides.report);
    }
    if (url.includes('attestation.json')) {
      return makeResponse(attestationJson, overrides.attestation);
    }
    throw new Error(`unexpected fetch: ${url}`);
  }) as unknown as typeof fetch;
  return { impl, calls };
}

interface StubResponse {
  ok: boolean;
  status: number;
  body: string;
}

function makeResponse(defaultBody: string, override?: Partial<StubResponse>): Response {
  const ok = override?.ok ?? true;
  const status = override?.status ?? 200;
  const body = override?.body ?? defaultBody;
  return {
    ok,
    status,
    json: async () => JSON.parse(body),
  } as Response;
}

describe('RawSnpEvidenceProvider (against captured live fixtures)', () => {
  it('parses the raw SNP response and attestation.json into AttestationEvidence', async () => {
    const { impl } = stubFetch();
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });

    const nonce = 'ab'.repeat(32);
    const evidence = await provider.obtainEvidence(nonce);

    // Nonce is echoed back onto the evidence for downstream freshness checks.
    expect(evidence.nonce).toBe(nonce);

    // SNP report is exactly 1184 bytes.
    expect(evidence.snpResponse.report).toBeInstanceOf(Uint8Array);
    expect(evidence.snpResponse.report.length).toBe(1184);

    // VCEK stays a PEM string (leaf + AMD chain), not decoded.
    expect(evidence.snpResponse.vcek.startsWith('-----BEGIN CERTIFICATE-----')).toBe(true);

    // runtime_data is preserved byte-exact and is valid HCL JSON with HCLAkPub.
    const runtimeJson = JSON.parse(new TextDecoder().decode(evidence.snpResponse.runtimeData));
    expect(runtimeJson.keys.some((k: { kid: string }) => k.kid === 'HCLAkPub')).toBe(true);

    // TPM quote sizes match the wire.
    expect(evidence.tpmQuote.message.length).toBe(113);
    expect(evidence.tpmQuote.signature.length).toBe(262);
    expect(evidence.tpmQuote.pcr.length).toBe(1200);

    // attestation.json fields map through.
    expect(evidence.attestationJson.webserverRootCa.startsWith('-----BEGIN CERTIFICATE-----')).toBe(
      true,
    );
    expect(evidence.attestationJson.applicationDiskRoothash).toBe(
      'c7d5024dcbf01a499f6eb4c9ef7b8d895a9844be12903fabedb63993486601a5',
    );
  });

  it('sends the nonce as a query parameter to the :8000 endpoint', async () => {
    const { impl, calls } = stubFetch();
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });

    const nonce = 'deadbeef';
    await provider.obtainEvidence(nonce);

    const reportCall = calls.find((u) => u.includes(':8000'));
    expect(reportCall).toBeDefined();
    expect(new URL(reportCall!).searchParams.get('nonce')).toBe(nonce);
  });

  it('derives both endpoints from a single host, overridable', async () => {
    const { impl, calls } = stubFetch();
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await provider.obtainEvidence('00');

    expect(calls.some((u) => u === `http://${HOST}:8000/?nonce=00`)).toBe(true);
    expect(calls.some((u) => u === `https://${HOST}/attestation.json`)).toBe(true);
  });
});

describe('RawSnpEvidenceProvider failure cases (hard failures, per issue #1)', () => {
  it('rejects a non-raw attestation mode', async () => {
    const badBody = JSON.parse(rawSnp8000);
    badBody.attestation.mode = 'maa';
    const { impl } = stubFetch({ report: { body: JSON.stringify(badBody) } });
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await expect(provider.obtainEvidence('00')).rejects.toThrow(/raw_sev_snp/);
  });

  it('rejects a report of the wrong length', async () => {
    const badBody = JSON.parse(rawSnp8000);
    badBody.attestation.evidence.report = btoa('too short');
    const { impl } = stubFetch({ report: { body: JSON.stringify(badBody) } });
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await expect(provider.obtainEvidence('00')).rejects.toThrow(/1184/);
  });

  it('rejects a missing required field', async () => {
    const badBody = JSON.parse(rawSnp8000);
    delete badBody.attestation.evidence.vcek;
    const { impl } = stubFetch({ report: { body: JSON.stringify(badBody) } });
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await expect(provider.obtainEvidence('00')).rejects.toThrow(/vcek/);
  });

  it('surfaces an HTTP error as an obtain-evidence failure', async () => {
    const { impl } = stubFetch({ attestation: { ok: false, status: 503 } });
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    const error = await provider.obtainEvidence('00').catch((e) => e);
    expect(error).toBeInstanceOf(AttestationVerificationError);
    expect(error.phase).toBe('obtain-evidence');
    expect(error.message).toMatch(/503/);
  });
});
