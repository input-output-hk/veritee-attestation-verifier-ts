// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AttestationVerificationError,
  RawSnpEvidenceProvider,
} from '../src/index.js';

const teeAttestation = readFileSync(
  fileURLToPath(new URL('./fixtures/tee_attestation.json', import.meta.url)),
  'utf8',
);
const attestationJson = readFileSync(
  fileURLToPath(new URL('./fixtures/attestation.json', import.meta.url)),
  'utf8',
);

const HOST = 'attestation.mock.local';
const REPORT_MARK = '/tee_attestation';
const ATTESTATION_MARK = '/attestation.json';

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
    if (url.includes(ATTESTATION_MARK)) {
      return makeResponse(attestationJson, overrides.attestation);
    }
    if (url.includes(REPORT_MARK)) {
      return makeResponse(teeAttestation, overrides.report);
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
  it('parses the /tee_attestation response and attestation.json into AttestationEvidence', async () => {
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

    // attestation.json webserver_tls (SPKI pinning) maps through.
    const tls = evidence.attestationJson.webserverTls;
    expect(tls.mode).toBe('spki');
    expect(tls.endpoints['attestation']?.host).toBe('attestation.proofserver.wastedp.io');
    expect(tls.endpoints['api']?.spkiSha256).toBe(
      '38fe85f560acd38be30151d7509db2f233355036f0744ef610ba254e86ee1e97',
    );
    expect(evidence.attestationJson.applicationDiskRoothash).toBe(
      '5c62658d34677d91c884a93afe60663e974ad194258da58d12c1c78328cf44ec',
    );
  });

  it('sends the nonce as a query parameter to the /tee_attestation endpoint', async () => {
    const { impl, calls } = stubFetch();
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });

    const nonce = 'deadbeef';
    await provider.obtainEvidence(nonce);

    const reportCall = calls.find((u) => u.includes(REPORT_MARK));
    expect(reportCall).toBeDefined();
    expect(new URL(reportCall!).searchParams.get('nonce')).toBe(nonce);
  });

  it('derives both HTTPS endpoints from a single attestation host', async () => {
    const { impl, calls } = stubFetch();
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await provider.obtainEvidence('00');

    expect(calls.some((u) => u === `https://${HOST}/tee_attestation?nonce=00`)).toBe(true);
    expect(calls.some((u) => u === `https://${HOST}/attestation.json`)).toBe(true);
  });

  it('rejects a host that is really a URL or path, and http overrides', () => {
    expect(() => new RawSnpEvidenceProvider({ host: 'https://attestation.mock.local' })).toThrow(/host must be a bare hostname/);
    expect(() => new RawSnpEvidenceProvider({ host: 'attestation.mock.local/evil' })).toThrow(/host must be a bare hostname/);
    expect(
      () => new RawSnpEvidenceProvider({ reportUrl: 'http://a.mock/tee_attestation', attestationJsonUrl: 'https://a.mock/attestation.json' }),
    ).toThrow(/reportUrl must be an https: URL/);
  });

  it('fromConfig derives the host from VerifierConfig.attestationHost', async () => {
    const { impl, calls } = stubFetch();
    const provider = RawSnpEvidenceProvider.fromConfig(
      { attestationHost: HOST },
      { fetchImpl: impl },
    );
    await provider.obtainEvidence('00');

    expect(calls.some((u) => u === `https://${HOST}/tee_attestation?nonce=00`)).toBe(true);
    expect(calls.some((u) => u === `https://${HOST}/attestation.json`)).toBe(true);
  });

  it('invokes the default global fetch with a valid receiver (no illegal invocation)', async () => {
    // Regression: globalThis.fetch must be bound, else `this.#fetch(...)` calls
    // it with the provider as receiver, which throws in browser/renderer runtimes.
    const seenReceivers: unknown[] = [];
    const original = globalThis.fetch;
    const { impl } = stubFetch();
    globalThis.fetch = function (this: unknown, ...args: Parameters<typeof fetch>) {
      seenReceivers.push(this);
      return (impl as (...a: Parameters<typeof fetch>) => Promise<Response>)(...args);
    } as typeof fetch;
    try {
      const provider = new RawSnpEvidenceProvider({ host: HOST }); // no fetchImpl → default
      await provider.obtainEvidence('00');
    } finally {
      globalThis.fetch = original;
    }
    expect(seenReceivers.length).toBeGreaterThan(0);
    for (const receiver of seenReceivers) {
      expect(receiver === globalThis || receiver === undefined).toBe(true);
    }
  });

  it('verifies TLS by default (no insecure dispatcher attached)', async () => {
    // The endpoints are publicly-valid now, so insecureTls defaults to false:
    // fetch must be called with no `dispatcher` init on either request.
    const inits: (RequestInit | undefined)[] = [];
    const { impl } = stubFetch();
    const recordingFetch = ((url: string | URL, init?: RequestInit) => {
      inits.push(init);
      return (impl as (u: string | URL, i?: RequestInit) => Promise<Response>)(url, init);
    }) as unknown as typeof fetch;

    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: recordingFetch });
    await provider.obtainEvidence('00');

    expect(inits.length).toBe(2);
    expect(inits.every((i) => i === undefined)).toBe(true);
  });
});

describe('RawSnpEvidenceProvider failure cases (hard failures, per issue #1)', () => {
  it('rejects a non-raw attestation mode', async () => {
    const badBody = JSON.parse(teeAttestation);
    badBody.attestation.mode = 'maa';
    const { impl } = stubFetch({ report: { body: JSON.stringify(badBody) } });
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await expect(provider.obtainEvidence('00')).rejects.toThrow(/raw_sev_snp/);
  });

  it('rejects a report of the wrong length', async () => {
    const badBody = JSON.parse(teeAttestation);
    badBody.attestation.evidence.report = btoa('too short');
    const { impl } = stubFetch({ report: { body: JSON.stringify(badBody) } });
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await expect(provider.obtainEvidence('00')).rejects.toThrow(/1184/);
  });

  it('rejects a missing required field', async () => {
    const badBody = JSON.parse(teeAttestation);
    delete badBody.attestation.evidence.vcek;
    const { impl } = stubFetch({ report: { body: JSON.stringify(badBody) } });
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await expect(provider.obtainEvidence('00')).rejects.toThrow(/vcek/);
  });

  it('rejects attestation.json missing webserver_tls', async () => {
    const badBody = JSON.parse(attestationJson);
    delete badBody.webserver_tls;
    const { impl } = stubFetch({ attestation: { body: JSON.stringify(badBody) } });
    const provider = new RawSnpEvidenceProvider({ host: HOST, fetchImpl: impl });
    await expect(provider.obtainEvidence('00')).rejects.toThrow(/webserver_tls/);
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
