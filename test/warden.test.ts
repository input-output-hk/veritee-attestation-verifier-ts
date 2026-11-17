// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest';
import {
  AttestationVerificationError,
  RealWardenClient,
  type AttestationEvidence,
} from '../src/index.js';

const REG_ID = 'ab'.repeat(32);
const NONCE = 'cd'.repeat(32);

function evidence(): AttestationEvidence {
  return {
    nonce: NONCE,
    snpResponse: {
      report: new Uint8Array(1184).fill(0x5e),
      vcek: '-----BEGIN CERTIFICATE-----\nMOCK\n-----END CERTIFICATE-----\n',
      runtimeData: new TextEncoder().encode('{"keys":[],"user-data":"00"}'),
    },
    tpmQuote: {
      message: new Uint8Array(113).fill(1),
      signature: new Uint8Array(256).fill(2),
      pcr: new Uint8Array(1200).fill(3),
    },
    attestationJson: {
      webserverTls: { mode: 'spki', connectHost: 'h', connectPort: 443, endpoints: {} },
      applicationDiskRoothash: 'ef'.repeat(32),
    },
  };
}

/** A fetch stub returning a canned response and recording the request. */
function stubFetch(res: { ok: boolean; status: number; body: unknown }) {
  const calls: { url: string; init?: RequestInit }[] = [];
  const impl = (async (url: string | URL, init?: RequestInit) => {
    calls.push({ url: url.toString(), init });
    return {
      ok: res.ok,
      status: res.status,
      json: async () => res.body,
    } as Response;
  }) as unknown as typeof fetch;
  return { impl, calls };
}

describe('RealWardenClient', () => {
  it('POSTs the reconstructed tee_attestation to /dapps/verify_attestation', async () => {
    const { impl, calls } = stubFetch({
      ok: true,
      status: 202,
      body: { verified: true, call_id: 'c1', verification_recording: { job_id: 'job-1' } },
    });
    const client = new RealWardenClient({ applicationId: 'ef'.repeat(32), wardenUrl: 'https://warden.mock', fetchImpl: impl });

    const verdict = await client.verifyAttestation(REG_ID, evidence());
    expect(verdict.verified).toBe(true);
    expect(verdict.recordingJobId).toBe('job-1');
    expect(verdict.callId).toBe('c1');

    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe('https://warden.mock/dapps/verify_attestation');
    const sent = JSON.parse(calls[0]!.init!.body as string);
    expect(sent.dapp_id).toBe(REG_ID);
    expect(sent.expected_application_id).toBe('ef'.repeat(32));
    expect(sent.nonce).toBe(NONCE);
    expect(sent.tee_attestation.attestation.mode).toBe('raw_sev_snp');
    // report re-encoded to base64 (1184 bytes → 1580 base64 chars).
    expect(sent.tee_attestation.attestation.evidence.report).toHaveLength(1580);
    expect(sent.tee_attestation.attestation.evidence.vcek).toContain('BEGIN CERTIFICATE');
  });

  it('rejects a plain-http Warden URL at construction', () => {
    const { impl } = stubFetch({ ok: true, status: 202, body: { verified: true } });
    expect(() => new RealWardenClient({ applicationId: 'ef'.repeat(32), wardenUrl: 'http://warden.mock', fetchImpl: impl })).toThrow(
      /wardenUrl must be an https: URL/,
    );
    expect(() => RealWardenClient.fromConfig({ applicationId: 'ef'.repeat(32), wardenUrl: 'http://warden.cfg' }, { fetchImpl: impl })).toThrow(
      /wardenUrl must be an https: URL/,
    );
  });

  it('rejects a missing or malformed configured application identity', () => {
    for (const applicationId of ['', 'not-an-id', 'aa', 'g'.repeat(64), undefined]) {
      expect(() => new RealWardenClient({
        wardenUrl: 'https://warden.mock', applicationId: applicationId as string,
      })).toThrow(/applicationId/);
    }
  });

  it('exposes call_id without a recording job id, and no job id is invented', async () => {
    const { impl } = stubFetch({ ok: true, status: 202, body: { verified: true, call_id: 'c9' } });
    const client = new RealWardenClient({ applicationId: 'ef'.repeat(32), wardenUrl: 'https://warden.mock', fetchImpl: impl });
    const verdict = await client.verifyAttestation(REG_ID, evidence());
    expect(verdict.recordingJobId).toBeUndefined();
    expect(verdict.callId).toBe('c9');
  });

  it('reports not-verified on a 400 rejection (with detail)', async () => {
    const { impl } = stubFetch({ ok: false, status: 400, body: { error: 'measurement mismatch' } });
    const client = new RealWardenClient({ applicationId: 'ef'.repeat(32), wardenUrl: 'https://warden.mock', fetchImpl: impl });
    const verdict = await client.verifyAttestation(REG_ID, evidence());
    expect(verdict.verified).toBe(false);
    expect(verdict.detail).toBe('measurement mismatch');
  });

  it('reports not-verified on 404 (unknown dapp) and 410 (revoked)', async () => {
    for (const status of [404, 410]) {
      const { impl } = stubFetch({ ok: false, status, body: { error: `err-${status}` } });
      const client = new RealWardenClient({ applicationId: 'ef'.repeat(32), wardenUrl: 'https://warden.mock', fetchImpl: impl });
      const verdict = await client.verifyAttestation(REG_ID, evidence());
      expect(verdict.verified).toBe(false);
      expect(verdict.detail).toBe(`err-${status}`);
    }
  });

  it('treats a 202 with verified:false as not verified', async () => {
    const { impl } = stubFetch({ ok: true, status: 202, body: { verified: false } });
    const client = new RealWardenClient({ applicationId: 'ef'.repeat(32), wardenUrl: 'https://warden.mock', fetchImpl: impl });
    expect((await client.verifyAttestation(REG_ID, evidence())).verified).toBe(false);
  });

  it('throws a warden-verify error on transport failure', async () => {
    const impl = (async () => {
      throw new Error('ECONNREFUSED');
    }) as unknown as typeof fetch;
    const client = new RealWardenClient({ applicationId: 'ef'.repeat(32), wardenUrl: 'https://warden.mock', fetchImpl: impl });
    const error = await client.verifyAttestation(REG_ID, evidence()).catch((e) => e);
    expect(error).toBeInstanceOf(AttestationVerificationError);
    expect(error.phase).toBe('warden-verify');
  });

  it('fromConfig single-sources the Warden URL', async () => {
    const { impl, calls } = stubFetch({ ok: true, status: 202, body: { verified: true } });
    const client = RealWardenClient.fromConfig({ applicationId: 'ef'.repeat(32), wardenUrl: 'https://warden.cfg' }, { fetchImpl: impl });
    await client.verifyAttestation(REG_ID, evidence());
    expect(calls[0]!.url).toBe('https://warden.cfg/dapps/verify_attestation');
    expect(JSON.parse(calls[0]!.init!.body as string).expected_application_id).toBe('ef'.repeat(32));
  });
});
