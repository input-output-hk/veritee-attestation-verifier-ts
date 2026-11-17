// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AkxEvidenceProvider,
  AttestationVerificationError,
  RealWardenClient,
  bytesToBase64,
} from '../src/index.js';

const readFixture = (name: string) =>
  readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)));

const TEE_ATTESTATION_BYTES = new Uint8Array(readFixture('tee_attestation.json'));
const ATTESTATION_JSON = JSON.parse(readFixture('attestation.json').toString('utf8'));

const EPOCH = 42;
const EPOCH_PUBLIC = new Uint8Array(32).fill(7);
const NONCE = 'cd'.repeat(32);

/**
 * Serves /enclave-key with the captured live `ResponseStruct` as the epoch
 * attestation bundle (its shape is identical in the AKX flow), and the
 * captured attestation.json.
 */
function stubFetch(
  overrides: { enclaveKey?: Record<string, unknown>; status?: number } = {},
) {
  const calls: string[] = [];
  const impl = (async (url: string | URL) => {
    const u = url.toString();
    calls.push(u);
    if (overrides.status) return new Response('err', { status: overrides.status });
    if (u.includes('/enclave-key')) {
      const body = overrides.enclaveKey ?? {
        epoch: EPOCH,
        epochPublic: bytesToBase64(EPOCH_PUBLIC),
        attestation: bytesToBase64(TEE_ATTESTATION_BYTES),
      };
      return new Response(JSON.stringify(body), { status: 200 });
    }
    if (u.includes('/attestation.json')) {
      return new Response(JSON.stringify(ATTESTATION_JSON), { status: 200 });
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;
  return { impl, calls };
}

const provider = (impl: typeof fetch) =>
  new AkxEvidenceProvider({
    akxServerUrl: 'https://enclave.mock/tee_attestation',
    attestationHost: 'attestation.mock',
    fetchImpl: impl,
  });

describe('AkxEvidenceProvider', () => {
  it('fetches /enclave-key + attestation.json and parses the bundle', async () => {
    const { impl, calls } = stubFetch();
    const evidence = await provider(impl).obtainEvidence(NONCE);

    expect(calls.some((u) => u === 'https://enclave.mock/tee_attestation/enclave-key')).toBe(true);
    expect(calls.some((u) => u === 'https://attestation.mock/attestation.json')).toBe(true);

    // The epoch key travels with the evidence, and the inner ResponseStruct is
    // parsed exactly like a /tee_attestation body.
    expect(evidence.enclaveKey).toBeDefined();
    expect(evidence.enclaveKey!.epoch).toBe(EPOCH);
    expect(evidence.enclaveKey!.epochPublic).toEqual(EPOCH_PUBLIC);
    expect(evidence.enclaveKey!.rawAttestation['version']).toBe('1');
    expect(evidence.snpResponse.report.length).toBe(1184);
    expect(evidence.snpResponse.vcek).toContain('BEGIN CERTIFICATE');
    expect(evidence.tpmQuote.message.length).toBeGreaterThan(0);
    expect(evidence.attestationJson.webserverTls.mode).toBe('spki');
    expect(evidence.nonce).toBe(NONCE);
  });

  it('rejects a non-integer epoch', async () => {
    const { impl } = stubFetch({
      enclaveKey: {
        epoch: 'not-a-number',
        epochPublic: bytesToBase64(EPOCH_PUBLIC),
        attestation: bytesToBase64(TEE_ATTESTATION_BYTES),
      },
    });
    await expect(provider(impl).obtainEvidence(NONCE)).rejects.toThrow(/epoch/);
  });

  it('rejects a wrong-length epoch public key', async () => {
    const { impl } = stubFetch({
      enclaveKey: {
        epoch: EPOCH,
        epochPublic: bytesToBase64(new Uint8Array(16)),
        attestation: bytesToBase64(TEE_ATTESTATION_BYTES),
      },
    });
    await expect(provider(impl).obtainEvidence(NONCE)).rejects.toThrow(/16 bytes/);
  });

  it('rejects an attestation bundle that is not base64 JSON', async () => {
    const { impl } = stubFetch({
      enclaveKey: { epoch: EPOCH, epochPublic: bytesToBase64(EPOCH_PUBLIC), attestation: '!!' },
    });
    await expect(provider(impl).obtainEvidence(NONCE)).rejects.toBeInstanceOf(
      AttestationVerificationError,
    );
  });

  it('rejects a bundle whose mode is not raw_sev_snp', async () => {
    const maa = { version: '1', attestation: { mode: 'maa', evidence: {} } };
    const { impl } = stubFetch({
      enclaveKey: {
        epoch: EPOCH,
        epochPublic: bytesToBase64(EPOCH_PUBLIC),
        attestation: bytesToBase64(new TextEncoder().encode(JSON.stringify(maa))),
      },
    });
    await expect(provider(impl).obtainEvidence(NONCE)).rejects.toThrow(/raw_sev_snp/);
  });

  it('surfaces HTTP failures with the obtain-evidence phase', async () => {
    const { impl } = stubFetch({ status: 503 });
    const error = await provider(impl)
      .obtainEvidence(NONCE)
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(AttestationVerificationError);
    expect((error as AttestationVerificationError).phase).toBe('obtain-evidence');
  });

  it('rejects a plain-http AKX server URL unless explicitly allowed (tests only)', () => {
    const { impl } = stubFetch();
    expect(
      () => new AkxEvidenceProvider({ akxServerUrl: 'http://enclave.mock:8000', attestationHost: 'attestation.mock', fetchImpl: impl }),
    ).toThrow(/akxServerUrl must be an https: URL/);
    expect(
      () => new AkxEvidenceProvider({ akxServerUrl: 'https://enclave.mock', attestationHost: 'attestation.mock', attestationJsonUrl: 'http://attestation.mock/attestation.json', fetchImpl: impl }),
    ).toThrow(/attestationJsonUrl must be an https: URL/);
    expect(
      () => new AkxEvidenceProvider({ akxServerUrl: 'not a url', attestationHost: 'attestation.mock', fetchImpl: impl }),
    ).toThrow(/akxServerUrl is not a valid URL/);
    expect(
      () => new AkxEvidenceProvider({ akxServerUrl: 'http://127.0.0.1:8000', attestationHost: 'attestation.mock', fetchImpl: impl, allowInsecureHttp: true }),
    ).not.toThrow();
  });

  it('fromConfig requires akxServerUrl', () => {
    expect(() =>
      AkxEvidenceProvider.fromConfig({ attestationHost: 'attestation.mock' } as never),
    ).toThrow(/akxServerUrl/);
  });
});

describe('RealWardenClient (AKX evidence)', () => {
  it('forwards the bundle with the epoch binding and configured application identity', async () => {
    const { impl } = stubFetch();
    const evidence = await provider(impl).obtainEvidence(NONCE);

    const wardenCalls: { url: string; init?: RequestInit }[] = [];
    const wardenFetch = (async (url: string | URL, init?: RequestInit) => {
      wardenCalls.push({ url: url.toString(), init });
      return new Response(JSON.stringify({ verified: true }), { status: 202 });
    }) as typeof fetch;

    const client = new RealWardenClient({ applicationId: 'ef'.repeat(32), wardenUrl: 'https://warden.mock', fetchImpl: wardenFetch });
    const verdict = await client.verifyAttestation('reg-1', evidence);
    expect(verdict.verified).toBe(true);

    const sent = JSON.parse(wardenCalls[0]!.init!.body as string);
    // Verbatim forwarding: byte-identical to the served bundle, not reconstructed.
    expect(JSON.stringify(sent.tee_attestation)).toBe(
      JSON.stringify(JSON.parse(new TextDecoder().decode(TEE_ATTESTATION_BYTES))),
    );
    // Exactly the Warden's VerifyAttestationRequest — nothing it would drop.
    expect(Object.keys(sent).sort()).toEqual(['dapp_id', 'expected_application_id', 'nonce', 'payload', 'tee_attestation']);
    expect(sent.nonce).toBe('temenos-akx-v1-epoch');
    // Fixed vector from the working Python CLI, for epoch 42 and pk_e = 07 x 32.
    expect(sent.payload).toBe('DMhoVbav/EIG1PRdT2Ga9HHtO4UsBwvrN2+E4xdduysAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==');
    expect(sent.expected_application_id).toBe('ef'.repeat(32));
    expect(sent.dapp_id).toBe('reg-1');
  });
});
