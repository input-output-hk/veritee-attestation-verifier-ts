// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AMD_ROOT_CERTIFICATES,
  AkxChannelBinder,
  AkxEvidenceProvider,
  generateNonce,
  verifyEpochKeyBinding,
  verifyReportDataBinding,
  verifySnpSignatureChain,
  parseSnpReport,
  type AttestationEvidence,
} from '../src/index.js';

/**
 * Live smoke test against a deployed AKX attestation server. Read-only apart
 * from establishing a session (and one opaque /proxy record the upstream DApp
 * is free to reject). Closes the deploy-blocked verification items:
 *
 *  - the canonical `{nonce, payload}` user-data encoding of the epoch-key
 *    binding (veritee-vm#16 open item) — asserted by `epoch-key-binding`;
 *  - the live epoch signature verifying over a real handshake transcript.
 *
 * Enable with:
 *   AKX_LIVE_URL=https://attestation.<domain>/tee_attestation npm test
 * (attestation.json host defaults to the AKX hostname over https.)
 * The final proving round-trip assumes the DApp behind /proxy is a proof
 * server; against any other Veritee DApp (e.g. the indexer) set
 * AKX_LIVE_PROVE=0 to skip it.
 */

const LIVE_URL = process.env['AKX_LIVE_URL'];
const ATTESTATION_HOST =
  process.env['AKX_LIVE_ATTESTATION_HOST'] ?? (LIVE_URL ? new URL(LIVE_URL).hostname : undefined);

const PROVE = process.env['AKX_LIVE_PROVE'] !== '0';

const OPTS = { timeout: 30_000 };

describe.skipIf(!LIVE_URL)('AKX live deployment smoke test', () => {
  let evidencePromise: Promise<AttestationEvidence> | undefined;
  const evidence = () =>
    (evidencePromise ??= AkxEvidenceProvider.fromConfig(
      { akxServerUrl: LIVE_URL!, attestationHost: ATTESTATION_HOST! },
    ).obtainEvidence(generateNonce()));

  it('serves a well-formed enclave-key bundle', OPTS, async () => {
    const ev = await evidence();
    expect(ev.enclaveKey).toBeDefined();
    expect(ev.enclaveKey!.epochPublic).toHaveLength(32);
    expect(ev.snpResponse.report).toHaveLength(1184);
    expect(parseSnpReport(ev.snpResponse.report).reportData).toHaveLength(64);
  });

  it('report_data binds the runtime data (HCL binding)', OPTS, async () => {
    const ev = await evidence();
    const report = parseSnpReport(ev.snpResponse.report);
    const r = await verifyReportDataBinding(report, ev.snpResponse.runtimeData);
    expect(r.ok, r.detail).toBe(true);
  });

  it('user-data binds the epoch key — canonical encoding confirmed', OPTS, async () => {
    const ev = await evidence();
    const r = await verifyEpochKeyBinding(
      ev.snpResponse.runtimeData,
      ev.enclaveKey!.epoch,
      ev.enclaveKey!.epochPublic,
    );
    expect(r.ok, r.detail).toBe(true);
  });

  it('the SNP report chains to the AMD ARKs this package ships', OPTS, async () => {
    const ev = await evidence();
    const report = parseSnpReport(ev.snpResponse.report);
    // Exactly what Lace does: anchor at AMD_ROOT_CERTIFICATES (ARK-Milan +
    // ARK-Genoa), never at anything the deployment served. Covers both CVM
    // generations Azure hands out.
    const r = await verifySnpSignatureChain(report, ev.snpResponse.vcek, [...AMD_ROOT_CERTIFICATES]);
    expect(r.ok, r.detail).toBe(true);
    // And the bundle's own ARK must be one of ours (a new AMD product line
    // would surface here before it surfaces as a field failure).
    const bundle = ev.snpResponse.vcek.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)!;
    const servedArk = bundle[bundle.length - 1]!.replace(/\s+/g, '');
    expect(AMD_ROOT_CERTIFICATES.map((p) => p.replace(/\s+/g, ''))).toContain(servedArk);
  });

  it('establishes an AKX session (live epoch signature over our transcript)', OPTS, async () => {
    const ev = await evidence();
    const binder = new AkxChannelBinder({ akxServerUrl: LIVE_URL! });
    const channel = await binder.bind('https://unused.example', {
      kind: 'akx-epoch-key',
      epoch: ev.enclaveKey!.epoch,
      epochPublic: ev.enclaveKey!.epochPublic,
    });
    expect(await channel.isUsable()).toBe(true);
    await channel.close();
  });

  it.skipIf(!PROVE)('generates a real ZK proof through the attested tunnel', OPTS, async () => {
    // A replayable zswap-output proving request (see extension/src/prove-payload.ts
    // for how it was generated). The prover is stateless, so it always yields a
    // fresh ~4.9 kB proof — exercising both AEAD directions against the live
    // enclave + proof server. If this starts failing with 502 after a proof-
    // server upgrade, regenerate the fixture (serialization era coupling).
    const payload = new Uint8Array(
      readFileSync(fileURLToPath(new URL('./fixtures/zswap-prove-payload.bin', import.meta.url))),
    );
    const ev = await evidence();
    const binder = new AkxChannelBinder({ akxServerUrl: LIVE_URL! });
    const channel = await binder.bind('https://unused.example', {
      kind: 'akx-epoch-key',
      epoch: ev.enclaveKey!.epoch,
      epochPublic: ev.enclaveKey!.epochPublic,
    });
    const res = await channel.prove({ body: payload });
    expect(res.status).toBe(200);
    expect(res.body.length).toBeGreaterThan(1000); // a real proof, not an error page
    console.log(`live ZK proof through the tunnel: ${payload.length} B request → ${res.body.length} B proof`);
    await channel.close();
  });

  it.skipIf(!PROVE)('reaches /check and /prove on one session', OPTS, async () => {
    // The deployment's proxy allowlist names both paths. The /check body here
    // is not a valid check payload, so the proof server answers with an error
    // of its own: an upstream status, returned through the tunnel, that leaves
    // the session usable. A path the enclave refused would be a 403 and a
    // dropped session instead.
    const payload = new Uint8Array(
      readFileSync(fileURLToPath(new URL('./fixtures/zswap-prove-payload.bin', import.meta.url))),
    );
    const ev = await evidence();
    const binder = new AkxChannelBinder({ akxServerUrl: LIVE_URL! });
    const channel = await binder.bind('https://unused.example', {
      kind: 'akx-epoch-key',
      epoch: ev.enclaveKey!.epoch,
      epochPublic: ev.enclaveKey!.epochPublic,
    });
    const check = await channel.request({ path: '/check', body: new Uint8Array([0]) });
    console.log(`live /check through the tunnel: upstream status ${check.status}`);
    expect(check.status).toBeGreaterThanOrEqual(200);
    expect(await channel.isUsable()).toBe(true);
    const proof = await channel.prove({ body: payload });
    expect(proof.status).toBe(200);
    await channel.close();
  });
});
