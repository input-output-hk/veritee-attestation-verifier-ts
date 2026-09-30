import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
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
 *    binding (temenos-vm#16 open item) — asserted by `epoch-key-binding`;
 *  - the live epoch signature verifying over a real handshake transcript.
 *
 * Enable with:
 *   AKX_LIVE_URL=https://attestation.<domain>/tee_attestation npm test
 * (attestation.json host defaults to the AKX hostname over https.)
 */

const LIVE_URL = process.env['AKX_LIVE_URL'];
const ATTESTATION_HOST =
  process.env['AKX_LIVE_ATTESTATION_HOST'] ?? (LIVE_URL ? new URL(LIVE_URL).hostname : undefined);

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

  it('the SNP report chains to the AMD roots shipped in the bundle', OPTS, async () => {
    const ev = await evidence();
    const report = parseSnpReport(ev.snpResponse.report);
    const roots =
      ev.snpResponse.vcek
        .match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g)!
        .slice(1); // [ASK, ARK] from the served bundle stand in for shipped anchors
    const r = await verifySnpSignatureChain(report, ev.snpResponse.vcek, roots);
    expect(r.ok, r.detail).toBe(true);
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

  it('generates a real ZK proof through the attested tunnel', OPTS, async () => {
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
});
