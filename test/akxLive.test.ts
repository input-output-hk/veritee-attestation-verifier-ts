import { describe, expect, it } from 'vitest';
import {
  AkxChannelBinder,
  AkxEvidenceProvider,
  ChannelBindingError,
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
 *   AKX_LIVE_URL=http://attestation.<domain>:8000 npm test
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

    // Record-layer smoke: one opaque record through /proxy. The upstream DApp
    // may reject the payload (502 → session drop) — both outcomes exercise the
    // record layer; only a crash or a hang is a failure.
    try {
      const res = await channel.prove({ body: new TextEncoder().encode('{}') });
      console.log(`live /proxy round-trip OK — ${res.body.length} plaintext bytes from upstream`);
    } catch (e) {
      expect(e).toBeInstanceOf(ChannelBindingError);
      console.log(`live /proxy: upstream rejected (expected for a dummy payload): ${(e as Error).message}`);
    }
    await channel.close();
  });
});
