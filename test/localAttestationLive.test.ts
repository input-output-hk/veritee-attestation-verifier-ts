// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AMD_ROOT_CERTIFICATES,
  AkxChannelBinder,
  AkxEvidenceProvider,
  LOCAL_ATTESTATION_PHASES,
  LocalAttestationVerifier,
  LocalCheckFailedError,
  PCR12_CLEAN_BOOT,
  RealLocalVerifier,
  type LocalMeasurementPin,
  type PhaseEvent,
} from '../src/index.js';

/**
 * End-to-end test of the local attestation session against the deployed
 * preview proof server: fresh evidence, the nine local checks against a
 * hardcoded pin, the AKX channel, and a real proving round-trip. No ledger,
 * no Warden. Opt in with:
 *
 *   LOCAL_LIVE_HOST=attestation.proofserver.preview.wastedp.io npm test
 *
 * LOCAL_LIVE_API defaults to the `api.` sibling of the host; LOCAL_LIVE_PROVE=0
 * skips the proving round-trip.
 */
const HOST = process.env['LOCAL_LIVE_HOST'];
const API_URL = process.env['LOCAL_LIVE_API'] ?? (HOST ? `https://${HOST.replace(/^attestation\./, 'api.')}` : undefined);
const AKX_URL = HOST ? `https://${HOST}/tee_attestation` : undefined;
const PROVE = process.env['LOCAL_LIVE_PROVE'] !== '0';
const OPTS = { timeout: 60_000 };

/**
 * Expected measurements of the preview proof server. These are the values of
 * its Veritee registration 971c160004be52905be27d05e8b369ca39781e25200c74153375b33b4e68002a
 * (https://veritee.up.railway.app/#explorer/reg/971c160004be52905be27d05e8b369ca39781e25200c74153375b33b4e68002a),
 * not anything read from the server under test. If the preview VM is
 * redeployed with a new image, update them from its new registration.
 */
const PREVIEW_PIN: LocalMeasurementPin = {
  launchMeasurement:
    '11920f61def85094b343e12e306217e95dace3b19e1aaf9d116749e3655ee73a185f517b08a5fd932a04295a559591c4',
  imageId: '02000000000000000000000000000000',
  microcodeSvn: 88,
  snpfwSvn: 28,
  pcrs: {
    0: '372bf3434345039622a009784b504a488efd26a4d2d551d12e39d3ac7de232db',
    1: '3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969',
    2: '31bab2da1c9a8a6059eac59a4b7e5dec065190a834fce18beb34bf5ccd3e3443',
    3: '3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969',
    4: '52fafb48348f2e81ebfe8bc3e38a03675e46f7cff9ffd4ca7ffcfa0e8579c37c',
    12: PCR12_CLEAN_BOOT,
  },
  applicationDiskRoothash: '07ea1bb6bd4c0163b779449064da7b188e735f66357bc41d7b4d8eb42bc33100',
};

const makeVerifier = (sessionTtlMs?: number) =>
  new LocalAttestationVerifier(
    {
      evidenceProvider: AkxEvidenceProvider.fromConfig({ akxServerUrl: AKX_URL!, attestationHost: HOST! }),
      localVerifier: new RealLocalVerifier(),
      channelBinder: new AkxChannelBinder({ akxServerUrl: AKX_URL! }),
    },
    { proofServerApiUrl: API_URL!, amdRootCertificates: [...AMD_ROOT_CERTIFICATES], ...(sessionTtlMs !== undefined ? { sessionTtlMs } : {}) },
  );

describe.skipIf(!HOST)('local attestation session — live preview proof server', () => {
  it('establishes a session against the registered pin: phases 1, 3, 5 only, all checks pass', OPTS, async () => {
    const events: PhaseEvent[] = [];
    const session = await makeVerifier().establishLocalSession(PREVIEW_PIN, (e) => events.push(e));
    try {
      const completed = events.filter((e) => e.status === 'completed').map((e) => e.phase);
      expect(completed).toEqual([...LOCAL_ATTESTATION_PHASES]);
      expect(events.some((e) => e.phase === 'fetch-expected-values' || e.phase === 'warden-verify')).toBe(false);
      const checks = session.report.localVerification.checks;
      for (const c of checks) expect(c.status, `${c.id}: ${c.detail}`).toBe('passed');
      expect(checks.map((c) => c.id)).toContain('epoch-key-binding');
      expect(session.report.expected.ledger).toBeUndefined();
      expect(session.report).not.toHaveProperty('wardenVerdict');
      console.log(`live local session: ${checks.length} checks passed —`, checks.map((c) => c.id).join(', '));
    } finally {
      await session.close();
    }
  });

  it('rejects a pin whose roothash does not match the deployment, without binding', OPTS, async () => {
    const bad = { ...PREVIEW_PIN, applicationDiskRoothash: 'cd'.repeat(32) };
    const error = await makeVerifier().establishLocalSession(bad).catch((e) => e);
    expect(error).toBeInstanceOf(LocalCheckFailedError);
    expect((error as LocalCheckFailedError).checkId).toBe('pcr15-recompute');
  });

  it('rejects a pin whose launch measurement does not match the deployment', OPTS, async () => {
    const bad = { ...PREVIEW_PIN, launchMeasurement: 'ab'.repeat(48) };
    const error = await makeVerifier().establishLocalSession(bad).catch((e) => e);
    expect(error).toBeInstanceOf(LocalCheckFailedError);
    expect((error as LocalCheckFailedError).checkId).toBe('report-fields-vs-record');
  });

  it.skipIf(!PROVE)('proves through the attested channel, then re-verifies on TTL expiry and proves again', OPTS, async () => {
    const payload = new Uint8Array(
      readFileSync(fileURLToPath(new URL('./fixtures/zswap-prove-payload.bin', import.meta.url))),
    );
    const events: PhaseEvent[] = [];
    // TTL 0: the second prove() must re-run phases 1, 3, 5 before proving.
    const session = await makeVerifier(0).establishLocalSession(PREVIEW_PIN, (e) => events.push(e));
    try {
      const first = session.report.establishedAt;
      const binds = () => events.filter((e) => e.phase === 'bind-channel' && e.status === 'completed').length;
      const res = await session.prove({ body: payload });
      expect(res.status).toBe(200);
      expect(res.body.length).toBeGreaterThan(1000);

      // Let the (zero) TTL elapse, then prove again: phases 1, 3, 5 must re-run first.
      await new Promise((r) => setTimeout(r, 10));
      const res2 = await session.prove({ body: payload });
      expect(res2.status).toBe(200);
      expect(res2.body.length).toBeGreaterThan(1000);
      expect(session.report.establishedAt).toBeGreaterThan(first);
      expect(binds()).toBeGreaterThanOrEqual(2);
      expect(events.some((e) => e.phase === 'warden-verify' || e.phase === 'fetch-expected-values')).toBe(false);
      console.log(`live proof via local session: ${payload.length} B → ${res.body.length} B; channel bound ${binds()}× (re-verified on TTL expiry)`);
    } finally {
      await session.close();
    }
  });
});
