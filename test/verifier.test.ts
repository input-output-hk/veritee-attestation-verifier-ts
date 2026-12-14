// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest';
import {
  AttestationVerifier,
  ChannelBindingError,
  DappRevokedError,
  LOCAL_CHECK_IDS,
  LocalCheckFailedError,
  VERIFICATION_PHASES,
  WardenRejectedError,
  bytesToHex,
  computeExpectedPcr15,
  extendPcr,
  hexToBytes,
  sha256,
  type PhaseEvent,
} from '../src/index.js';
import {
  FIXTURE_CONFIG,
  MockBoundChannel,
  createMockDependencies,
} from '../src/mocks/index.js';

const fastMocks = () => createMockDependencies({ latencyMs: 0 });

describe('happy path (how Lace drives the flow)', () => {
  it('runs phases 1-5 in order and serves /prove over the bound channel', async () => {
    const deps = fastMocks();
    const events: PhaseEvent[] = [];
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);

    const session = await verifier.establishVerifiedSession((e) => events.push(e));

    // Phases 1-5 ran, in order, each started then completed.
    const completed = events.filter((e) => e.status === 'completed').map((e) => e.phase);
    expect(completed).toEqual(VERIFICATION_PHASES.slice(0, 5));

    // Phase 2 names what was trusted: the registration and the ledger the
    // pointer resolved to (so a checklist can show which chain state it used).
    const phase2 = events.find((e) => e.phase === 'fetch-expected-values' && e.status === 'completed');
    expect(phase2).toMatchObject({ detail: expect.stringMatching(/^registration=[0-9a-f]{16}… ledger=[0-9a-f]{16}… \(pointer update #1\)$/) });
    expect(session.report.expected.ledger).toEqual({
      pointerAddress: FIXTURE_CONFIG.pointerContractAddress,
      ledgerAddress: 'b4'.repeat(32),
      pointerUpdateCount: 1,
    });

    // The report exposes the full local checklist for UI display.
    expect(session.report.localVerification.checks).toHaveLength(9);
    expect(session.report.localVerification.checks.every((c) => c.mocked)).toBe(true);
    expect(session.report.wardenVerdict.verified).toBe(true);

    // Phase 6: prove over the pinned channel.
    const response = await session.prove({ body: new Uint8Array([1, 2, 3]) });
    expect(response.status).toBe(200);
    expect(events.at(-1)).toMatchObject({ phase: 'prove', status: 'completed' });

    // Per-session cadence: a second prove reuses the channel, no re-verification.
    await session.prove({ body: new Uint8Array(0) });
    expect(deps.channelBinder.channels).toHaveLength(1);
    expect(deps.channelBinder.channels[0]!.proveCalls).toBe(2);

    await session.close();
    await expect(session.prove({ body: new Uint8Array(0) })).rejects.toThrow('closed');
  });

  it('re-runs phases 1-5 when the pinned CA stops validating (VM reboot)', async () => {
    const deps = fastMocks();
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    const session = await verifier.establishVerifiedSession();

    await session.prove({ body: new Uint8Array(0) });
    const firstChannel = deps.channelBinder.channels[0] as MockBoundChannel;
    firstChannel.simulateReboot();

    // Next prove transparently re-verifies and binds a fresh channel.
    const response = await session.prove({ body: new Uint8Array(0) });
    expect(response.status).toBe(200);
    expect(deps.channelBinder.channels).toHaveLength(2);
  });
});

describe('session requests', () => {
  it('sends request() on the bound channel and reports it as the prove phase', async () => {
    const deps = fastMocks();
    const events: PhaseEvent[] = [];
    const session = await new AttestationVerifier(deps, FIXTURE_CONFIG).establishVerifiedSession((e) => events.push(e));

    const response = await session.request({ path: '/check', body: new Uint8Array([1]) });
    expect(response.status).toBe(200);
    expect(events.at(-1)).toMatchObject({ phase: 'prove', status: 'completed', detail: 'POST /check status=200' });
    await session.prove({ body: new Uint8Array(0) });
    expect(events.at(-1)).toMatchObject({ phase: 'prove', status: 'completed', detail: 'status=200' });

    const channel = deps.channelBinder.channels[0]!;
    expect(channel.requests).toEqual([
      { method: 'POST', path: '/check' },
      { method: 'POST', path: '/prove' },
    ]);
    expect(channel.proveCalls).toBe(1);

    await session.close();
    await expect(session.request({ path: '/check' })).rejects.toThrow('closed');
  });

  it('re-verifies once when concurrent requests find the channel unusable', async () => {
    const deps = fastMocks();
    const session = await new AttestationVerifier(deps, FIXTURE_CONFIG).establishVerifiedSession();
    (deps.channelBinder.channels[0] as MockBoundChannel).simulateReboot();

    const responses = await Promise.all([
      session.request({ path: '/check' }),
      session.prove({ body: new Uint8Array(0) }),
      session.prove({ body: new Uint8Array(0) }),
    ]);
    expect(responses.map((r) => r.status)).toEqual([200, 200, 200]);
    // One fresh channel for all three, not one each.
    expect(deps.channelBinder.channels).toHaveLength(2);
    expect(deps.channelBinder.channels[1]!.requests).toHaveLength(3);
  });
});

describe('failure injection per phase', () => {
  it('phase 2: revoked dapp_id aborts the pipeline', async () => {
    const deps = fastMocks();
    deps.ledgerClient.simulateRevoked = true;
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    await expect(verifier.establishVerifiedSession()).rejects.toThrow(DappRevokedError);
  });

  it('phase 3: any failed local check is a hard failure carrying the check id', async () => {
    const deps = fastMocks();
    deps.localVerifier.failCheck = 'nonce-freshness';
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    const error = await verifier.establishVerifiedSession().catch((e) => e);
    expect(error).toBeInstanceOf(LocalCheckFailedError);
    expect((error as LocalCheckFailedError).checkId).toBe('nonce-freshness');
  });

  it('phase 4: warden rejection aborts the pipeline', async () => {
    const deps = fastMocks();
    deps.wardenClient.simulateRejection = true;
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    await expect(verifier.establishVerifiedSession()).rejects.toThrow(WardenRejectedError);
  });

  it('phase 5: SPKI pin not matching the attested value aborts the pipeline', async () => {
    const deps = fastMocks();
    deps.channelBinder.simulateBindingFailure = true;
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    await expect(verifier.establishVerifiedSession()).rejects.toThrow(ChannelBindingError);
  });

  it('phase 5: binds using the pin for the endpoint matching the proof-server host', async () => {
    const deps = fastMocks();
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    const session = await verifier.establishVerifiedSession();
    // FIXTURE_CONFIG.proofServerApiUrl host is api.mock.local → the api endpoint pin.
    expect(deps.channelBinder.channels[0]!.pinnedSpkiSha256).toBe('38'.repeat(32));
    await session.close();
  });

  it('phase 5: fails when no attested endpoint matches the proof-server host', async () => {
    const deps = fastMocks();
    const verifier = new AttestationVerifier(deps, {
      ...FIXTURE_CONFIG,
      proofServerApiUrl: 'https://unlisted.mock.local',
    });
    const error = await verifier.establishVerifiedSession().catch((e) => e);
    expect(error).toBeInstanceOf(ChannelBindingError);
    expect(error.message).toMatch(/unlisted\.mock\.local/);
  });

  it('emits a failed phase event so the UI can pinpoint where it broke', async () => {
    const deps = fastMocks();
    deps.wardenClient.simulateRejection = true;
    const events: PhaseEvent[] = [];
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    await verifier.establishVerifiedSession((e) => events.push(e)).catch(() => {});
    expect(events.at(-1)).toMatchObject({ phase: 'warden-verify', status: 'failed' });
  });
});

describe('pcr15 recomputation (real, not mocked)', () => {
  it('matches a manually chained extend sequence', async () => {
    const roothash = 'ab'.repeat(32);
    const ca = new TextEncoder().encode('-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n');

    let pcr = new Uint8Array(32);
    pcr = await extendPcr(pcr, hexToBytes(roothash));
    pcr = await extendPcr(pcr, new Uint8Array(32));
    pcr = await extendPcr(pcr, await sha256(ca));

    await expect(computeExpectedPcr15(roothash, ca)).resolves.toBe(bytesToHex(pcr));
  });

  it('changes when either the roothash or the bound value changes (image substitution / MITM)', async () => {
    const bound = new TextEncoder().encode('bound-A');
    const base = await computeExpectedPcr15('ab'.repeat(32), bound);
    const swappedDisk = await computeExpectedPcr15('cd'.repeat(32), bound);
    const swappedBound = await computeExpectedPcr15('ab'.repeat(32), new TextEncoder().encode('bound-B'));
    expect(swappedDisk).not.toBe(base);
    expect(swappedBound).not.toBe(base);
  });

  it('rejects malformed hex', () => {
    expect(() => hexToBytes('zz')).toThrow('invalid hex');
    expect(() => hexToBytes('abc')).toThrow('invalid hex');
  });
});

describe('AKX flow (attested channel, veritee-vm PR #16)', () => {
  it('routes phase 5 to the epoch key when the evidence carries one', async () => {
    const deps = fastMocks();
    const epochPublic = new Uint8Array(32).fill(7);
    const obtain = deps.evidenceProvider.obtainEvidence.bind(deps.evidenceProvider);
    deps.evidenceProvider.obtainEvidence = async (nonce) => {
      const evidence = await obtain(nonce);
      evidence.enclaveKey = { epoch: 42, epochPublic, rawAttestation: {} };
      return evidence;
    };

    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    const session = await verifier.establishVerifiedSession();

    // Phase 5 received the epoch key, not an SPKI pin.
    const channel = deps.channelBinder.channels[0]!;
    expect(channel.binding).toEqual({ kind: 'akx-epoch-key', epoch: 42, epochPublic });
    expect(channel.pinnedSpkiSha256).toBeUndefined();

    // Phase 3 ran the AKX check set.
    const ids = session.report.localVerification.checks.map((c) => c.id);
    expect(ids).toContain('epoch-key-binding');
    expect(ids).not.toContain('nonce-freshness');

    await session.close();
  });
});

describe('per-check progress events (Lace checklist UI)', () => {
  it('emits a check event per local check, in order, inside phase 3', async () => {
    const deps = fastMocks();
    const events: PhaseEvent[] = [];
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);
    const session = await verifier.establishVerifiedSession((e) => events.push(e));

    const checkEvents = events.filter((e) => e.status === 'check');
    expect(checkEvents).toHaveLength(9);
    expect(checkEvents.map((e) => e.check.id)).toEqual([...LOCAL_CHECK_IDS]);
    expect(checkEvents.every((e) => e.phase === 'verify-locally')).toBe(true);
    expect(checkEvents.every((e) => e.check.status === 'passed')).toBe(true);

    // All nine land between phase 3's 'started' and its 'completed'.
    const started = events.findIndex((e) => e.phase === 'verify-locally' && e.status === 'started');
    const completed = events.findIndex((e) => e.phase === 'verify-locally' && e.status === 'completed');
    for (const e of checkEvents) {
      const i = events.indexOf(e);
      expect(i).toBeGreaterThan(started);
      expect(i).toBeLessThan(completed);
    }

    // Additive: the batch in the report is unchanged and matches the stream.
    expect(session.report.localVerification.checks).toEqual(checkEvents.map((e) => e.check));
    await session.close();
  });

  it('delivers the failing check event before LocalCheckFailedError', async () => {
    const deps = fastMocks();
    deps.localVerifier.failCheck = 'tpm-quote-signature';
    const events: PhaseEvent[] = [];
    const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);

    const error = await verifier.establishVerifiedSession((e) => events.push(e)).catch((e) => e);
    expect(error).toBeInstanceOf(LocalCheckFailedError);
    expect(error.checkId).toBe('tpm-quote-signature');

    // The failing check streamed (status 'failed'), before the phase failed —
    // and the run continued through all nine checks first.
    const failedCheck = events.findIndex(
      (e) => e.status === 'check' && e.check.id === 'tpm-quote-signature' && e.check.status === 'failed',
    );
    const phaseFailed = events.findIndex((e) => e.phase === 'verify-locally' && e.status === 'failed');
    expect(failedCheck).toBeGreaterThan(-1);
    expect(phaseFailed).toBeGreaterThan(failedCheck);
    expect(events.filter((e) => e.status === 'check')).toHaveLength(9);
  });
});
