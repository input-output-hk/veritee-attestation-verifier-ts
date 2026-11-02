import { describe, expect, it } from 'vitest';
import {
  ChannelBindingError,
  DEMO_VERIFICATION_PHASES,
  DemoAttestationVerifier,
  LocalCheckFailedError,
  expectedValuesFromPin,
  type PhaseEvent,
} from '../src/index.js';
import {
  FIXTURE_CONFIG,
  FIXTURE_DEMO_PIN,
  MockBoundChannel,
  createMockDependencies,
} from '../src/mocks/index.js';

const demoConfig = {
  proofServerApiUrl: FIXTURE_CONFIG.proofServerApiUrl,
  amdRootCertificates: FIXTURE_CONFIG.amdRootCertificates,
};

const completedPhases = (events: PhaseEvent[]) =>
  events.filter((e) => e.status === 'completed').map((e) => e.phase);

describe('demo session', () => {
  it('runs phases 1, 3, and 5 against the pin and does not call the ledger or the Warden', async () => {
    const deps = createMockDependencies({ latencyMs: 0 });
    let ledgerCalls = 0;
    let wardenCalls = 0;
    deps.ledgerClient.fetchExpectedValues = async () => {
      ledgerCalls += 1;
      throw new Error('demo session must not fetch expected values');
    };
    deps.wardenClient.verifyAttestation = async () => {
      wardenCalls += 1;
      throw new Error('demo session must not call the Warden');
    };
    const seen: string[] = [];
    const verify = deps.localVerifier.verify.bind(deps.localVerifier);
    deps.localVerifier.verify = async (evidence, expected, roots, onCheck) => {
      seen.push(expected.record.policy.launchMeasurement ?? '');
      expect(expected.ledger).toBeUndefined();
      expect(expected.record.registrationId).toBe('00'.repeat(32));
      expect(expected.record.pcrs[0]).toBe(FIXTURE_DEMO_PIN.pcrs[0]);
      expect(expected.record.pcrs[4]).toBe(FIXTURE_DEMO_PIN.pcrs[4]);
      expect(expected.record.applicationDiskRoothash).toBe(FIXTURE_DEMO_PIN.applicationDiskRoothash);
      expect(expected.record.policy.imageId).toBe(FIXTURE_DEMO_PIN.imageId);
      return verify(evidence, expected, roots, onCheck);
    };

    const events: PhaseEvent[] = [];
    const demo = new DemoAttestationVerifier(deps, demoConfig);
    const session = await demo.establishDemoSession(FIXTURE_DEMO_PIN, (e) => events.push(e));

    expect(completedPhases(events)).toEqual([...DEMO_VERIFICATION_PHASES]);
    expect(events.some((e) => e.phase === 'fetch-expected-values' || e.phase === 'warden-verify')).toBe(false);
    expect(ledgerCalls).toBe(0);
    expect(wardenCalls).toBe(0);
    expect(seen).toEqual([FIXTURE_DEMO_PIN.launchMeasurement]);
    expect(session.report).not.toHaveProperty('wardenVerdict');
    expect(session.report.localVerification.checks).toHaveLength(9);

    const response = await session.prove({ body: new Uint8Array([1, 2, 3]) });
    expect(response.status).toBe(200);
    expect(deps.channelBinder.channels).toHaveLength(1);
    expect(deps.channelBinder.channels[0]!.pinnedSpkiSha256).toBe('38'.repeat(32));

    await session.close();
  });

  it('does not bind the channel when a local check fails', async () => {
    const deps = createMockDependencies({ latencyMs: 0 });
    deps.localVerifier.failCheck = 'nonce-freshness';
    const demo = new DemoAttestationVerifier(deps, demoConfig);
    const error = await demo.establishDemoSession(FIXTURE_DEMO_PIN).catch((e) => e);
    expect(error).toBeInstanceOf(LocalCheckFailedError);
    expect((error as LocalCheckFailedError).checkId).toBe('nonce-freshness');
    expect(deps.channelBinder.channels).toHaveLength(0);
  });

  it('fails the roothash cross-check when the pin does not match attestation.json', async () => {
    const deps = createMockDependencies({ latencyMs: 0 });
    const demo = new DemoAttestationVerifier(deps, demoConfig);
    const pin = { ...FIXTURE_DEMO_PIN, applicationDiskRoothash: 'cd'.repeat(32) };
    const error = await demo.establishDemoSession(pin).catch((e) => e);
    expect(error).toBeInstanceOf(LocalCheckFailedError);
    expect((error as LocalCheckFailedError).checkId).toBe('pcr15-recompute');
    expect(deps.channelBinder.channels).toHaveLength(0);
  });

  it('rejects a malformed pin before fetching evidence', async () => {
    const deps = createMockDependencies({ latencyMs: 0 });
    let evidenceCalls = 0;
    const obtain = deps.evidenceProvider.obtainEvidence.bind(deps.evidenceProvider);
    deps.evidenceProvider.obtainEvidence = async (nonce) => {
      evidenceCalls += 1;
      return obtain(nonce);
    };
    const demo = new DemoAttestationVerifier(deps, demoConfig);
    await expect(
      demo.establishDemoSession({ ...FIXTURE_DEMO_PIN, launchMeasurement: 'abcd' }),
    ).rejects.toThrow('launchMeasurement must be 48 bytes of hex');
    expect(evidenceCalls).toBe(0);
  });

  it('re-runs the demo phases when the bound channel stops being usable', async () => {
    const deps = createMockDependencies({ latencyMs: 0 });
    const demo = new DemoAttestationVerifier(deps, demoConfig);
    const session = await demo.establishDemoSession(FIXTURE_DEMO_PIN);

    await session.prove({ body: new Uint8Array(0) });
    (deps.channelBinder.channels[0] as MockBoundChannel).simulateReboot();
    const response = await session.prove({ body: new Uint8Array(0) });

    expect(response.status).toBe(200);
    expect(deps.channelBinder.channels).toHaveLength(2);
    expect(session.report.phases.some((e) => e.phase === 'warden-verify')).toBe(false);
    await session.close();
  });

  it('fails channel binding when no attested endpoint matches the proof-server host', async () => {
    const deps = createMockDependencies({ latencyMs: 0 });
    const demo = new DemoAttestationVerifier(deps, {
      ...demoConfig,
      proofServerApiUrl: 'https://unlisted.mock.local',
    });
    const error = await demo.establishDemoSession(FIXTURE_DEMO_PIN).catch((e) => e);
    expect(error).toBeInstanceOf(ChannelBindingError);
    expect(error.message).toMatch(/unlisted\.mock\.local/);
  });
});

describe('expectedValuesFromPin', () => {
  it('normalizes hex and leaves the ledger unset', () => {
    const expected = expectedValuesFromPin({
      ...FIXTURE_DEMO_PIN,
      launchMeasurement: FIXTURE_DEMO_PIN.launchMeasurement.toUpperCase(),
    });
    expect(expected.ledger).toBeUndefined();
    expect(expected.record.policy.format).toBe('bare-policy');
    expect(expected.record.policy.launchMeasurement).toBe(FIXTURE_DEMO_PIN.launchMeasurement);
    expect(expected.revocation.revoked).toBe(false);
  });
});
