// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * Mock implementations of the five verification-phase interfaces.
 *
 * Every mock:
 *   - returns coherent fixture data (see fixtures.ts);
 *   - simulates latency (default 25 ms) so Lace UI states are exercised;
 *   - supports failure injection via `MockOptions`, so both the happy path
 *     and every failure path can be integrated before real logic exists.
 *
 * Replace these one at a time with real implementations; the orchestrator
 * and the Lace-facing API do not change.
 */

import { ChannelBindingError } from '../errors.js';
import type { EvidenceProvider } from '../phases/evidence.js';
import type { LedgerClient } from '../phases/expectedValues.js';
import type { LocalVerifier } from '../phases/localVerify.js';
import type { WardenClient } from '../phases/warden.js';
import type { ChannelBinder } from '../phases/channel.js';
import type { VerifierDependencies } from '../verifier.js';
import type {
  AttestationEvidence,
  BoundChannel,
  ChannelBindingMaterial,
  CheckResult,
  ExpectedValues,
  HexString,
  LocalCheckId,
  LocalVerificationResult,
  PemString,
  ChannelRequest,
  ChannelResponse,
  ProveRequest,
  ProveResponse,
  WardenVerdict,
} from '../types.js';
import { AKX_LOCAL_CHECK_IDS, LOCAL_CHECK_IDS } from '../types.js';
import {
  buildFixtureEvidence,
  buildFixtureExpectedValues,
} from './fixtures.js';

export * from './fixtures.js';

export interface MockOptions {
  /** Simulated network/computation latency per call, in ms. Default 25. */
  latencyMs?: number;
}

const delay = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export class MockEvidenceProvider implements EvidenceProvider {
  #latencyMs: number;
  /** When set, the returned evidence carries this nonce instead of the requested one (simulates replay). */
  simulateStaleNonce = false;

  constructor(options: MockOptions = {}) {
    this.#latencyMs = options.latencyMs ?? 25;
  }

  async obtainEvidence(nonce: HexString): Promise<AttestationEvidence> {
    await delay(this.#latencyMs);
    const effectiveNonce = this.simulateStaleNonce ? 'f'.repeat(64) : nonce;
    return buildFixtureEvidence(effectiveNonce);
  }
}

export class MockLedgerClient implements LedgerClient {
  #latencyMs: number;
  /** Flip to simulate every registration under the application being revoked. */
  simulateRevoked = false;

  constructor(options: MockOptions = {}) {
    this.#latencyMs = options.latencyMs ?? 25;
  }

  async fetchExpectedValues(applicationId: HexString): Promise<ExpectedValues> {
    await delay(this.#latencyMs);
    const values = buildFixtureExpectedValues();
    values.record.applicationId = applicationId;
    if (this.simulateRevoked) {
      values.revocation = { revoked: true, reason: 'mock: all registrations revoked' };
    }
    return values;
  }
}

export class MockLocalVerifier implements LocalVerifier {
  #latencyMs: number;
  /** Set to a check id to make that (and only that) check fail. */
  failCheck: LocalCheckId | undefined;

  constructor(options: MockOptions & { failCheck?: LocalCheckId } = {}) {
    this.#latencyMs = options.latencyMs ?? 25;
    this.failCheck = options.failCheck;
  }

  async verify(
    evidence: AttestationEvidence,
    expected: ExpectedValues,
    _amdRootCertificates: PemString[],
    onCheck?: (check: CheckResult) => void,
  ): Promise<LocalVerificationResult> {
    await delay(this.#latencyMs);

    // One real cross-check even in the mock: the app-disk root hash served in
    // attestation.json must equal the on-chain value (input to pcr15-recompute).
    const roothashMismatch =
      evidence.attestationJson.applicationDiskRoothash !==
      expected.record.applicationDiskRoothash;

    // Mirror the real verifier's check selection: AKX evidence swaps
    // nonce-freshness for epoch-key-binding. Checks settle one at a time
    // (staggered like the real crypto) and stream through onCheck, so a
    // checklist UI animates the same way against the mock as for real.
    const ids = evidence.enclaveKey ? AKX_LOCAL_CHECK_IDS : LOCAL_CHECK_IDS;
    const checks: CheckResult[] = [];
    for (const id of ids) {
      await delay(this.#latencyMs / 5);
      let check: CheckResult;
      if (id === this.failCheck) {
        check = { id, status: 'failed', detail: 'mock: injected failure', mocked: true };
      } else if (id === 'pcr15-recompute' && roothashMismatch) {
        check = {
          id,
          status: 'failed',
          detail: 'attestation.json app-disk roothash does not match on-chain record',
          mocked: true,
        };
      } else {
        check = { id, status: 'passed', detail: 'mock: not actually verified', mocked: true };
      }
      checks.push(check);
      onCheck?.(check);
    }

    return { checks, ok: checks.every((c) => c.status === 'passed') };
  }
}

export class MockWardenClient implements WardenClient {
  #latencyMs: number;
  /** Flip to simulate the Warden rejecting the evidence. */
  simulateRejection = false;

  constructor(options: MockOptions = {}) {
    this.#latencyMs = options.latencyMs ?? 25;
  }

  async verifyAttestation(_registrationId: string, _evidence: AttestationEvidence): Promise<WardenVerdict> {
    await delay(this.#latencyMs);
    if (this.simulateRejection) {
      return { verified: false, detail: 'mock: reproducibility check failed' };
    }
    return {
      verified: true,
      recordingJobId: 'mock-recording-job-0001',
      callId: 'mock-call-0001',
      detail: 'mock: warden accepted',
    };
  }
}

export class MockChannelBinder implements ChannelBinder {
  #latencyMs: number;
  /** Flip to simulate the presented cert's SPKI not matching the attested pin (MITM). */
  simulateBindingFailure = false;
  /** All channels handed out so far (lets tests trigger reboot mid-session). */
  readonly channels: MockBoundChannel[] = [];

  constructor(options: MockOptions = {}) {
    this.#latencyMs = options.latencyMs ?? 25;
  }

  async bind(_proofServerApiUrl: string, material: ChannelBindingMaterial): Promise<BoundChannel> {
    await delay(this.#latencyMs);
    if (this.simulateBindingFailure) {
      throw new ChannelBindingError(
        'mock: presented certificate SPKI does not match the attested pin',
      );
    }
    const channel = new MockBoundChannel(material, this.#latencyMs);
    this.channels.push(channel);
    return channel;
  }
}

export class MockBoundChannel implements BoundChannel {
  readonly binding: ChannelBindingMaterial;
  /** Present when bound to an SPKI pin (mirrors the real Node channel). */
  readonly pinnedSpkiSha256?: HexString;
  #latencyMs: number;
  #usable = true;
  #closed = false;
  /** Number of prove() calls served over this channel. */
  proveCalls = 0;
  /** Method and path of every request served over this channel, prove() included. */
  readonly requests: { method: string; path: string }[] = [];

  constructor(binding: ChannelBindingMaterial, latencyMs: number) {
    this.binding = binding;
    if (binding.kind === 'spki-pin') this.pinnedSpkiSha256 = binding.spkiSha256;
    this.#latencyMs = latencyMs;
  }

  /** Simulates a cert rotation (e.g. VM reboot): the pinned SPKI stops matching. */
  simulateReboot(): void {
    this.#usable = false;
  }

  async isUsable(): Promise<boolean> {
    return this.#usable && !this.#closed;
  }

  async prove(request: ProveRequest): Promise<ProveResponse> {
    const response = await this.request({ ...request, method: 'POST', path: '/prove' });
    this.proveCalls += 1;
    return response;
  }

  async request(request: ChannelRequest): Promise<ChannelResponse> {
    if (this.#closed) throw new Error('channel is closed');
    if (!this.#usable) throw new ChannelBindingError('mock: pinned SPKI no longer matches');
    await delay(this.#latencyMs);
    this.requests.push({ method: request.method ?? 'POST', path: request.path });
    return {
      status: 200,
      body: new TextEncoder().encode(
        JSON.stringify({ mock: true, proof: 'MOCK-PROOF', echoBytes: request.body?.length ?? 0 }),
      ),
      headers: { 'content-type': 'application/json' },
    };
  }

  async close(): Promise<void> {
    this.#closed = true;
  }
}

/** All five mocks, wired and individually reachable for failure injection. */
export interface MockDependencies extends VerifierDependencies {
  evidenceProvider: MockEvidenceProvider;
  ledgerClient: MockLedgerClient;
  localVerifier: MockLocalVerifier;
  wardenClient: MockWardenClient;
  channelBinder: MockChannelBinder;
}

/** One-call setup for the fully mocked pipeline. */
export function createMockDependencies(options: MockOptions = {}): MockDependencies {
  return {
    evidenceProvider: new MockEvidenceProvider(options),
    ledgerClient: new MockLedgerClient(options),
    localVerifier: new MockLocalVerifier(options),
    wardenClient: new MockWardenClient(options),
    channelBinder: new MockChannelBinder(options),
  };
}
