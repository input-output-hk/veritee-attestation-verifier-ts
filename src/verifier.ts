// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import {
  AttestationVerificationError,
  DappRevokedError,
  LocalCheckFailedError,
  WardenRejectedError,
} from './errors.js';
import { generateNonce, type EvidenceProvider } from './phases/evidence.js';
import type { LedgerClient } from './phases/expectedValues.js';
import type { LocalVerifier } from './phases/localVerify.js';
import type { WardenClient } from './phases/warden.js';
import type { ChannelBinder } from './phases/channel.js';
import { resolveChannelBindingMaterial } from './phases/bindingMaterial.js';
import type {
  BoundChannel,
  ChannelRequest,
  ChannelResponse,
  PhaseEvent,
  PhaseListener,
  ProveRequest,
  ProveResponse,
  VerificationPhase,
  VerificationReport,
  VerifierConfig,
} from './types.js';

const DEFAULT_SESSION_TTL_MS = 60 * 60 * 1000;

/**
 * The five pluggable dependencies of the verification pipeline — one per
 * phase (phase 6, prove, lives on the BoundChannel produced by phase 5).
 *
 * Lace integrates by wiring these; `createMockDependencies()` provides a
 * fully mocked set until the real implementations land.
 */
export interface VerifierDependencies {
  evidenceProvider: EvidenceProvider;
  ledgerClient: LedgerClient;
  localVerifier: LocalVerifier;
  wardenClient: WardenClient;
  channelBinder: ChannelBinder;
}

/**
 * A verified session over which the application may be called.
 *
 * Re-verification cadence is per-session, not per-request: a call re-runs
 * phases 1–5 only when the channel stops being usable (cert rotation, e.g. VM
 * reboot / renewal, or a dropped AKX session) or when the session TTL elapses.
 */
export interface VerifiedSession {
  /** Report of the pipeline run that established the current channel. */
  readonly report: VerificationReport;
  /** `POST /prove`. */
  prove(request: ProveRequest): Promise<ProveResponse>;
  /**
   * Any request the bound channel carries, e.g. `POST /check`. On AKX the
   * path must be in the deployment's measured proxy allowlist.
   */
  request(request: ChannelRequest): Promise<ChannelResponse>;
  close(): Promise<void>;
}

export class AttestationVerifier {
  readonly #deps: VerifierDependencies;
  readonly #config: VerifierConfig;

  constructor(deps: VerifierDependencies, config: VerifierConfig) {
    this.#deps = deps;
    this.#config = config;
  }

  /**
   * Runs phases 1–5 and returns a session bound to the attested channel.
   * Throws AttestationVerificationError (or a subclass) on any hard failure.
   */
  async establishVerifiedSession(onPhase?: PhaseListener): Promise<VerifiedSession> {
    const { report, channel } = await this.#runPipeline(onPhase);
    return new Session(this, report, channel, this.#config.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS, onPhase);
  }

  /** @internal used by Session for re-verification. */
  async _reverify(onPhase?: PhaseListener): Promise<{ report: VerificationReport; channel: BoundChannel }> {
    return this.#runPipeline(onPhase);
  }

  async #runPipeline(onPhase?: PhaseListener): Promise<{ report: VerificationReport; channel: BoundChannel }> {
    const events: PhaseEvent[] = [];
    const emit = (event: PhaseEvent) => {
      events.push(event);
      onPhase?.(event);
    };
    const run = async <T>(phase: VerificationPhase, fn: () => Promise<T>, detail?: (r: T) => string): Promise<T> => {
      emit({ phase, status: 'started' });
      try {
        const result = await fn();
        const event: PhaseEvent = { phase, status: 'completed' };
        const d = detail?.(result);
        if (d !== undefined) (event as { detail?: string }).detail = d;
        emit(event);
        return result;
      } catch (cause) {
        const error =
          cause instanceof AttestationVerificationError
            ? cause
            : new AttestationVerificationError(phase, `phase '${phase}' failed`, { cause });
        emit({ phase, status: 'failed', error });
        throw error;
      }
    };

    // Phase 1 — obtain evidence with a fresh nonce.
    const nonce = generateNonce();
    const evidence = await run(
      'obtain-evidence',
      () => this.#deps.evidenceProvider.obtainEvidence(nonce),
      () => `nonce=${nonce.slice(0, 16)}…`,
    );

    // Phase 2 — resolve the latest non-revoked registration for the application.
    const expected = await run(
      'fetch-expected-values',
      async () => {
        const values = await this.#deps.ledgerClient.fetchExpectedValues(this.#config.applicationId);
        if (values.revocation.revoked) {
          throw new DappRevokedError(this.#config.applicationId, values.revocation.reason);
        }
        return values;
      },
      // Name the registration and, when resolved through the pointer, the
      // ledger contract it came from — so a checklist can show *which* chain
      // state was trusted, not just that some state was.
      (values) =>
        `registration=${values.record.registrationId.slice(0, 16)}…` +
        (values.ledger
          ? ` ledger=${values.ledger.ledgerAddress.slice(0, 16)}… (pointer update #${values.ledger.pointerUpdateCount})`
          : ''),
    );

    // Phase 3 — local verification rooted in the shipped AMD certificates.
    // Each check settling is surfaced as a 'check' event so checklist UIs can
    // animate rows individually; the failing check's event is delivered
    // before LocalCheckFailedError is thrown below.
    const localVerification = await run('verify-locally', async () => {
      const result = await this.#deps.localVerifier.verify(
        evidence,
        expected,
        this.#config.amdRootCertificates,
        (check) => emit({ phase: 'verify-locally', status: 'check', check }),
      );
      const failed = result.checks.find((c) => c.status === 'failed');
      if (failed || !result.ok) {
        throw new LocalCheckFailedError(
          failed?.id ?? 'snp-signature-chain',
          failed?.detail ?? 'verifier reported not ok',
        );
      }
      return result;
    }, (r) => `${r.checks.length} checks passed`);

    // Phase 4 — Warden defense-in-depth, against the resolved registration.
    const wardenVerdict = await run('warden-verify', async () => {
      const verdict = await this.#deps.wardenClient.verifyAttestation(
        expected.record.registrationId,
        evidence,
      );
      if (!verdict.verified) {
        throw new WardenRejectedError(verdict.detail);
      }
      return verdict;
    });

    // Phase 5 — bind the channel to the attested material: the AKX epoch key
    // when the evidence carries one, else the PCR15-attested SPKI pin.
    const channel = await run('bind-channel', () => {
      const material = resolveChannelBindingMaterial(evidence, this.#config.proofServerApiUrl);
      return this.#deps.channelBinder.bind(this.#config.proofServerApiUrl, material);
    });

    const report: VerificationReport = {
      phases: events,
      evidence,
      expected,
      localVerification,
      wardenVerdict,
      establishedAt: Date.now(),
    };
    return { report, channel };
  }
}

class Session implements VerifiedSession {
  #verifier: AttestationVerifier;
  #channel: BoundChannel;
  #ttlMs: number;
  #onPhase: PhaseListener | undefined;
  #closed = false;
  #checking: Promise<BoundChannel> | undefined;
  report: VerificationReport;

  constructor(
    verifier: AttestationVerifier,
    report: VerificationReport,
    channel: BoundChannel,
    ttlMs: number,
    onPhase?: PhaseListener,
  ) {
    this.#verifier = verifier;
    this.report = report;
    this.#channel = channel;
    this.#ttlMs = ttlMs;
    this.#onPhase = onPhase;
  }

  prove(request: ProveRequest): Promise<ProveResponse> {
    return this.#exchange('prove call failed', (channel) => channel.prove(request));
  }

  request(request: ChannelRequest): Promise<ChannelResponse> {
    const label = `${request.method ?? 'POST'} ${request.path}`;
    return this.#exchange(`${label} failed`, (channel) => channel.request(request), label);
  }

  /** Runs one exchange on a usable channel and reports it as the `prove` phase. */
  async #exchange(
    failure: string,
    send: (channel: BoundChannel) => Promise<ChannelResponse>,
    label?: string,
  ): Promise<ChannelResponse> {
    if (this.#closed) throw new Error('session is closed');
    const channel = await this.#usableChannel();

    const emit = (event: PhaseEvent) => this.#onPhase?.(event);
    emit({ phase: 'prove', status: 'started' });
    try {
      const response = await send(channel);
      const status = `status=${response.status}`;
      emit({ phase: 'prove', status: 'completed', detail: label ? `${label} ${status}` : status });
      return response;
    } catch (cause) {
      const error = new AttestationVerificationError('prove', failure, { cause });
      emit({ phase: 'prove', status: 'failed', error });
      throw error;
    }
  }

  /**
   * The current channel, re-verified first when its TTL has elapsed or it is
   * no longer usable. Concurrent callers share one check, so a dead channel
   * leads to one re-verification and not one per waiting request.
   */
  #usableChannel(): Promise<BoundChannel> {
    this.#checking ??= this.#refresh().finally(() => {
      this.#checking = undefined;
    });
    return this.#checking;
  }

  async #refresh(): Promise<BoundChannel> {
    const expired = Date.now() - this.report.establishedAt > this.#ttlMs;
    if (expired || !(await this.#channel.isUsable())) {
      await this.#channel.close();
      const { report, channel } = await this.#verifier._reverify(this.#onPhase);
      this.report = report;
      this.#channel = channel;
    }
    return this.#channel;
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    await this.#channel.close();
  }
}
