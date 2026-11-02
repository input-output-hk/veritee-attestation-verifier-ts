import { AttestationVerificationError, LocalCheckFailedError } from './errors.js';
import { expectedValuesFromPin, type DemoMeasurementPin } from './demoPin.js';
import { generateNonce, type EvidenceProvider } from './phases/evidence.js';
import type { LocalVerifier } from './phases/localVerify.js';
import type { ChannelBinder } from './phases/channel.js';
import { resolveChannelBindingMaterial } from './phases/bindingMaterial.js';
import type {
  AttestationEvidence,
  BoundChannel,
  ExpectedValues,
  LocalVerificationResult,
  PemString,
  PhaseEvent,
  PhaseListener,
  ProveRequest,
  ProveResponse,
  VerificationPhase,
} from './types.js';

const DEFAULT_SESSION_TTL_MS = 60 * 60 * 1000;

/**
 * Dependencies of the demo pipeline. There is no ledger client and no Warden
 * client: expected measurements come from {@link DemoMeasurementPin}, and
 * nothing records the session.
 */
export interface DemoVerifierDependencies {
  evidenceProvider: EvidenceProvider;
  localVerifier: LocalVerifier;
  channelBinder: ChannelBinder;
}

/** What the demo session needs besides the pin. No Warden URL, no application id. */
export interface DemoVerifierConfig {
  /** Proof-server API base URL (Caddy API hostname → :6300). */
  proofServerApiUrl: string;
  /** Shipped AMD ARK certificates. The VCEK in the quote is a leaf, never an anchor. */
  amdRootCertificates: PemString[];
  /** How long a bound channel may be reused before phases 1, 3, and 5 run again. */
  sessionTtlMs?: number;
}

/**
 * Report of a demo session. There is no Warden verdict: the demo does not
 * call the Warden, and this type has nowhere to put a fabricated one.
 */
export interface DemoVerificationReport {
  phases: PhaseEvent[];
  evidence: AttestationEvidence;
  /** Built from the pin. `ledger` is absent. */
  expected: ExpectedValues;
  localVerification: LocalVerificationResult;
  establishedAt: number;
}

/** A demo session over which /prove may be called. Re-verification repeats phases 1, 3, and 5. */
export interface DemoVerifiedSession {
  readonly report: DemoVerificationReport;
  prove(request: ProveRequest): Promise<ProveResponse>;
  close(): Promise<void>;
}

const DEMO_PHASES = ['obtain-evidence', 'verify-locally', 'bind-channel'] as const satisfies readonly VerificationPhase[];

/**
 * Demo attestation session for a non-production client (Moth).
 *
 * Runs phase 1 (fresh evidence), phase 3 (local checks against the pinned
 * measurements), phase 5 (bind the channel), then phase 6 (`prove`). It does
 * not fetch a ledger registration and it does not call the Warden.
 */
export class DemoAttestationVerifier {
  readonly #deps: DemoVerifierDependencies;
  readonly #config: DemoVerifierConfig;

  constructor(deps: DemoVerifierDependencies, config: DemoVerifierConfig) {
    this.#deps = deps;
    this.#config = config;
  }

  /**
   * Checks `pin` locally and returns a session bound to the attested channel.
   * Throws before any network call if `pin` is not well-formed. A failed
   * local check throws {@link LocalCheckFailedError} and does not bind.
   */
  async establishDemoSession(pin: DemoMeasurementPin, onPhase?: PhaseListener): Promise<DemoVerifiedSession> {
    const normalized = expectedValuesFromPin(pin);
    const { report, channel } = await this.#runPipeline(normalized, onPhase);
    return new DemoSession(
      () => this.#runPipeline(normalized, onPhase),
      report,
      channel,
      this.#config.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS,
      onPhase,
    );
  }

  async #runPipeline(
    expected: ExpectedValues,
    onPhase?: PhaseListener,
  ): Promise<{ report: DemoVerificationReport; channel: BoundChannel }> {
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

    const nonce = generateNonce();
    const evidence = await run(
      'obtain-evidence',
      () => this.#deps.evidenceProvider.obtainEvidence(nonce),
      () => `nonce=${nonce.slice(0, 16)}…`,
    );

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

    const channel = await run('bind-channel', () => {
      const material = resolveChannelBindingMaterial(evidence, this.#config.proofServerApiUrl);
      return this.#deps.channelBinder.bind(this.#config.proofServerApiUrl, material);
    });

    const report: DemoVerificationReport = {
      phases: events,
      evidence,
      expected,
      localVerification,
      establishedAt: Date.now(),
    };
    return { report, channel };
  }
}

class DemoSession implements DemoVerifiedSession {
  #reverify: () => Promise<{ report: DemoVerificationReport; channel: BoundChannel }>;
  #channel: BoundChannel;
  #ttlMs: number;
  #onPhase: PhaseListener | undefined;
  #closed = false;
  report: DemoVerificationReport;

  constructor(
    reverify: () => Promise<{ report: DemoVerificationReport; channel: BoundChannel }>,
    report: DemoVerificationReport,
    channel: BoundChannel,
    ttlMs: number,
    onPhase?: PhaseListener,
  ) {
    this.#reverify = reverify;
    this.report = report;
    this.#channel = channel;
    this.#ttlMs = ttlMs;
    this.#onPhase = onPhase;
  }

  async prove(request: ProveRequest): Promise<ProveResponse> {
    if (this.#closed) throw new Error('session is closed');

    const expired = Date.now() - this.report.establishedAt > this.#ttlMs;
    if (expired || !(await this.#channel.isUsable())) {
      await this.#channel.close();
      const { report, channel } = await this.#reverify();
      this.report = report;
      this.#channel = channel;
    }

    const emit = (event: PhaseEvent) => this.#onPhase?.(event);
    emit({ phase: 'prove', status: 'started' });
    try {
      const response = await this.#channel.prove(request);
      emit({ phase: 'prove', status: 'completed', detail: `status=${response.status}` });
      return response;
    } catch (cause) {
      const error = new AttestationVerificationError('prove', 'prove call failed', { cause });
      emit({ phase: 'prove', status: 'failed', error });
      throw error;
    }
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    await this.#channel.close();
  }
}

export const DEMO_VERIFICATION_PHASES: readonly VerificationPhase[] = DEMO_PHASES;
