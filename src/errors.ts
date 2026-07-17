import type { LocalCheckId, VerificationPhase } from './types.js';

/**
 * Base error for the verification pipeline. Every failure carries the phase
 * it happened in, so Lace can surface "verification failed at <phase>".
 */
export class AttestationVerificationError extends Error {
  readonly phase: VerificationPhase;

  constructor(phase: VerificationPhase, message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'AttestationVerificationError';
    this.phase = phase;
  }
}

/** A local verification check failed (phase 3). All are hard failures. */
export class LocalCheckFailedError extends AttestationVerificationError {
  readonly checkId: LocalCheckId;

  constructor(checkId: LocalCheckId, detail: string) {
    super('verify-locally', `local check '${checkId}' failed: ${detail}`);
    this.name = 'LocalCheckFailedError';
    this.checkId = checkId;
  }
}

/** The dapp_id is present in the ledger's revocation map (phase 2). */
export class DappRevokedError extends AttestationVerificationError {
  constructor(dappId: string, reason?: string) {
    super(
      'fetch-expected-values',
      `dapp '${dappId}' is revoked${reason ? `: ${reason}` : ''}`,
    );
    this.name = 'DappRevokedError';
  }
}

/** The Warden's verify_attestation endpoint rejected the evidence (phase 4). */
export class WardenRejectedError extends AttestationVerificationError {
  constructor(detail?: string) {
    super('warden-verify', `warden rejected attestation${detail ? `: ${detail}` : ''}`);
    this.name = 'WardenRejectedError';
  }
}

/**
 * The proof server's TLS certificate does not chain to the attested
 * webserver_rootca (phase 5). Indicates a MITM or a stale CA after reboot.
 */
export class ChannelBindingError extends AttestationVerificationError {
  constructor(detail: string) {
    super('bind-channel', `channel binding failed: ${detail}`);
    this.name = 'ChannelBindingError';
  }
}
