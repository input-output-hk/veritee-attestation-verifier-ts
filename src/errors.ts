// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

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

/**
 * The application's active registration is revoked — i.e. there is no
 * non-revoked registration under the application id (phase 2).
 */
export class DappRevokedError extends AttestationVerificationError {
  constructor(applicationId: string, reason?: string) {
    super(
      'fetch-expected-values',
      `application '${applicationId}' has no non-revoked registration${reason ? `: ${reason}` : ''}`,
    );
    this.name = 'DappRevokedError';
  }
}

/** No registration exists on-chain under the application id (phase 2). */
export class NotRegisteredError extends AttestationVerificationError {
  constructor(applicationId: string) {
    super(
      'fetch-expected-values',
      `no on-chain registration found for application '${applicationId}'`,
    );
    this.name = 'NotRegisteredError';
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
 * The proof server's TLS certificate SPKI does not match the attested pin
 * (phase 5). Indicates a MITM or a stale pin after a cert rotation.
 */
export class ChannelBindingError extends AttestationVerificationError {
  constructor(detail: string) {
    super('bind-channel', `channel binding failed: ${detail}`);
    this.name = 'ChannelBindingError';
  }
}
