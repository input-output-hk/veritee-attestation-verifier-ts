import type { AttestationEvidence, WardenVerdict } from '../types.js';

/**
 * Phase 4 — Warden verification (defense-in-depth).
 *
 * Real implementation will POST the evidence to the Warden's
 * /dapps/verify_attestation endpoint over TLS pinned to the shipped Warden
 * certificate. This is strictly additive to phase 3: Lace's trust is rooted
 * in the local, AMD-rooted verification, not in the Warden's answer.
 *
 * Note: each call writes an on-chain verification record — which is why the
 * cadence is per-session, not per-/prove-request.
 */
export interface WardenClient {
  verifyAttestation(registrationId: string, evidence: AttestationEvidence): Promise<WardenVerdict>;
}
