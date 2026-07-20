import type { BoundChannel, HexString } from '../types.js';

/**
 * Phase 5 — Bind the channel.
 *
 * Opens TLS to the proof-server API hostname and verifies that the presented
 * certificate's SPKI SHA-256 equals the attested pin — the value sealed into
 * PCR15 during phase 3. The pin is fixed for the session.
 *
 * This step ties phases 1–4 to *this* connection; without it the flow
 * verifies that a TEE exists, but not that it is the one being talked to.
 * A proxy with a publicly valid certificate fails here by construction,
 * because its SPKI won't match the attested pin.
 *
 * Real implementation note: the servers now present publicly-valid (Let's
 * Encrypt) certificates, so the TLS handshake itself succeeds in a plain
 * browser fetch — no custom root injection needed. The attestation→connection
 * binding is the SPKI-pin check, which needs access to the peer certificate's
 * public key (e.g. the Electron main process, or a platform TLS hook). This is
 * the main integration point to settle with the Lace team (issue #5).
 */
export interface ChannelBinder {
  /**
   * @param proofServerApiUrl base URL of the proof-server API hostname.
   * @param attestedSpkiSha256 the SPKI SHA-256 (hex) for the api endpoint,
   *   taken from attestation.json `webserver_tls` and PCR15-verified.
   */
  bind(proofServerApiUrl: string, attestedSpkiSha256: HexString): Promise<BoundChannel>;
}
