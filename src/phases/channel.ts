import type { BoundChannel, PemString } from '../types.js';

/**
 * Phase 5 — Bind the channel.
 *
 * Opens TLS to the proof-server API hostname and verifies that the presented
 * certificate chains to the attested webserver_rootca — the per-boot CA whose
 * hash was verified inside PCR15 during phase 3. The CA is pinned for the
 * session.
 *
 * This step ties phases 1–4 to *this* connection; without it the flow
 * verifies that a TEE exists, but not that it is the one being talked to.
 * A proxy with a publicly valid certificate fails here by construction.
 *
 * Real implementation note: browser/Electron TLS stacks don't expose custom
 * root pinning on fetch(); in Lace this will need the main-process (Node)
 * https agent with `ca: attestedRootCa`, or an equivalent transport hook.
 */
export interface ChannelBinder {
  bind(proofServerApiUrl: string, attestedRootCa: PemString): Promise<BoundChannel>;
}
