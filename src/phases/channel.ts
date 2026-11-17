// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import type { BoundChannel, ChannelBindingMaterial } from '../types.js';

/**
 * Phase 5 — Bind the channel.
 *
 * Ties phases 1–4 to *this* connection; without it the flow verifies that a
 * TEE exists, but not that it is the one being talked to. Two bindings exist
 * side by side (selected by the material the orchestrator resolves from the
 * evidence — see {@link ChannelBindingMaterial}):
 *
 *  - **SPKI pin** (`NodeTlsChannelBinder`): opens TLS to the proof-server API
 *    hostname and verifies the presented certificate's SPKI SHA-256 equals the
 *    attested pin sealed into PCR15. A proxy with a publicly valid certificate
 *    fails by construction because its SPKI won't match. Needs access to the
 *    peer certificate, so it is Node/Electron-main only.
 *
 *  - **AKX attested key exchange** (`AkxChannelBinder`, veritee-vm PR #16):
 *    runs the two-tier handshake against the attestation server — the
 *    attested epoch key signs a transcript containing our fresh nonce, HPKE
 *    derives directional AEAD record keys, and requests tunnel end-to-end
 *    encrypted through POST /proxy. A MITM cannot complete the handshake
 *    without the enclave-held epoch secret. Plain `fetch` transport, so it
 *    also runs in a browser/extension.
 */
export interface ChannelBinder {
  /**
   * @param proofServerApiUrl base URL of the proof-server API hostname
   *   (SPKI flow connects to it; the AKX flow reaches the proof server via the
   *   enclave-side proxy instead and ignores it).
   * @param material the attested binding material resolved from the verified
   *   evidence. Implementations must reject a material kind they don't handle.
   */
  bind(proofServerApiUrl: string, material: ChannelBindingMaterial): Promise<BoundChannel>;
}
