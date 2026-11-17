// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * A real, replayable proving request for the proof server's POST /prove:
 * a single-output zswap transaction ('midnight/zswap/output' circuit) built
 * offline with sampled keys, serialized by the ledger's createProvingPayload.
 * The prover is stateless, so replaying it always yields a fresh ~4.9 kB ZK
 * proof — which makes it a genuine end-to-end payload for the attested
 * channel demo (no server-side changes needed while the proxy upstream is
 * pinned to /prove).
 *
 * Regenerate (payload is coupled to the proof-server serialization era —
 * currently 8.x) with @midnight-ntwrk/midnight-js-protocol:
 *   coin  = createShieldedCoinInfo('00'.repeat(32), 1n)
 *   out   = ZswapOutput.new(coin, 0, sampleCoinPublicKey(), sampleEncryptionPublicKey())
 *   tx    = Transaction.fromParts('preprod', ZswapOffer.fromOutput(out, type, 1n))
 *   tx.prove({ prove: (pre, _key, bind) => capture(createProvingPayload(pre, bind, undefined)) }, ...)
 */
export const ZSWAP_PROVE_PAYLOAD_B64 =
  'bWlkbmlnaHQ6KHByb29mLXByZWltYWdlLXZlcnNpb25lZCxvcHRpb24ocHJvdmluZy1kYXRhKSxvcHRpb24oZnItYmxzKSk6' +
  'ASwEHQJvRzllAQnTAZVf4AGabNMGtF8KmWJoSsOgsrmXuBE9MAAAcQJvZTM/+a4qJWndfsaH5akQ/SabHbHsck22w3vj7MH3' +
  'FgAABHNR+HWbuaE0nkj7MptpLdtEfxCJ2m9DdEZ2cBUYtB4bAwABAcEBBAQAwQEEBADIQQEEBAREBASAEQNvO8EY1nH6HTQb' +
  '1sQW2xNVOBrjY7z1SmeBTjK8C995KkUChQLBAQQEBDgEhQLBAQQECMhBAQQEAChEAEUCiQLAQQEEBBQwBAgAQAQEBAhEBAhz' +
  '//////7////+W/7/AqS9UwXYoQkI2DkzSH2dKVOn7XNz//////7////+W/7/AqS9UwXYoQkI2DkzSH2dKVOn7XNzOfPNYpwW' +
  't1PFZyCZv8SbJDC1VWjJ4eZs4jYzYijTK21zDCAVc3KPo9/zZxJ2WCY1+zbHPALaLwvqO+LLBmb+UEpFAgQAcwLnjkWsJC/K' +
  'TWjAQuTV7/BKnCWXapOpJQV2SFobK01UAFRtaWRuaWdodC96c3dhcC9vdXRwdXQAAA==';
