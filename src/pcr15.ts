import type { HexString } from './types.js';

/**
 * PCR15 recomputation (step 3.6 of the design document).
 *
 * PCR15 is not a static golden value — it is derived per boot from the app
 * disk root hash and the ephemeral Caddy root CA:
 *
 *   expected_pcr15 = extend(extend(extend(0^32, app_disk_roothash), 0^32),
 *                           SHA256(webserver_rootca))
 *
 * where extend(pcr, data) = SHA-256(pcr || data).
 *
 * This module is real (not mocked): it is trivially pure and lets the Lace
 * team validate PCR15 handling against fixtures immediately.
 */

export function hexToBytes(hex: HexString): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error(`invalid hex string: '${hex.slice(0, 32)}…'`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): HexString {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    data.slice().buffer,
  );
  return new Uint8Array(digest);
}

/** extend(pcr, data) = SHA-256(pcr || data) */
export async function extendPcr(pcr: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const concat = new Uint8Array(pcr.length + data.length);
  concat.set(pcr, 0);
  concat.set(data, pcr.length);
  return sha256(concat);
}

/**
 * Recomputes the expected PCR15 value.
 *
 * @param applicationDiskRoothash dm-verity root hash (32 bytes, hex) from
 *   attestation.json — must already be cross-checked against the on-chain
 *   record by the caller.
 * @param webserverRootCa the raw bytes hashed into PCR15 by the Temenos OS
 *   (the webserver_rootca exactly as served in attestation.json).
 */
export async function computeExpectedPcr15(
  applicationDiskRoothash: HexString,
  webserverRootCa: Uint8Array,
): Promise<HexString> {
  const zero32 = new Uint8Array(32);
  let pcr: Uint8Array = new Uint8Array(32);
  pcr = await extendPcr(pcr, hexToBytes(applicationDiskRoothash));
  pcr = await extendPcr(pcr, zero32);
  pcr = await extendPcr(pcr, await sha256(webserverRootCa));
  return bytesToHex(pcr);
}
