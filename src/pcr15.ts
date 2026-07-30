import type { HexString } from './types.js';

/**
 * PCR15 recomputation (step 3.6 of the design document).
 *
 * PCR15 is not a static golden value — it is derived per boot from the app
 * disk root hash and a hash of the webserver TLS binding value:
 *
 *   expected_pcr15 = extend(extend(extend(0^32, app_disk_roothash), 0^32),
 *                           SHA256(boundValue))
 *
 * where extend(pcr, data) = SHA-256(pcr || data).
 *
 * NOTE (server redeploy, 2026-07): the webserver binding moved from an
 * ephemeral root-CA PEM (`webserver_rootca`) to an SPKI public-key pin
 * (`webserver_tls`). The exact third input and whether it is pre-hashed must
 * be re-confirmed against the redeployed attestation-generator before this is
 * wired into the real LocalVerifier — that reconciliation is tracked in phase
 * 3 (issue #3). The extend structure below is unchanged; only the third input
 * needs pinning down.
 *
 * This module is pure (not mocked) and lets the Lace team validate the extend
 * chain against fixtures immediately.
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

/** Decodes standard base64 into raw bytes (browser/Node-portable via atob). */
export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** Encodes raw bytes as standard base64 (browser/Node-portable via btoa). */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary);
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
 * Domain-separation prefix the attestation generator prepends to the
 * canonical SPKI evidence before hashing it into PCR15
 * (`TLS_SPKI_EVIDENCE_DOMAIN` in `generate_attestation_document.py`).
 * Introduced together with attestation.json `version: "1"` — absent-version
 * (legacy) documents hash the bound value without a prefix.
 */
export const TLS_SPKI_EVIDENCE_DOMAIN: Uint8Array = new TextEncoder().encode(
  'temenos-tls-spki-v1\0',
);

/**
 * Recomputes the expected PCR15 value.
 *
 * @param applicationDiskRoothash dm-verity root hash (32 bytes, hex) from
 *   attestation.json — must already be cross-checked against the on-chain
 *   record by the caller.
 * @param boundValue the raw bytes whose SHA-256 is extended into PCR15 by the
 *   Temenos OS (the canonical `webserver_tls` JSON in SPKI mode).
 * @param domain optional domain-separation prefix hashed in front of
 *   `boundValue` — pass {@link TLS_SPKI_EVIDENCE_DOMAIN} for versioned
 *   (`version: "1"`) attestation documents, omit for legacy ones.
 */
export async function computeExpectedPcr15(
  applicationDiskRoothash: HexString,
  boundValue: Uint8Array,
  domain?: Uint8Array,
): Promise<HexString> {
  const zero32 = new Uint8Array(32);
  let pcr: Uint8Array = new Uint8Array(32);
  pcr = await extendPcr(pcr, hexToBytes(applicationDiskRoothash));
  pcr = await extendPcr(pcr, zero32);
  const evidence = domain
    ? (() => {
        const out = new Uint8Array(domain.length + boundValue.length);
        out.set(domain, 0);
        out.set(boundValue, domain.length);
        return out;
      })()
    : boundValue;
  pcr = await extendPcr(pcr, await sha256(evidence));
  return bytesToHex(pcr);
}
