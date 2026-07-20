import { bytesToHex, sha256 } from '../../pcr15.js';
import type { HexString } from '../../types.js';
import type { SnpReport } from './snpReport.js';

/**
 * Checks 2–4: bind the HCL runtime data to the AMD-signed report, prove the
 * nonce, and extract the AK — all rooted in the SNP report_data.
 */

const REPORT_DATA_HASH_SIZE = 32;
const HCL_AKPUB_KID = 'HCLAkPub';

/** RSA public key components (base64url) extracted from HCL runtime data. */
export interface HclAkPub {
  /** base64url-encoded modulus. */
  n: string;
  /** base64url-encoded public exponent. */
  e: string;
}

interface HclRuntimeData {
  keys?: Array<{ kid?: string; kty?: string; key_ops?: string[]; n?: string; e?: string }>;
  'user-data'?: string;
}

function parseRuntimeData(runtimeData: Uint8Array): HclRuntimeData {
  const text = new TextDecoder().decode(runtimeData);
  const parsed: unknown = JSON.parse(text);
  if (parsed === null || typeof parsed !== 'object') {
    throw new Error('HCL runtime_data is not a JSON object');
  }
  return parsed as HclRuntimeData;
}

/**
 * Check 2 — report-data-binding: the first 32 bytes of the report's REPORT_DATA
 * equal SHA-256 of the raw runtime_data bytes. Binds runtime_data (and thus the
 * AK and user-data inside it) to the AMD-signed report.
 */
export async function verifyReportDataBinding(
  report: SnpReport,
  runtimeData: Uint8Array,
): Promise<{ ok: boolean; detail: string }> {
  const computed = await sha256(runtimeData);
  const bound = report.reportData.subarray(0, REPORT_DATA_HASH_SIZE);
  const ok = timingSafeEqual(computed, bound);
  return {
    ok,
    detail: ok
      ? 'report_data[0..32] == SHA-256(runtime_data)'
      : `report_data[0..32]=${bytesToHex(bound)} != SHA-256(runtime_data)=${bytesToHex(computed)}`,
  };
}

/**
 * Check 3 — nonce-freshness: the `user-data` inside runtime_data equals the
 * SHA-256 of the canonical `{ nonce[, payload] }` encoding, zero-padded to 64
 * bytes. A missing or unmatched user-data is a HARD failure (the server allows
 * nonce-less requests for dev; the client must enforce).
 *
 * The canonical encoding is serde_json's compact serialization — confirmed
 * against the live server: `{"nonce":"<nonce>"}` (with `,"payload":"<payload>"`
 * appended only when a payload is present).
 *
 * CAVEAT: this reconstruction assumes JS `JSON.stringify` produces byte-identical
 * output to the server's Rust `serde_json` for these fields. That holds for the
 * client-generated hex `nonce` (and simple ASCII payloads), but the two can
 * diverge for strings containing characters they escape differently. Keep
 * `nonce`/`payload` to simple strings; introducing arbitrary payloads would need
 * a canonicalization that matches serde_json exactly.
 */
export async function verifyNonceFreshness(
  runtimeData: Uint8Array,
  nonce: HexString,
  payload?: string,
): Promise<{ ok: boolean; detail: string }> {
  let runtime: HclRuntimeData;
  try {
    runtime = parseRuntimeData(runtimeData);
  } catch (e) {
    return { ok: false, detail: `runtime_data parse failed: ${(e as Error).message}` };
  }
  const userDataHex = runtime['user-data'];
  if (typeof userDataHex !== 'string' || userDataHex.length === 0) {
    return { ok: false, detail: 'runtime_data has no user-data (nonce-less report rejected)' };
  }

  const canonical =
    payload === undefined
      ? `{"nonce":${JSON.stringify(nonce)}}`
      : `{"nonce":${JSON.stringify(nonce)},"payload":${JSON.stringify(payload)}}`;
  const expected = await sha256(new TextEncoder().encode(canonical));

  const actual = hexToBytesLoose(userDataHex);
  if (actual === null) {
    return { ok: false, detail: `user-data is not valid hex: '${userDataHex.slice(0, 32)}…'` };
  }
  // user-data is the 32-byte hash zero-padded to 64 bytes: compare the prefix
  // and require the remainder to be zero.
  const prefix = actual.subarray(0, REPORT_DATA_HASH_SIZE);
  const paddingOk = actual.slice(REPORT_DATA_HASH_SIZE).every((b) => b === 0);
  const ok = actual.length >= REPORT_DATA_HASH_SIZE && paddingOk && timingSafeEqual(prefix, expected);
  return {
    ok,
    detail: ok
      ? 'user-data matches SHA-256 of the canonical nonce binding'
      : `user-data ${bytesToHex(prefix)} != expected ${bytesToHex(expected)}`,
  };
}

/**
 * Check 4 — ak-extraction: return the AK public key taken EXCLUSIVELY from
 * runtime_data["keys"] with kid "HCLAkPub". Meaningful only because check 2
 * bound runtime_data to the AMD-signed report. Never accept an AK from anywhere
 * else in the response.
 */
export function extractHclAkPub(runtimeData: Uint8Array): HclAkPub {
  const runtime = parseRuntimeData(runtimeData);
  const key = (runtime.keys ?? []).find((k) => k.kid === HCL_AKPUB_KID);
  if (!key) throw new Error('runtime_data does not contain an HCLAkPub key');
  if (key.kty !== 'RSA') throw new Error('HCLAkPub must be an RSA key');
  if (!(key.key_ops ?? []).includes('sign')) throw new Error('HCLAkPub must allow signing');
  if (typeof key.n !== 'string' || typeof key.e !== 'string') {
    throw new Error('HCLAkPub is missing modulus/exponent');
  }
  return { n: key.n, e: key.e };
}

/** Constant-time equality for two byte arrays. */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/** Decodes an even-length hex string, or null if invalid. */
function hexToBytesLoose(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
