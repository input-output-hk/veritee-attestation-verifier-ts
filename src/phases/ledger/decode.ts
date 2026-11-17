// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { bytesToHex } from '../../pcr15.js';
import { REGISTERED_PCR_INDICES } from '../../types.js';
import type {
  AppDetails,
  AttestationBlobFormat,
  AttestationPolicy,
  HexString,
  MeasurementRecord,
  PcrBank,
} from '../../types.js';
import type {
  Attestation as OnChainAttestation,
  Revocation as OnChainRevocation,
} from '../../vendor/attestation/contract.js';

/** One decoded attestations-map entry (raw on-chain value + its 32-byte key). */
export interface AttestationEntry {
  id: HexString;
  value: OnChainAttestation;
}

/** One decoded revocations-map entry (keyed by the revoked registration id). */
export interface RevocationEntry {
  id: HexString;
  value: OnChainRevocation;
}

/** The subset of the contract ledger phase 2 consumes. */
export interface DecodedLedger {
  attestations: AttestationEntry[];
  revocations: RevocationEntry[];
}

const utf8 = new TextDecoder();

/** Strip trailing zero-padding from a fixed-size Bytes<N> buffer, decode UTF-8. */
function decodeFixedString(bytes: Uint8Array): string {
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0) end--;
  return utf8.decode(bytes.subarray(0, end));
}

/** Parse a fixed-size buffer as a JSON object; returns {} if it isn't one. */
function parseJsonObject(bytes: Uint8Array): Record<string, unknown> {
  const raw = decodeFixedString(bytes);
  if (!raw) return {};
  try {
    const parsed: unknown = JSON.parse(raw);
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

/** Copy of a fixed-size buffer with trailing zero-padding removed. */
function trimTrailingZeros(bytes: Uint8Array): Uint8Array {
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0) end--;
  return bytes.slice(0, end);
}

function asString(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}

function asNumber(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

/** Decode `extra_pcrs` (Bytes<224>) into a PcrBank for [0,1,2,3,4,12,13]. */
export function extractPcrs(extraPcrs: Uint8Array): PcrBank {
  const bank: PcrBank = {};
  REGISTERED_PCR_INDICES.forEach((pcrIndex, slot) => {
    bank[pcrIndex] = bytesToHex(extraPcrs.subarray(slot * 32, slot * 32 + 32));
  });
  return bank;
}

/** Classify the on-chain attestation blob so consumers know where values live. */
function classifyBlob(raw: Record<string, unknown>): AttestationBlobFormat {
  if ('launch_measurement' in raw || 'imageId' in raw) return 'bare-policy';
  if ('maa_resp' in raw) return 'maa';
  const inner = raw['attestation'];
  const innerIsRawSnp =
    inner !== null && typeof inner === 'object' &&
    (inner as { mode?: unknown }).mode === 'raw_sev_snp';
  if (innerIsRawSnp || ('attestation' in raw && 'msg' in raw && 'sig' in raw)) {
    return 'raw-sev-snp';
  }
  return 'unknown';
}

function parsePolicy(raw: Record<string, unknown>): AttestationPolicy {
  const format = classifyBlob(raw);
  // Expected SNP values are only present at the top level of a hydrated
  // `bare-policy` blob. For raw-sev-snp they are derived from the report in
  // phase 3; for maa/unknown they are absent. Leaving them null with `format`
  // set makes the absence explicit rather than silent.
  const bare = format === 'bare-policy';
  return {
    format,
    launchMeasurement: bare ? asString(raw['launch_measurement']) : null,
    imageId: bare ? asString(raw['imageId']) : null,
    microcodeSvn: bare ? asNumber(raw['microcode-svn']) : null,
    snpfwSvn: bare ? asNumber(raw['snpfw-svn']) : null,
    raw,
  };
}

function parseAppDetails(raw: Record<string, unknown>): AppDetails {
  return {
    name: asString(raw['name']),
    description: asString(raw['description']),
    deploymentUrl: asString(raw['deployment_url']),
    applicationId: asString(raw['application_id']),
    attestationDomainName: asString(raw['attestation_domain_name']),
    attestationUrl: asString(raw['attestation_url']),
    address: asString(raw['address']),
    tlsMode: asString(raw['tls_mode']),
    publicKey: asString(raw['public_key']),
    raw,
  };
}

/**
 * Cheaply read just the application id from an entry's `app_details`, without
 * parsing the (large) attestation blob. Lets callers filter by application
 * before fully decoding matching entries.
 */
export function readApplicationId(entry: AttestationEntry): string {
  const appDetails = parseJsonObject(entry.value.app_details);
  return asString(appDetails['application_id']) ?? '';
}

/**
 * Decode a single on-chain attestation entry into a MeasurementRecord.
 * `revokedAt` is threaded from the revocations map by the caller.
 */
export function toMeasurementRecord(entry: AttestationEntry): MeasurementRecord {
  const att = entry.value;
  const policyRaw = parseJsonObject(att.attestation);
  const appDetails = parseAppDetails(parseJsonObject(att.app_details));
  return {
    registrationId: entry.id,
    applicationId: appDetails.applicationId ?? '',
    version: Number(att.version),
    issuedAt: Number(att.issued_at),
    policy: parsePolicy(policyRaw),
    pcrs: extractPcrs(att.extra_pcrs),
    applicationDiskRoothash: bytesToHex(att.application_root_hash),
    policyHash: bytesToHex(att.maa_hash),
    pcrsHash: bytesToHex(att.pcrs_hash),
    appHash: bytesToHex(att.app_hash),
    // The contract no longer carries `attestation_url` / `tls_mode` columns;
    // the Warden writes both into the `app_details` JSON instead.
    attestationUrl: appDetails.attestationUrl ?? '',
    tlsMode: appDetails.tlsMode ?? '',
    appDetails,
    // Trim the fixed Bytes<16384> zero-padding (the writer pads UTF-8 JSON),
    // and copy so the record doesn't retain the full padded buffer.
    attestationBlob: trimTrailingZeros(att.attestation),
  };
}
