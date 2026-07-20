import { bytesToHex } from '../../pcr15.js';
import { REGISTERED_PCR_INDICES } from '../../types.js';
import type {
  AppDetails,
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

function parsePolicy(raw: Record<string, unknown>): AttestationPolicy {
  return {
    launchMeasurement: asString(raw['launch_measurement']),
    imageId: asString(raw['imageId']),
    microcodeSvn: asNumber(raw['microcode-svn']),
    snpfwSvn: asNumber(raw['snpfw-svn']),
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
    publicKey: asString(raw['public_key']),
    raw,
  };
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
    attestationUrl: decodeFixedString(att.attestation_url),
    tlsMode: decodeFixedString(att.tls_mode),
    appDetails,
    attestationBlob: att.attestation,
  };
}
