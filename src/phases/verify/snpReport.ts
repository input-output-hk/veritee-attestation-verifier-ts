// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { bytesToHex } from '../../pcr15.js';
import type { HexString } from '../../types.js';

/**
 * Parsed AMD SEV-SNP attestation report (1184 bytes). Field offsets follow the
 * AMD SEV-SNP ABI "ATTESTATION_REPORT" layout and were validated byte-for-byte
 * against a live raw-mode report (version 5).
 */
export interface SnpReport {
  version: number;
  guestSvn: number;
  /** Guest policy bitfield (u64). */
  policy: bigint;
  /** policy bit 19. */
  debugAllowed: boolean;
  familyId: HexString; // 16 bytes
  imageId: HexString; // 16 bytes
  /** 64-byte REPORT_DATA (the first 32 bytes bind SHA-256(runtime_data)). */
  reportData: Uint8Array;
  /** 48-byte launch MEASUREMENT (hex). */
  measurement: HexString;
  hostData: HexString; // 32 bytes
  chipId: Uint8Array; // 64 bytes
  reportedTcb: TcbVersion;
  /** The bytes covered by the signature: report[0 .. SIGNATURE_OFFSET]. */
  signedBody: Uint8Array;
  /** ECDSA signature, big-endian r‖s (96 bytes) ready for WebCrypto P-384. */
  signatureRawRS: Uint8Array;
}

export interface TcbVersion {
  bootloader: number;
  tee: number;
  snp: number;
  microcode: number;
}

export const SNP_REPORT_SIZE = 1184;
/** Signature covers everything before this offset (0x2A0). */
const SIGNATURE_OFFSET = 0x2a0;

const OFF = {
  version: 0x00,
  guestSvn: 0x04,
  policy: 0x08,
  familyId: 0x10,
  imageId: 0x20,
  reportData: 0x50,
  measurement: 0x90,
  hostData: 0xc0,
  reportedTcb: 0x180,
  chipId: 0x1a0,
  signature: 0x2a0,
} as const;

/** SEV-SNP ECDSA components are 48-byte little-endian values in 72-byte fields. */
const ECDSA_COMPONENT_BYTES = 48;

function parseTcb(bytes: Uint8Array, offset: number): TcbVersion {
  // TCB_VERSION: byte0 bootloader, byte1 tee, bytes2-5 reserved, byte6 snp, byte7 microcode.
  return {
    bootloader: bytes[offset]!,
    tee: bytes[offset + 1]!,
    snp: bytes[offset + 6]!,
    microcode: bytes[offset + 7]!,
  };
}

/** Reverse a little-endian component into big-endian (WebCrypto wants BE r‖s). */
function leToBe(bytes: Uint8Array): Uint8Array {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[bytes.length - 1 - i]!;
  return out;
}

/**
 * Parses a raw 1184-byte SEV-SNP report. Throws on wrong size or an
 * unsupported version (accepts 2–5, matching the Warden reference).
 */
export function parseSnpReport(report: Uint8Array): SnpReport {
  if (report.length !== SNP_REPORT_SIZE) {
    throw new Error(`SNP report is ${report.length} bytes, expected ${SNP_REPORT_SIZE}`);
  }
  const dv = new DataView(report.buffer, report.byteOffset, report.byteLength);
  const version = dv.getUint32(OFF.version, true);
  if (version < 2 || version > 5) {
    throw new Error(`unsupported SEV-SNP report version ${version}`);
  }

  const slice = (offset: number, len: number) => report.subarray(offset, offset + len);
  const policy = dv.getBigUint64(OFF.policy, true);

  // Signature: little-endian r,s in 72-byte fields → big-endian r‖s (96 bytes).
  const r = leToBe(slice(OFF.signature, ECDSA_COMPONENT_BYTES));
  const s = leToBe(slice(OFF.signature + 72, ECDSA_COMPONENT_BYTES));
  const signatureRawRS = new Uint8Array(ECDSA_COMPONENT_BYTES * 2);
  signatureRawRS.set(r, 0);
  signatureRawRS.set(s, ECDSA_COMPONENT_BYTES);

  return {
    version,
    guestSvn: dv.getUint32(OFF.guestSvn, true),
    policy,
    debugAllowed: ((policy >> 19n) & 1n) === 1n,
    familyId: bytesToHex(slice(OFF.familyId, 16)),
    imageId: bytesToHex(slice(OFF.imageId, 16)),
    reportData: slice(OFF.reportData, 64).slice(),
    measurement: bytesToHex(slice(OFF.measurement, 48)),
    hostData: bytesToHex(slice(OFF.hostData, 32)),
    chipId: slice(OFF.chipId, 64).slice(),
    reportedTcb: parseTcb(report, OFF.reportedTcb),
    signedBody: slice(0, SIGNATURE_OFFSET).slice(),
    signatureRawRS,
  };
}
