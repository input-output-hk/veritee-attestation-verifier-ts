// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import type { ExpectedValues, HexString, MeasurementRecord } from './types.js';

/**
 * Measurements the caller pins locally. Phase 3 checks the quote against
 * this pin. The pin is not read from the VM and not read from the ledger.
 */
export interface LocalMeasurementPin {
  /** 48-byte SEV-SNP launch measurement, lowercase or mixed-case hex. */
  launchMeasurement: HexString;
  /** 16-byte image id, hex. */
  imageId: HexString;
  /** Minimum acceptable microcode SVN. */
  microcodeSvn: number;
  /** Minimum acceptable SNP firmware SVN. */
  snpfwSvn: number;
  /**
   * PCR 0–4 and PCR 12. PCR 15 is recomputed; it is not a field of the pin.
   *
   * PCR 12 holds what `systemd-stub` measures when the UKI accepts a kernel
   * command line supplied through EFI. The approved Azure profile leaves it
   * at reset, {@link PCR12_CLEAN_BOOT}. The Warden enforces that value; a
   * local session does not call the Warden, so the pin carries it.
   */
  pcrs: {
    0: HexString;
    1: HexString;
    2: HexString;
    3: HexString;
    4: HexString;
    12: HexString;
  };
  /** 32-byte dm-verity root hash of the application disk, hex. */
  applicationDiskRoothash: HexString;
}

/** PCR 12 of a boot that accepted no EFI-supplied kernel command line: 32 zero bytes. */
export const PCR12_CLEAN_BOOT: HexString = '00'.repeat(32);

/** PCR indices the pin requires in the quote besides PCR 0–4. */
export const PIN_REQUIRED_PCR_INDICES = [12] as const;

/**
 * Turns a local measurement pin into the expected-values object phase 3 already checks.
 *
 * The record uses the `bare-policy` envelope so launch measurement, image id,
 * and SVNs come from the pin. There is no ledger source: `ledger` is absent,
 * and `registrationId` is all zeroes because this record was not read from
 * the chain. `revocation.revoked` is false because this session does not consult
 * revocation; the field exists only to satisfy {@link ExpectedValues}.
 * `requiredPcrIndices` makes phase 3 compare PCR 12 as well as PCR 0–4.
 */
export function expectedValuesFromPin(pin: LocalMeasurementPin): ExpectedValues {
  const launchMeasurement = requireHex('launchMeasurement', pin.launchMeasurement, 48);
  const imageId = requireHex('imageId', pin.imageId, 16);
  const applicationDiskRoothash = requireHex('applicationDiskRoothash', pin.applicationDiskRoothash, 32);
  const microcodeSvn = requireSvn('microcodeSvn', pin.microcodeSvn);
  const snpfwSvn = requireSvn('snpfwSvn', pin.snpfwSvn);
  const pcrs = {
    0: requireHex('pcrs[0]', pin.pcrs[0], 32),
    1: requireHex('pcrs[1]', pin.pcrs[1], 32),
    2: requireHex('pcrs[2]', pin.pcrs[2], 32),
    3: requireHex('pcrs[3]', pin.pcrs[3], 32),
    4: requireHex('pcrs[4]', pin.pcrs[4], 32),
    12: requireHex('pcrs[12]', pin.pcrs[12], 32),
  };
  const policyRaw: Record<string, unknown> = {
    imageId,
    launch_measurement: launchMeasurement,
    'microcode-svn': microcodeSvn,
    'snpfw-svn': snpfwSvn,
  };
  const record: MeasurementRecord = {
    registrationId: '00'.repeat(32),
    applicationId: '00'.repeat(32),
    version: 0,
    issuedAt: 0,
    policy: {
      format: 'bare-policy',
      launchMeasurement,
      imageId,
      microcodeSvn,
      snpfwSvn,
      raw: policyRaw,
    },
    pcrs,
    applicationDiskRoothash,
    policyHash: '00'.repeat(32),
    pcrsHash: '00'.repeat(32),
    appHash: '00'.repeat(32),
    attestationUrl: '',
    tlsMode: '',
    appDetails: {
      name: null,
      description: null,
      deploymentUrl: null,
      applicationId: null,
      attestationDomainName: null,
      attestationUrl: null,
      address: null,
      tlsMode: null,
      publicKey: null,
      raw: {},
    },
    attestationBlob: new TextEncoder().encode(JSON.stringify(policyRaw)),
  };
  return { record, revocation: { revoked: false }, requiredPcrIndices: PIN_REQUIRED_PCR_INDICES };
}

function requireHex(label: string, value: string, bytes: number): HexString {
  if (typeof value !== 'string' || !/^[0-9a-fA-F]+$/.test(value) || value.length !== bytes * 2) {
    throw new Error(`${label} must be ${bytes} bytes of hex`);
  }
  return value.toLowerCase();
}

function requireSvn(label: string, value: number): number {
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`${label} must be a non-negative integer`);
  }
  return value;
}
