// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import type { LocalMeasurementPin } from '../localMeasurementPin.js';
import type {
  AttestationEvidence,
  AttestationJson,
  ExpectedValues,
  HexString,
  MeasurementRecord,
  PcrBank,
  PemString,
  VerifierConfig,
} from '../types.js';

/**
 * Static fixtures for the mocked pipeline. Values are recognizable
 * placeholders, not real measurements — the shapes (lengths, encodings)
 * match the real artifacts so Lace-side plumbing is representative.
 */

const hexOf = (byte: number, len: number): HexString =>
  byte.toString(16).padStart(2, '0').repeat(len);

/** Placeholder SPKI SHA-256 pin shared by the attestation + api endpoints. */
export const FIXTURE_SPKI_SHA256: HexString = hexOf(0x38, 32);

/** Placeholder PEM for the VCEK leaf returned by the VM (via Azure THIM). */
export const FIXTURE_VCEK: PemString = [
  '-----BEGIN CERTIFICATE-----',
  'TU9DSy1WQ0VLLUxFQUYtUExBQ0VIT0xERVI=',
  '-----END CERTIFICATE-----',
  '',
].join('\n');

/** Placeholder PEMs for the AMD ARK/ASK roots shipped in Lace. */
export const FIXTURE_AMD_ROOT_CERTIFICATES: PemString[] = [
  '-----BEGIN CERTIFICATE-----\nTU9DSy1BTUQtQVJL\n-----END CERTIFICATE-----\n',
  '-----BEGIN CERTIFICATE-----\nTU9DSy1BTUQtQVNL\n-----END CERTIFICATE-----\n',
];

export const FIXTURE_WARDEN_TLS_CERTIFICATE: PemString =
  '-----BEGIN CERTIFICATE-----\nTU9DSy1XQVJERU4tVExT\n-----END CERTIFICATE-----\n';

export const FIXTURE_DAPP_ID = 'midnight-proof-server';

/** 32-byte on-chain registration id (hex) — key in the attestations map. */
export const FIXTURE_REGISTRATION_ID: HexString = hexOf(0x1e, 32);

/** Application id = SHA256(temenos_app_key), baked into Lace (placeholder). */
export const FIXTURE_APPLICATION_ID: HexString = hexOf(0xa9, 32);

/** 32-byte dm-verity root hash of the app disk (placeholder). */
export const FIXTURE_APP_DISK_ROOTHASH: HexString = hexOf(0xad, 32);

/** 48-byte SEV-SNP launch measurement (placeholder). */
export const FIXTURE_LAUNCH_MEASUREMENT: HexString = hexOf(0x1a, 48);

export const FIXTURE_IMAGE_ID: HexString = hexOf(0x1d, 16);

/** Golden PCRs for the registered indices [0,1,2,3,4,12,13] (placeholders). */
const STATIC_PCRS: PcrBank = {
  0: hexOf(0x00, 32),
  1: hexOf(0x01, 32),
  2: hexOf(0x02, 32),
  3: hexOf(0x03, 32),
  4: hexOf(0x04, 32),
  12: hexOf(0x0c, 32),
  13: hexOf(0x0d, 32),
};

export const FIXTURE_ATTESTATION_JSON: AttestationJson = {
  webserverTls: {
    mode: 'spki',
    connectHost: 'caddy-in-constrained-attestation-generator-network',
    connectPort: 443,
    endpoints: {
      attestation: { host: 'attestation.mock.local', spkiSha256: FIXTURE_SPKI_SHA256 },
      api: { host: 'api.mock.local', spkiSha256: FIXTURE_SPKI_SHA256 },
    },
  },
  applicationDiskRoothash: FIXTURE_APP_DISK_ROOTHASH,
};

/**
 * Builds a coherent evidence fixture for a given nonce. All byte fields are
 * fixed-length placeholders matching the real wire shapes; the TPM quote's
 * `pcr` is an opaque placeholder blob (phase 1 carries it verbatim), not a
 * recomputed PCR15 value.
 */
export function buildFixtureEvidence(nonce: HexString): AttestationEvidence {
  const encoder = new TextEncoder();
  return {
    nonce,
    snpResponse: {
      // Correct length (1184 bytes), placeholder content.
      report: new Uint8Array(1184).fill(0x5e),
      vcek: FIXTURE_VCEK,
      // Placeholder for the raw HCL runtime-data JSON bytes.
      runtimeData: encoder.encode(
        JSON.stringify({
          keys: [{ kid: 'HCLAkPub', kty: 'RSA', e: 'AQAB', n: 'TU9DSw' }],
          'user-data': 'MOCK-USER-DATA',
        }),
      ),
    },
    attestationJson: FIXTURE_ATTESTATION_JSON,
    tpmQuote: {
      message: new Uint8Array(113).fill(0xa7), // placeholder TPMS_ATTEST
      signature: new Uint8Array(262).fill(0x51), // placeholder quote signature
      pcr: new Uint8Array(1200).fill(0x0f), // placeholder raw tpm2_quote PCR blob
    },
  };
}

/** Builds the on-chain measurement record fixture (matching the evidence). */
export function buildFixtureMeasurementRecord(): MeasurementRecord {
  const appDetails = {
    name: 'Mock Proof Server',
    description: 'placeholder',
    deployment_url: 'https://api.mock.local',
    application_id: FIXTURE_APPLICATION_ID,
    attestation_domain_name: 'attestation.mock.local',
    attestation_url: 'https://attestation.mock.local/tee_attestation',
    address: 'https://api.mock.local',
    tls_mode: 'internal',
    public_key: 'MOCK-PUBKEY',
  };
  const policyRaw: Record<string, unknown> = {
    imageId: FIXTURE_IMAGE_ID,
    launch_measurement: FIXTURE_LAUNCH_MEASUREMENT,
    'microcode-svn': 1,
    'snpfw-svn': 1,
  };
  return {
    registrationId: FIXTURE_REGISTRATION_ID,
    applicationId: FIXTURE_APPLICATION_ID,
    version: 1,
    issuedAt: 1_780_000_000_000,
    policy: {
      format: 'bare-policy',
      launchMeasurement: FIXTURE_LAUNCH_MEASUREMENT,
      imageId: FIXTURE_IMAGE_ID,
      microcodeSvn: 1,
      snpfwSvn: 1,
      raw: policyRaw,
    },
    pcrs: { ...STATIC_PCRS },
    applicationDiskRoothash: FIXTURE_APP_DISK_ROOTHASH,
    policyHash: hexOf(0xaa, 32),
    pcrsHash: hexOf(0xbb, 32),
    appHash: hexOf(0xcc, 32),
    attestationUrl: 'https://attestation.mock.local/tee_attestation',
    tlsMode: 'internal',
    appDetails: {
      name: 'Mock Proof Server',
      description: 'placeholder',
      deploymentUrl: 'https://api.mock.local',
      applicationId: FIXTURE_APPLICATION_ID,
      attestationDomainName: 'attestation.mock.local',
      attestationUrl: 'https://attestation.mock.local/tee_attestation',
      address: 'https://api.mock.local',
      tlsMode: 'internal',
      publicKey: 'MOCK-PUBKEY',
      raw: appDetails,
    },
    attestationBlob: new TextEncoder().encode(JSON.stringify(policyRaw)),
  };
}

/** Pointer / ledger addresses the mock pipeline pretends to have resolved. */
export const FIXTURE_POINTER_CONTRACT_ADDRESS = 'a5'.repeat(32);
export const FIXTURE_LEDGER_CONTRACT_ADDRESS = 'b4'.repeat(32);

export function buildFixtureExpectedValues(): ExpectedValues {
  return {
    record: buildFixtureMeasurementRecord(),
    revocation: { revoked: false },
    ledger: {
      pointerAddress: FIXTURE_POINTER_CONTRACT_ADDRESS,
      ledgerAddress: FIXTURE_LEDGER_CONTRACT_ADDRESS,
      pointerUpdateCount: 1,
    },
  };
}

/**
 * Pin matching the fixture evidence. A local attestation session built from
 * this pin passes the mock local verifier's roothash cross-check.
 */
export const FIXTURE_LOCAL_PIN: LocalMeasurementPin = {
  launchMeasurement: FIXTURE_LAUNCH_MEASUREMENT,
  imageId: FIXTURE_IMAGE_ID,
  microcodeSvn: 1,
  snpfwSvn: 1,
  pcrs: {
    0: hexOf(0x00, 32),
    1: hexOf(0x01, 32),
    2: hexOf(0x02, 32),
    3: hexOf(0x03, 32),
    4: hexOf(0x04, 32),
    12: hexOf(0x0c, 32),
  },
  applicationDiskRoothash: FIXTURE_APP_DISK_ROOTHASH,
};

/** A ready-to-use config for wiring the mocked pipeline in Lace. */
export const FIXTURE_CONFIG: VerifierConfig = {
  attestationHost: 'attestation.mock.local',
  proofServerApiUrl: 'https://api.mock.local',
  wardenUrl: 'https://warden.mock.local',
  applicationId: FIXTURE_APPLICATION_ID,
  pointerContractAddress: FIXTURE_POINTER_CONTRACT_ADDRESS,
  indexerUrl: 'https://indexer.mock.local',
  amdRootCertificates: FIXTURE_AMD_ROOT_CERTIFICATES,
  wardenTlsCertificate: FIXTURE_WARDEN_TLS_CERTIFICATE,
};
