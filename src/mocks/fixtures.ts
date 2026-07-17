import { computeExpectedPcr15 } from '../pcr15.js';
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

/** Placeholder PEM; a real per-boot Caddy root CA in production. */
export const FIXTURE_WEBSERVER_ROOT_CA: PemString = [
  '-----BEGIN CERTIFICATE-----',
  'TU9DSy1DQUREWS1FUEhFTUVSQUwtUk9PVC1DQS1QTEFDRUhPTERFUg==',
  '-----END CERTIFICATE-----',
  '',
].join('\n');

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
  webserverRootCa: FIXTURE_WEBSERVER_ROOT_CA,
  applicationDiskRoothash: FIXTURE_APP_DISK_ROOTHASH,
};

/**
 * Builds a coherent evidence fixture for a given nonce. PCR15 is genuinely
 * recomputed from the fixture attestation.json, so the (real) pcr15 helper
 * and the mock evidence agree end-to-end.
 */
export async function buildFixtureEvidence(nonce: HexString): Promise<AttestationEvidence> {
  const encoder = new TextEncoder();
  const pcr15 = await computeExpectedPcr15(
    FIXTURE_APP_DISK_ROOTHASH,
    encoder.encode(FIXTURE_WEBSERVER_ROOT_CA),
  );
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
      message: new Uint8Array(145).fill(0xa7), // placeholder TPMS_ATTEST
      signature: new Uint8Array(256).fill(0x51), // placeholder RSA-2048 sig
      pcrs: { ...STATIC_PCRS, 15: pcr15 },
    },
  };
}

/** Builds the on-chain measurement record fixture (matching the evidence). */
export function buildFixtureMeasurementRecord(): MeasurementRecord {
  return {
    dappId: FIXTURE_DAPP_ID,
    snpReport: new Uint8Array(1184).fill(0x5e),
    launchMeasurement: FIXTURE_LAUNCH_MEASUREMENT,
    imageId: FIXTURE_IMAGE_ID,
    minMicrocodeSvn: 1,
    minSnpFwSvn: 1,
    pcrs: { ...STATIC_PCRS },
    applicationDiskRoothash: FIXTURE_APP_DISK_ROOTHASH,
    policy: { debugAllowed: false },
  };
}

export function buildFixtureExpectedValues(): ExpectedValues {
  return {
    record: buildFixtureMeasurementRecord(),
    revocation: { revoked: false },
  };
}

/** A ready-to-use config for wiring the mocked pipeline in Lace. */
export const FIXTURE_CONFIG: VerifierConfig = {
  attestationServerUrl: 'http://mock-proof-server.local:8000',
  attestationJsonUrl: 'https://attest.mock-proof-server.local/attestation.json',
  proofServerApiUrl: 'https://api.mock-proof-server.local',
  wardenUrl: 'https://warden.mock.local',
  dappId: FIXTURE_DAPP_ID,
  attestationContractAddress: '0200mockattestationcontractaddress',
  indexerUrl: 'https://indexer.mock.local',
  amdRootCertificates: FIXTURE_AMD_ROOT_CERTIFICATES,
  wardenTlsCertificate: FIXTURE_WARDEN_TLS_CERTIFICATE,
};
