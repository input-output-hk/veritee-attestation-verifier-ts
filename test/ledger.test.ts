import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DappRevokedError,
  NotRegisteredError,
  RealLedgerClient,
  decodeLedgerFromStateHex,
  toMeasurementRecord,
  type ContractStateSource,
  type DecodedLedger,
} from '../src/index.js';
import type { Attestation, Revocation } from '../src/vendor/attestation/contract.js';

const CONTRACT = '027929cc0cd67382e600e484bf37cde5e4dfcd00b92c07c01454007cf2644e81';

// ---------------------------------------------------------------------------
// Selection logic — driven by a fake source (no compact-runtime needed)
// ---------------------------------------------------------------------------

const APP_A = 'aa'.repeat(32);
const APP_B = 'bb'.repeat(32);

/** Minimal on-chain Attestation with only the fields the decoder reads. */
function fakeAttestation(applicationId: string, issuedAt: number): Attestation {
  const enc = new TextEncoder();
  const appDetails = enc.encode(JSON.stringify({ name: 'x', application_id: applicationId }));
  const pad = (b: Uint8Array, n: number) => {
    const out = new Uint8Array(n);
    out.set(b.subarray(0, n));
    return out;
  };
  return {
    version: 1n,
    attestation: enc.encode(JSON.stringify({ imageId: 'ab', launch_measurement: 'cd' })),
    extra_pcrs: new Uint8Array(224),
    maa_hash: new Uint8Array(32),
    pcrs_hash: new Uint8Array(32),
    application_root_hash: new Uint8Array(32),
    attestation_url: pad(enc.encode('https://a/tee_attestation'), 512),
    tls_mode: pad(enc.encode('internal'), 32),
    issued_at: BigInt(issuedAt),
    app_details: pad(appDetails, 1024),
    app_hash: new Uint8Array(32),
  };
}

function fakeRevocation(registrationId: string, revokedAt: number): Revocation {
  return { version: 1n, registration_id: new Uint8Array(32), revoked_at: BigInt(revokedAt) };
}

function fakeSource(ledger: DecodedLedger): ContractStateSource {
  return { readLedger: async () => ledger };
}

describe('RealLedgerClient selection', () => {
  it('returns the latest non-revoked registration for the application', async () => {
    const ledger: DecodedLedger = {
      attestations: [
        { id: '01'.repeat(32), value: fakeAttestation(APP_A, 100) },
        { id: '02'.repeat(32), value: fakeAttestation(APP_A, 300) }, // latest
        { id: '03'.repeat(32), value: fakeAttestation(APP_A, 200) },
        { id: '04'.repeat(32), value: fakeAttestation(APP_B, 999) }, // other app
      ],
      revocations: [],
    };
    const client = new RealLedgerClient({ contractAddress: CONTRACT, stateSource: fakeSource(ledger) });

    const { record, revocation } = await client.fetchExpectedValues(APP_A);
    expect(revocation.revoked).toBe(false);
    expect(record.registrationId).toBe('02'.repeat(32));
    expect(record.applicationId).toBe(APP_A);
    expect(record.issuedAt).toBe(300);
  });

  it('skips a revoked latest and picks the next non-revoked one', async () => {
    const ledger: DecodedLedger = {
      attestations: [
        { id: '02'.repeat(32), value: fakeAttestation(APP_A, 300) }, // latest, revoked
        { id: '03'.repeat(32), value: fakeAttestation(APP_A, 200) }, // active fallback
      ],
      revocations: [{ id: '02'.repeat(32), value: fakeRevocation('02'.repeat(32), 350) }],
    };
    const client = new RealLedgerClient({ contractAddress: CONTRACT, stateSource: fakeSource(ledger) });

    const { record, revocation } = await client.fetchExpectedValues(APP_A);
    expect(revocation.revoked).toBe(false);
    expect(record.registrationId).toBe('03'.repeat(32));
    expect(record.issuedAt).toBe(200);
  });

  it('reports revoked when every registration under the application is revoked', async () => {
    const ledger: DecodedLedger = {
      attestations: [{ id: '02'.repeat(32), value: fakeAttestation(APP_A, 300) }],
      revocations: [{ id: '02'.repeat(32), value: fakeRevocation('02'.repeat(32), 350) }],
    };
    const client = new RealLedgerClient({ contractAddress: CONTRACT, stateSource: fakeSource(ledger) });

    const { revocation } = await client.fetchExpectedValues(APP_A);
    expect(revocation.revoked).toBe(true);
    expect(revocation.revokedAt).toBe(350);
  });

  it('throws NotRegisteredError when no registration matches the application', async () => {
    const ledger: DecodedLedger = {
      attestations: [{ id: '04'.repeat(32), value: fakeAttestation(APP_B, 999) }],
      revocations: [],
    };
    const client = new RealLedgerClient({ contractAddress: CONTRACT, stateSource: fakeSource(ledger) });
    await expect(client.fetchExpectedValues(APP_A)).rejects.toThrow(NotRegisteredError);
  });
});

// ---------------------------------------------------------------------------
// Real decode — captured live preprod contract state (compact-runtime), no network
// ---------------------------------------------------------------------------

const stateHex = readFileSync(
  fileURLToPath(new URL('./fixtures/contract-state.hex', import.meta.url)),
  'utf8',
).trim();

// A real application id present in the captured state (3 registrations: latest
// active 2026-07-19, one revoked, one older active).
const REAL_APP_ID = '0e103fbf0b9f57e7cd4e21bfc4087668c7e25602eecc1e48ef883278eb5e9d55';

describe('decodeLedgerFromStateHex (captured preprod state)', () => {
  it('decodes the on-chain ledger with attestations and revocations', () => {
    const ledger = decodeLedgerFromStateHex(stateHex);
    expect(ledger.attestations.length).toBe(8);
    expect(ledger.revocations.length).toBe(2);
    // Every attestation id is 32-byte hex.
    for (const entry of ledger.attestations) {
      expect(entry.id).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('resolves the latest non-revoked registration for a real application id', async () => {
    const ledger = decodeLedgerFromStateHex(stateHex);
    const client = new RealLedgerClient({ contractAddress: CONTRACT, stateSource: fakeSource(ledger) });

    const { record, revocation } = await client.fetchExpectedValues(REAL_APP_ID);
    expect(revocation.revoked).toBe(false);
    expect(record.applicationId).toBe(REAL_APP_ID);
    // Policy + metadata decoded from the on-chain blobs.
    expect(record.appDetails.name).toBe('MVP : Proof ZK Recovery (by CH)');
    expect(record.tlsMode).toBe('internal');
    expect(Object.keys(record.pcrs).sort((a, b) => Number(a) - Number(b))).toEqual([
      '0', '1', '2', '3', '4', '12', '13',
    ].sort((a, b) => Number(a) - Number(b)));
    // The active registration stores the raw tee_attestation response, so the
    // blob is classified raw-sev-snp and the top-level policy fields are null
    // (derived from the report in phase 3) — surfaced via `format`, not silent.
    expect(record.policy.format).toBe('raw-sev-snp');
    expect(record.policy.launchMeasurement).toBeNull();
    expect(record.policy.imageId).toBeNull();
  });

  it('classifies a bare-policy blob and extracts its expected values', () => {
    const ledger = decodeLedgerFromStateHex(stateHex);
    // The old "Midnight City Simulation" 319-byte entries store a bare policy.
    const bare = ledger.attestations
      .map((e) => toMeasurementRecord(e))
      .find((r) => r.policy.format === 'bare-policy');
    expect(bare).toBeDefined();
    expect(bare!.policy.launchMeasurement).toMatch(/^[0-9a-f]+$/);
    expect(bare!.policy.imageId).not.toBeNull();
    expect(typeof bare!.policy.microcodeSvn).toBe('number');
  });
});
