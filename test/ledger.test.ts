// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DappRevokedError,
  NotRegisteredError,
  RealLedgerClient,
  decodeLedgerFromStateHex,
  readApplicationId,
  toMeasurementRecord,
  type ContractStateSource,
  type DecodedLedger,
} from '../src/index.js';
import type { Attestation, Revocation } from '../src/vendor/attestation/contract.js';

// Preprod pointer contract and the attestation ledger its `current` cell names.
const POINTER = 'a58974f1cacda177edfea3bdc76c1cd48d5e3107b9a543b9d65cee6b454c9122';
const CONTRACT = 'b49a06484fd5c286f821e77586006fbf8a5dfcd93991a0eb13b6a2f6d1aab18a';

// ---------------------------------------------------------------------------
// Selection logic — driven by a fake source (no compact-runtime needed)
// ---------------------------------------------------------------------------

const APP_A = 'aa'.repeat(32);
const APP_B = 'bb'.repeat(32);

/** Minimal on-chain Attestation with only the fields the decoder reads. */
function fakeAttestation(applicationId: string, issuedAt: number): Attestation {
  const enc = new TextEncoder();
  // `attestation_url` / `tls_mode` live inside app_details since the genesis
  // migration; the contract struct no longer has columns for them.
  const appDetails = enc.encode(JSON.stringify({
    name: 'x',
    application_id: applicationId,
    attestation_url: 'https://a/tee_attestation',
    tls_mode: 'internal',
  }));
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
    issued_at: BigInt(issuedAt),
    app_details: pad(appDetails, 1024),
    app_hash: new Uint8Array(32),
  };
}

function fakeRevocation(registrationId: string, revokedAt: number): Revocation {
  return { version: 1n, registration_id: new Uint8Array(32), revoked_at: BigInt(revokedAt) };
}

/** A source whose pointer names CONTRACT and whose ledger is `ledger`. */
function fakeSource(ledger: DecodedLedger): ContractStateSource {
  return {
    readPointer: async () => ({ current: CONTRACT, updateCount: 1, history: [CONTRACT] }),
    readLedger: async (address) => {
      if (address !== CONTRACT) throw new Error(`unexpected ledger address ${address}`);
      return ledger;
    },
  };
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
    const client = new RealLedgerClient({ pointerContractAddress: POINTER, stateSource: fakeSource(ledger) });

    const { record, revocation } = await client.fetchExpectedValues(APP_A);
    expect(revocation.revoked).toBe(false);
    expect(record.registrationId).toBe('02'.repeat(32));
    expect(record.applicationId).toBe(APP_A);
    expect(record.issuedAt).toBe(300);
    // Derived from app_details, not from (removed) contract columns.
    expect(record.attestationUrl).toBe('https://a/tee_attestation');
    expect(record.tlsMode).toBe('internal');
  });

  it('skips a revoked latest and picks the next non-revoked one', async () => {
    const ledger: DecodedLedger = {
      attestations: [
        { id: '02'.repeat(32), value: fakeAttestation(APP_A, 300) }, // latest, revoked
        { id: '03'.repeat(32), value: fakeAttestation(APP_A, 200) }, // active fallback
      ],
      revocations: [{ id: '02'.repeat(32), value: fakeRevocation('02'.repeat(32), 350) }],
    };
    const client = new RealLedgerClient({ pointerContractAddress: POINTER, stateSource: fakeSource(ledger) });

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
    const client = new RealLedgerClient({ pointerContractAddress: POINTER, stateSource: fakeSource(ledger) });

    const { revocation } = await client.fetchExpectedValues(APP_A);
    expect(revocation.revoked).toBe(true);
    expect(revocation.revokedAt).toBe(350);
  });

  it('rejects an application id that is not 64-hex before touching the ledger', async () => {
    let reads = 0;
    const source: ContractStateSource = {
      readPointer: async () => { reads++; return { current: CONTRACT, updateCount: 1, history: [CONTRACT] }; },
      readLedger: async () => { reads++; return { attestations: [], revocations: [] }; },
    };
    const client = new RealLedgerClient({ pointerContractAddress: POINTER, stateSource: source });
    for (const bad of ['', 'aa', APP_A + '00', APP_A.slice(0, 63) + 'g']) {
      await expect(client.fetchExpectedValues(bad)).rejects.toThrow(/64-hex/);
    }
    expect(reads).toBe(0);
  });

  it('never matches an entry whose app_details lack an application_id', async () => {
    // Such an entry decodes to applicationId '' — it must be unreachable: an
    // empty query is rejected up front, and a well-formed query does not match.
    const orphan = fakeAttestation(APP_A, 500);
    orphan.app_details = new Uint8Array(1024);
    orphan.app_details.set(new TextEncoder().encode(JSON.stringify({ name: 'orphan' })));
    const ledger: DecodedLedger = {
      attestations: [{ id: '05'.repeat(32), value: orphan }],
      revocations: [],
    };
    expect(readApplicationId(ledger.attestations[0]!)).toBe('');
    const client = new RealLedgerClient({ pointerContractAddress: POINTER, stateSource: fakeSource(ledger) });
    await expect(client.fetchExpectedValues('')).rejects.toThrow(/64-hex/);
    await expect(client.fetchExpectedValues('0'.repeat(64))).rejects.toThrow(NotRegisteredError);
  });

  it('throws NotRegisteredError when no registration matches the application', async () => {
    const ledger: DecodedLedger = {
      attestations: [{ id: '04'.repeat(32), value: fakeAttestation(APP_B, 999) }],
      revocations: [],
    };
    const client = new RealLedgerClient({ pointerContractAddress: POINTER, stateSource: fakeSource(ledger) });
    await expect(client.fetchExpectedValues(APP_A)).rejects.toThrow(NotRegisteredError);
  });
});

// ---------------------------------------------------------------------------
// Real decode — ledger 9 OS-registry fixture (compact-runtime), no network
// ---------------------------------------------------------------------------

const stateHex = readFileSync(
  fileURLToPath(new URL('./fixtures/contract-state.hex', import.meta.url)),
  'utf8',
).trim();

// Public values captured on 30 Sep 2026, re-encoded for ledger 9 in a
// synthetic schema-1 registry: 16 registrations, 4 revocations, 124 anchors.
// The OS maps are initially empty; this is not a fresh live-state capture.
//
// The Veritee proof server's application id has three registrations: the
// oldest is revoked, the two newer ones are active — the latest active one is
// the expected pick.
const PROOF_SERVER_APP_ID = 'afe48970b7083e1b2855acce95a488e93a7c257a34f6275e77ac26f79ac7ad05';
const PROOF_SERVER_LATEST = 'fcf92943ee32f71c3c0dd8c5dd2a31844064be6714ae4d0652e272669e8b8336';
const PROOF_SERVER_REVOKED = '8d00b2b61de7ec7ab6e113a0466e682a407fd568fe6b788331382f840bd9f2ea';
// A second app whose *latest* registration is active but whose middle one is
// revoked and whose oldest stores an MAA-format blob.
const RECOVERY_APP_ID = '0e103fbf0b9f57e7cd4e21bfc4087668c7e25602eecc1e48ef883278eb5e9d55';
const RECOVERY_LATEST = 'b9a6f2d22af16fd9927e696190713d92682950bcf5996cb2c989b63cb60b7f30';
const RECOVERY_REVOKED = '26cf4ee739ae78213073a6a8c686b1beb4884e44a0203df175fdab0d8ec21fb6';

describe('decodeLedgerFromStateHex (ledger 9 OS-registry fixture)', () => {
  it('decodes the on-chain ledger with attestations and revocations', () => {
    const ledger = decodeLedgerFromStateHex(stateHex);
    expect(ledger.attestations.length).toBe(16);
    expect(ledger.revocations.length).toBe(4);
    // Every attestation id is 32-byte hex.
    for (const entry of ledger.attestations) {
      expect(entry.id).toMatch(/^[0-9a-f]{64}$/);
    }
    // Revocations are keyed by the revoked registration id and reference an
    // existing registration (the contract enforces this on write).
    const ids = new Set(ledger.attestations.map((e) => e.id));
    for (const rev of ledger.revocations) {
      expect(ids.has(rev.id)).toBe(true);
      expect(rev.id).toBe(Buffer.from(rev.value.registration_id).toString('hex'));
    }
    expect(ledger.revocations.map((r) => r.id)).toEqual(
      expect.arrayContaining([PROOF_SERVER_REVOKED, RECOVERY_REVOKED]),
    );
  });

  it('resolves the latest non-revoked registration for the proof server', async () => {
    const ledger = decodeLedgerFromStateHex(stateHex);
    const client = new RealLedgerClient({ pointerContractAddress: POINTER, stateSource: fakeSource(ledger) });

    const { record, revocation } = await client.fetchExpectedValues(PROOF_SERVER_APP_ID);
    expect(revocation.revoked).toBe(false);
    expect(record.registrationId).toBe(PROOF_SERVER_LATEST);
    expect(record.applicationId).toBe(PROOF_SERVER_APP_ID);
    expect(record.issuedAt).toBe(1790196032756);
    // Metadata now comes from the app_details JSON.
    expect(record.appDetails.name).toBe('Midnight Proof Server - preprod');
    expect(record.attestationUrl).toBe('https://attestation.proofserver.wastedp.io');
    expect(record.appDetails.attestationDomainName).toBe('attestation.proofserver.wastedp.io');
    expect(record.tlsMode).toBe('internal');
    expect(Object.keys(record.pcrs).sort((a, b) => Number(a) - Number(b))).toEqual([
      '0', '1', '2', '3', '4', '12', '13',
    ].sort((a, b) => Number(a) - Number(b)));
    for (const v of Object.values(record.pcrs)) expect(v).toMatch(/^[0-9a-f]{64}$/);
    expect(record.applicationDiskRoothash).toMatch(/^[0-9a-f]{64}$/);
    // The registration stores the raw tee_attestation response, so the blob is
    // classified raw-sev-snp and the top-level policy fields are null (derived
    // from the report in phase 3) — surfaced via `format`, not silent.
    expect(record.policy.format).toBe('raw-sev-snp');
    expect(record.policy.launchMeasurement).toBeNull();
    expect(record.policy.imageId).toBeNull();
    // The padded Bytes<16384> blob is trimmed to its JSON payload.
    expect(record.attestationBlob.length).toBeLessThan(16384);
    expect(record.attestationBlob.at(-1)).not.toBe(0);
  });

  it('skips a revoked middle registration and an older MAA-format one', async () => {
    const ledger = decodeLedgerFromStateHex(stateHex);
    const client = new RealLedgerClient({ pointerContractAddress: POINTER, stateSource: fakeSource(ledger) });

    const { record, revocation } = await client.fetchExpectedValues(RECOVERY_APP_ID);
    expect(revocation.revoked).toBe(false);
    expect(record.registrationId).toBe(RECOVERY_LATEST);
    expect(record.appDetails.name).toBe('MVP : Proof ZK Recovery (by CH)');
    expect(record.policy.format).toBe('raw-sev-snp');

    const formats = ledger.attestations
      .filter((e) => e.id !== RECOVERY_LATEST)
      .map((e) => toMeasurementRecord(e))
      .filter((r) => r.applicationId === RECOVERY_APP_ID)
      .map((r) => r.policy.format);
    expect(formats).toContain('maa');
  });

  it('classifies a bare-policy blob and extracts its expected values', () => {
    const ledger = decodeLedgerFromStateHex(stateHex);
    // The old "Midnight City Simulation" entries store a bare policy.
    const bare = ledger.attestations
      .map((e) => toMeasurementRecord(e))
      .find((r) => r.policy.format === 'bare-policy');
    expect(bare).toBeDefined();
    expect(bare!.appDetails.name).toBe('Midnight City Simulation');
    expect(bare!.policy.launchMeasurement).toMatch(/^[0-9a-f]+$/);
    expect(bare!.policy.imageId).not.toBeNull();
    expect(typeof bare!.policy.microcodeSvn).toBe('number');
    // Pre-migration entries carry no attestation_url / tls_mode anywhere.
    expect(bare!.attestationUrl).toBe('');
    expect(bare!.tlsMode).toBe('');
  });

  it('every live registration carries a 64-hex application id', () => {
    const ledger = decodeLedgerFromStateHex(stateHex);
    for (const entry of ledger.attestations) {
      expect(readApplicationId(entry)).toMatch(/^[0-9a-f]{64}$/);
    }
  });

  it('rejects state that does not decode under the vendored bindings', () => {
    // Truncate the serialized state: hex still parses, deserialize must not
    // silently yield an empty ledger (which would read as "not registered").
    expect(() => decodeLedgerFromStateHex(stateHex.slice(0, 2000))).toThrow();
    expect(() => decodeLedgerFromStateHex('zz')).toThrow(/non-hex/);
  });
});
