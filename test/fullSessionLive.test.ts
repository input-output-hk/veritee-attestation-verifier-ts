// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AMD_ROOT_CERTIFICATES,
  AkxChannelBinder,
  AkxEvidenceProvider,
  AttestationVerifier,
  RealLedgerClient,
  RealLocalVerifier,
  RealWardenClient,
  type PhaseEvent,
  type VerifierConfig,
} from '../src/index.js';

/**
 * Full six-phase session against a real deployment: AKX evidence from the
 * proof server, pointer → ledger 9 registry via the indexer, nine local
 * checks, a real Warden verdict, the AKX channel, and a proving round-trip.
 * This is the only suite that exercises the Warden live. Opt in with:
 *
 *   FULL_LIVE_HOST=attestation.proofserver.wastedp.io \
 *   FULL_LIVE_POINTER=a58974f1cacda177edfea3bdc76c1cd48d5e3107b9a543b9d65cee6b454c9122 \
 *   FULL_LIVE_INDEXER=https://midnight-preprod.blockfrost.io/api/v3/graphql \
 *   FULL_LIVE_INDEXER_PROJECT_ID=<Blockfrost Midnight preprod token> \
 *   FULL_LIVE_WARDEN=https://warden.wastedp.io \
 *   FULL_LIVE_APP=afe48970b7083e1b2855acce95a488e93a7c257a34f6275e77ac26f79ac7ad05 \
 *   npm test
 *
 * FULL_LIVE_API defaults to the `api.` sibling of the host; the project id is
 * sent as a `project_id` header through the injectable fetch (test-only, the
 * library never sends credentials); FULL_LIVE_PROVE=0 skips the proving
 * round-trip. Verified 13 Nov 2026 against the production pointer at update
 * #3 naming the ledger 9 registry 4ae6b827…7e0a.
 */
const HOST = process.env['FULL_LIVE_HOST'];
const POINTER = process.env['FULL_LIVE_POINTER'];
const INDEXER = process.env['FULL_LIVE_INDEXER'];
const WARDEN = process.env['FULL_LIVE_WARDEN'];
const APP = process.env['FULL_LIVE_APP'];
const API_URL = process.env['FULL_LIVE_API'] ?? (HOST ? `https://${HOST.replace(/^attestation\./, 'api.')}` : undefined);
const PROJECT_ID = process.env['FULL_LIVE_INDEXER_PROJECT_ID'];
const PROVE = process.env['FULL_LIVE_PROVE'] !== '0';
const READY = Boolean(HOST && POINTER && INDEXER && WARDEN && APP);
const OPTS = { timeout: 120_000 };

const indexerFetch: typeof fetch | undefined = PROJECT_ID
  ? (input, init) => {
      const headers = new Headers(init?.headers);
      headers.set('project_id', PROJECT_ID);
      return fetch(input, { ...init, headers });
    }
  : undefined;

function makeVerifier(): AttestationVerifier {
  const config: VerifierConfig = {
    attestationHost: HOST!,
    akxServerUrl: `https://${HOST}/tee_attestation`,
    proofServerApiUrl: API_URL!,
    wardenUrl: WARDEN!,
    applicationId: APP!,
    pointerContractAddress: POINTER!,
    indexerUrl: INDEXER!,
    amdRootCertificates: [...AMD_ROOT_CERTIFICATES],
    wardenTlsCertificate: '',
  };
  return new AttestationVerifier(
    {
      evidenceProvider: AkxEvidenceProvider.fromConfig(config),
      ledgerClient: RealLedgerClient.fromConfig(config, indexerFetch ? { fetchImpl: indexerFetch } : {}),
      localVerifier: new RealLocalVerifier(),
      wardenClient: RealWardenClient.fromConfig(config),
      channelBinder: AkxChannelBinder.fromConfig(config),
    },
    config,
  );
}

describe.skipIf(!READY)('full live session (pointer → ledger 9 → local → Warden → AKX channel)', () => {
  it('resolves the pointer to a ledger 9 registry and finds the active registration', OPTS, async () => {
    const client = RealLedgerClient.fromConfig(
      { indexerUrl: INDEXER!, pointerContractAddress: POINTER! },
      indexerFetch ? { fetchImpl: indexerFetch } : {},
    );
    const source = await client.resolveLedger();
    expect(source.ledgerAddress).toMatch(/^[0-9a-f]{64}$/);
    const { record, revocation, ledger } = await client.fetchExpectedValues(APP!);
    expect(ledger?.ledgerAddress).toBe(source.ledgerAddress);
    expect(revocation.revoked).toBe(false);
    expect(record.applicationId).toBe(APP);
    console.log(`ledger: pointer update #${source.pointerUpdateCount} → ${source.ledgerAddress} · registration ${record.registrationId} issued ${new Date(record.issuedAt).toISOString()}`);
  });

  it('runs all six phases: local checks pass, Warden approves, channel binds', OPTS, async () => {
    const events: PhaseEvent[] = [];
    const session = await makeVerifier().establishVerifiedSession((e) => events.push(e));
    try {
      const completed = events.filter((e) => e.status === 'completed').map((e) => e.phase);
      expect(completed).toEqual(['obtain-evidence', 'fetch-expected-values', 'verify-locally', 'warden-verify', 'bind-channel']);
      for (const c of session.report.localVerification.checks) expect(c.status, `${c.id}: ${c.detail}`).toBe('passed');
      expect(session.report.wardenVerdict.verified).toBe(true);
      console.log(
        `warden: verified · call ${session.report.wardenVerdict.callId ?? '?'} · recording job ${session.report.wardenVerdict.recordingJobId ?? '(none)'}`,
      );
      console.log(`local: ${session.report.localVerification.checks.length} checks passed`);
    } finally {
      await session.close();
    }
  });

  it('Warden rejects a wrong expected application id with 403', OPTS, async () => {
    const good = makeVerifier();
    const session = await good.establishVerifiedSession();
    const { evidence, expected } = session.report;
    await session.close();
    const wrong = RealWardenClient.fromConfig({ wardenUrl: WARDEN!, applicationId: 'ef'.repeat(32) });
    const verdict = await wrong.verifyAttestation(expected.record.registrationId, evidence);
    expect(verdict.verified).toBe(false);
    console.log(`warden wrong-app: rejected · ${verdict.detail ?? '(no detail)'}`);
  });

  it.skipIf(!PROVE)('proves through the attested channel', OPTS, async () => {
    const payload = new Uint8Array(readFileSync(fileURLToPath(new URL('./fixtures/zswap-prove-payload.bin', import.meta.url))));
    const session = await makeVerifier().establishVerifiedSession();
    try {
      const res = await session.prove({ body: payload });
      expect(res.status).toBe(200);
      expect(res.body.length).toBeGreaterThan(1000);
      console.log(`prove: ${payload.length} B → ${res.body.length} B`);
    } finally {
      await session.close();
    }
  });
});
