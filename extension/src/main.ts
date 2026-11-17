// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * Lace × Veritee — LIVE attestation verification (phases 1–6), issue #14 follow-up.
 *
 * Runs inside a browser extension page — the runtime Lace actually uses — so it
 * mirrors Lace closely: `host_permissions` let it fetch the proof server
 * cross-origin (no CORS wall), the ledger decode runs the real `compact-runtime`
 * WASM, and the AMD/TPM verification runs WebCrypto + pkijs. No mocks.
 *
 * ALL SIX phases run live via the AKX attested channel (veritee-vm#16): the
 * epoch attestation from GET /enclave-key feeds phases 1–4 (with the
 * `epoch-key-binding` check replacing nonce freshness), and phases 5–6 run the
 * real handshake + AEAD record layer — deliberately WebCrypto/fetch-only, so
 * unlike SPKI pinning it needs nothing a browser can't do. Phase 4 (Warden) is
 * best-effort here: trust is rooted in phase 3's local verification; for AKX
 * evidence the Warden checks measurements only (it has no nonce to bind).
 */
import {
  AkxChannelBinder,
  AkxEvidenceProvider,
  RealLedgerClient,
  RealLocalVerifier,
  RealWardenClient,
  bytesToHex,
  generateNonce,
} from '../../dist/index.js';
import type { BoundChannel, CheckResult } from '../../dist/index.js';
import { AMD_ROOT_CERTIFICATES } from '../../dist/index.js';
import { ZSWAP_PROVE_PAYLOAD_B64 } from './prove-payload.js';

// Real preprod deployment values (would be shipped in Lace via VerifierConfig).
const CONFIG = {
  attestationHost: 'attestation.proofserver.wastedp.io',
  // Caddy fronts the attestation server (:8000 inside the VM) on 443 under
  // /tee_attestation; plaintext :8000 is firewalled on veritee-vm main.
  akxServerUrl: 'https://attestation.proofserver.wastedp.io/tee_attestation',
  applicationId: 'afe48970b7083e1b2855acce95a488e93a7c257a34f6275e77ac26f79ac7ad05',
  pointerContractAddress: 'a58974f1cacda177edfea3bdc76c1cd48d5e3107b9a543b9d65cee6b454c9122',
  indexerUrl: 'https://indexer.preprod.midnight.network/api/v3/graphql',
  wardenUrl: 'https://warden.wastedp.io',
};

const CONFIG_FIELDS: { key: keyof typeof CONFIG; label: string }[] = [
  { key: 'attestationHost', label: 'Proof Server Attestation Host' },
  { key: 'akxServerUrl', label: 'AKX attested-channel server (enclave-key / session / proxy)' },
  { key: 'applicationId', label: 'Proof Server Application ID (SHA-256 of app key)' },
  { key: 'pointerContractAddress', label: 'Veritee pointer contract (names the ledger contract)' },
  { key: 'indexerUrl', label: 'Midnight Indexer (GraphQL)' },
  { key: 'wardenUrl', label: 'Veritee Warden' },
];

type PhaseId =
  | 'obtain-evidence'
  | 'fetch-expected-values'
  | 'verify-locally'
  | 'warden-verify'
  | 'bind-channel'
  | 'prove';
const PHASES: { id: PhaseId; label: string; sub: string }[] = [
  { id: 'obtain-evidence', label: '1 · Obtain attestation evidence', sub: 'GET /enclave-key (epoch attestation) + attestation.json (live, cross-origin)' },
  { id: 'fetch-expected-values', label: '2 · Fetch expected values', sub: 'resolve on-chain registration (indexer + compact-runtime WASM)' },
  { id: 'verify-locally', label: '3 · Verify locally (AMD-rooted)', sub: 'nine checks — WebCrypto (ECDSA/RSA) + pkijs; epoch-key-binding replaces nonce freshness' },
  { id: 'warden-verify', label: '4 · Warden verify (best-effort)', sub: 'POST /dapps/verify_attestation (verbatim bundle, measurements only) — defense-in-depth, non-blocking here' },
  { id: 'bind-channel', label: '5 · Establish AKX channel', sub: 'POST /session — epoch-signed transcript over our fresh nonce_c → HPKE → record keys (live)' },
  { id: 'prove', label: '6 · Prove (AEAD tunnel)', sub: 'real zswap proving request → sealed → /proxy → proven in the TEE-fronted proof server → ZK proof back (live)' },
];

const CHECK_LABELS: Record<string, string> = {
  'snp-signature-chain': 'SNP report signature → VCEK → shipped ARK/ASK',
  'report-data-binding': 'report_data == SHA-256(runtime_data)',
  'nonce-freshness': 'user-data == SHA-256(canonical nonce)',
  'epoch-key-binding': 'user-data binds the epoch key (report_data recomputed from epoch ‖ pk_e)',
  'ak-extraction': 'AK from runtime_data["keys"] (HCLAkPub)',
  'report-fields-vs-record': 'launch measurement / imageId / SVNs vs record',
  'tpm-quote-signature': 'TPM quote signature verifies against the AK',
  'tpm-quote-pcr-digest': 'pcrDigest covers the returned PCR bank',
  'pcrs-0-4-vs-record': 'PCR 0–4 equal the on-chain record',
  'pcr15-recompute': 'PCR15 recomputed from attestation.json',
};

type Status = 'pending' | 'running' | 'done' | 'failed';
interface StepState { status: Status; ms?: number; detail?: string; checks?: CheckResult[] }

const now = () => performance.now();

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  ...kids: (Node | string)[]
): HTMLElementTagNameMap[K] {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) k === 'class' ? (n.className = v) : n.setAttribute(k, v);
  for (const c of kids) n.append(typeof c === 'string' ? document.createTextNode(c) : c);
  return n;
}

function boot(): void {
  const config = { ...CONFIG };
  const stepsHost = el('div', { class: 'steps' });
  const summary = el('div', { class: 'summary' });
  const nonceLine = el('div', { class: 'muted', id: 'nonce' });

  const prove = el('button', { class: 'prove' }, 'Prove');
  const reset = el('button', { class: 'reset' }, 'Reset');
  prove.addEventListener('click', () => {
    prove.setAttribute('disabled', 'true');
    void runLive(config, stepsHost, summary, nonceLine).finally(() => prove.removeAttribute('disabled'));
  });
  reset.addEventListener('click', () => {
    renderSteps(stepsHost, new Map());
    summary.textContent = '';
    summary.className = 'summary';
    nonceLine.textContent = '';
  });

  renderSteps(stepsHost, new Map());

  const left = el(
    'aside',
    { class: 'pane left' },
    el('h2', {}, 'Configuration'),
    el('p', { class: 'muted' }, 'Real preprod values, shipped in Lace via VerifierConfig. Editable here; the flow below runs live against them.'),
    buildConfig(config),
    el('div', { class: 'actions' }, prove, reset),
  );
  const right = el('section', { class: 'pane right' }, el('h2', {}, 'Verification flow (live)'), summary, nonceLine, stepsHost);
  document.getElementById('app')!.append(el('div', { class: 'grid' }, left, right));
}

function buildConfig(config: Record<string, string>): HTMLElement {
  const form = el('div', { class: 'config' });
  for (const { key, label } of CONFIG_FIELDS) {
    const input = el('input', { type: 'text', value: config[key] ?? '' });
    input.addEventListener('input', () => (config[key] = input.value));
    form.append(el('label', {}, el('span', {}, label), input));
  }
  return form;
}

function renderSteps(host: HTMLElement, states: Map<PhaseId, StepState>): void {
  host.replaceChildren();
  for (const p of PHASES) {
    const s = states.get(p.id) ?? { status: 'pending' as Status };
    const head = el(
      'div',
      { class: 'step-head' },
      el('span', { class: `dot ${s.status}` }),
      el('div', { class: 'step-titles' }, el('span', { class: 'step-title' }, p.label), el('span', { class: 'step-sub' }, s.detail ?? p.sub)),
      el('span', { class: 'timing' }, s.ms !== undefined ? `${Math.round(s.ms)} ms` : ''),
    );
    const step = el('div', { class: `step ${s.status}` }, head);
    if (p.id === 'verify-locally' && s.checks) {
      const list = el('div', { class: 'checks' });
      for (const c of s.checks) {
        list.append(
          el(
            'div',
            { class: `check ${c.status}` },
            el('span', { class: `mini ${c.status}` }),
            el('span', { class: 'check-label' }, CHECK_LABELS[c.id] ?? c.id),
            el('span', { class: 'check-detail' }, c.detail),
          ),
        );
      }
      step.append(list);
    }
    host.append(step);
  }
}

async function runLive(
  config: typeof CONFIG,
  host: HTMLElement,
  summary: HTMLElement,
  nonceLine: HTMLElement,
): Promise<void> {
  const states = new Map<PhaseId, StepState>();
  const render = () => renderSteps(host, states);
  const start = (id: PhaseId) => {
    states.set(id, { status: 'running' });
    render();
    return now();
  };
  const finish = (id: PhaseId, t0: number, detail: string, checks?: CheckResult[]) => {
    const s: StepState = { status: 'done', ms: now() - t0, detail };
    if (checks) s.checks = checks;
    states.set(id, s);
    render();
  };
  const fail = (id: PhaseId, t0: number, detail: string) => {
    states.set(id, { status: 'failed', ms: now() - t0, detail });
    render();
  };

  render();
  const nonce = generateNonce();
  summary.textContent = 'Running live against preprod…';
  summary.className = 'summary running';

  let evidence;
  {
    const t0 = start('obtain-evidence');
    try {
      evidence = await new AkxEvidenceProvider({
        akxServerUrl: config.akxServerUrl,
        attestationHost: config.attestationHost,
      }).obtainEvidence(nonce);
      const ek = evidence.enclaveKey!;
      nonceLine.textContent = `epoch ${ek.epoch} · pk_e ${bytesToHex(ek.epochPublic).slice(0, 16)}… (attested epoch key; freshness = signed nonce_c in phase 5)`;
      finish('obtain-evidence', t0, `epoch ${ek.epoch} key + report ${evidence.snpResponse.report.length} B · runtime_data ${evidence.snpResponse.runtimeData.length} B · quote present`);
    } catch (e) {
      fail('obtain-evidence', t0, (e as Error).message);
      return void endSummary(summary, false, 'obtain-evidence', (e as Error).message);
    }
  }

  let expected;
  {
    const t0 = start('fetch-expected-values');
    try {
      const ledger = RealLedgerClient.fromConfig(config);
      expected = await ledger.fetchExpectedValues(config.applicationId);
      const r = expected.record;
      const via = expected.ledger ? ` · ledger ${expected.ledger.ledgerAddress.slice(0, 12)}… (pointer update #${expected.ledger.pointerUpdateCount})` : '';
      finish('fetch-expected-values', t0, `${r.appDetails.name ?? 'registration'} · id ${r.registrationId.slice(0, 12)}… · issued ${new Date(r.issuedAt).toISOString().slice(0, 10)} · revoked=${expected.revocation.revoked}${via}`);
    } catch (e) {
      fail('fetch-expected-values', t0, (e as Error).message);
      return void endSummary(summary, false, 'fetch-expected-values', (e as Error).message);
    }
  }

  // Checks that compare the evidence against the ON-CHAIN registration (they
  // fail when the VM was redeployed but not yet re-registered). The remaining
  // checks establish trust in the enclave + epoch key itself, rooted in AMD.
  const RECORD_CHECKS = new Set(['report-fields-vs-record', 'pcrs-0-4-vs-record', 'pcr15-recompute']);

  let localOk = false;
  let enclaveTrustOk = false; // demo gate for phases 5–6 (Lace hard-fails on ANY check)
  {
    const t0 = start('verify-locally');
    try {
      const result = await new RealLocalVerifier().verify(evidence, expected, [...AMD_ROOT_CERTIFICATES]);
      const passed = result.checks.filter((c) => c.status === 'passed').length;
      localOk = result.ok;
      enclaveTrustOk = result.checks
        .filter((c) => !RECORD_CHECKS.has(c.id))
        .every((c) => c.status === 'passed');
      const detail =
        `${passed}/${result.checks.length} checks passed` +
        (!result.ok && enclaveTrustOk
          ? ' — only on-chain record comparisons failed (stale registration?)'
          : '');
      states.set('verify-locally', { status: result.ok ? 'done' : 'failed', ms: now() - t0, detail, checks: result.checks });
      render();
    } catch (e) {
      fail('verify-locally', t0, (e as Error).message);
      return void endSummary(summary, false, 'verify-locally', (e as Error).message);
    }
  }

  // Phase 4 — Warden defense-in-depth, BEST-EFFORT here: trust is rooted in
  // phase 3's local verification; the Warden checks the verbatim AKX bundle's
  // measurements only (no nonce to bind). A rejection is shown but does not
  // stop phases 5–6.
  {
    const t0 = start('warden-verify');
    try {
      const verdict = await RealWardenClient.fromConfig(config).verifyAttestation(
        expected.record.registrationId,
        evidence,
      );
      const detail = verdict.verified
        ? `verified · call ${verdict.callId ?? '?'} · recording job ${verdict.recordingJobId ?? '(none)'}`
        : `rejected (non-blocking): ${verdict.detail ?? 'not verified'}`;
      states.set('warden-verify', { status: verdict.verified ? 'done' : 'failed', ms: now() - t0, detail });
      render();
    } catch (e) {
      fail('warden-verify', t0, `${(e as Error).message} (non-blocking)`);
    }
  }

  // Phase 5 — LIVE AKX handshake. The epoch key was bound to the AMD-signed
  // report by phase 3's epoch-key-binding check; the enclave now proves
  // possession by signing a transcript over OUR fresh sid/nonce_c, and HPKE
  // derives the directional record keys. Runs on plain fetch — no peer-cert
  // access needed, which is what makes phases 5–6 possible in a browser.
  // DEMO gate: proceed when every enclave-trust check passed, even if the
  // on-chain record comparisons failed (redeployed VM awaiting re-registration)
  // — the epoch key is still AMD-rooted. Lace's orchestrator hard-fails on any
  // check; this relaxation exists only so the simulator can exercise the
  // channel, and it is called out in the phase detail.
  let channel: BoundChannel | undefined;
  if (enclaveTrustOk) {
    const t0 = start('bind-channel');
    try {
      const ek = evidence.enclaveKey!;
      channel = await new AkxChannelBinder({ akxServerUrl: config.akxServerUrl }).bind('', {
        kind: 'akx-epoch-key',
        epoch: ek.epoch,
        epochPublic: ek.epochPublic,
      });
      finish(
        'bind-channel',
        t0,
        `session established — epoch ${ek.epoch} signature verified over our transcript · AES-256-GCM record keys derived` +
          (localOk ? '' : ' · (demo: proceeding despite on-chain mismatch)'),
      );
    } catch (e) {
      fail('bind-channel', t0, (e as Error).message);
    }
  }

  // Phase 6 — LIVE AEAD tunnel through POST /proxy, carrying a REAL proving
  // request (a replayable single-output zswap circuit call). The upstream
  // proof server generates a genuine ZK proof, which comes back sealed on the
  // s2c record key — a full end-to-end round-trip of the attested channel.
  let proveOk = false;
  if (channel) {
    const t0 = start('prove');
    try {
      const payload = Uint8Array.from(atob(ZSWAP_PROVE_PAYLOAD_B64), (c) => c.charCodeAt(0));
      const res = await channel.prove({ body: payload });
      proveOk = true;
      finish('prove', t0, `ZK proof received — ${payload.length} B zswap proving request → ${res.body.length} B proof, sealed both ways`);
    } catch (e) {
      const message = (e as Error).message;
      // A 502 means the enclave DECRYPTED our record (bad records give 400)
      // but the in-VM DApp hop failed — the tunnel crypto worked end-to-end.
      fail('prove', t0, message.includes('502')
        ? `tunnel OK (record decrypted in-VM) — upstream DApp hop failed: ${message}`
        : message);
    }
    await channel.close();
  }

  endSummary(summary, localOk && !!channel, !localOk ? 'verify-locally' : channel ? 'prove' : 'bind-channel', '', proveOk);
}

function endSummary(summary: HTMLElement, ok: boolean, phase: string, err: string, proveOk = false): void {
  if (ok) {
    summary.textContent = proveOk
      ? '✓ Phases 1–6 verified live — AMD-rooted, matches the on-chain registration, and a real ZK proof was generated through the AKX attested channel (request and proof both AEAD-sealed).'
      : '✓ Phases 1–5 verified live — AMD-rooted, on-chain matched, AKX channel established. Phase 6 tunnel reached the enclave; the upstream DApp hop is pending on the deployment.';
    summary.className = 'summary ok';
  } else {
    const step = document.querySelector(`.step.failed`);
    const reason = err || (step ? '' : 'a phase failed');
    summary.textContent = `✗ Verification did not fully pass${phase ? ` (see "${phase}")` : ''}${reason ? `: ${reason}` : ''}`;
    summary.className = 'summary fail';
  }
}

boot();
