/**
 * Lace × Temenos — LIVE attestation verification (phases 1–3), issue #14 follow-up.
 *
 * Runs inside a browser extension page — the runtime Lace actually uses — so it
 * mirrors Lace closely: `host_permissions` let it fetch the proof server
 * cross-origin (no CORS wall), the ledger decode runs the real `compact-runtime`
 * WASM, and the AMD/TPM verification runs WebCrypto + pkijs. No mocks.
 *
 * Phases 1–4 run live. Phases 5–6 (channel binding / prove) can't run in a
 * browser/extension — pinning the server's cert SPKI needs the peer
 * certificate, which `fetch` doesn't expose — so in Lace they run in the main
 * process (Node). Here they are shown MOCKED: the pinned SPKI displayed is the
 * real attested value from `webserver_tls`; only the TLS transport is
 * simulated (via MockChannelBinder).
 */
import {
  RawSnpEvidenceProvider,
  RealLedgerClient,
  RealLocalVerifier,
  RealWardenClient,
  generateNonce,
} from '../../dist/index.js';
import type { BoundChannel, CheckResult, WebserverTls } from '../../dist/index.js';
import { MockChannelBinder } from '../../dist/mocks/index.js';
import { MILAN_AMD_ROOTS } from './amd-anchors.js';

// Real preprod deployment values (would be shipped in Lace via VerifierConfig).
const CONFIG = {
  attestationHost: 'attestation.proofserver.wastedp.io',
  applicationId: 'a80f497e4de791c30ca7c357937e218cc00f48fff1fd44d2b70cff6f9eb18888',
  attestationContractAddress: '027929cc0cd67382e600e484bf37cde5e4dfcd00b92c07c01454007cf2644e81',
  indexerUrl: 'https://indexer.preprod.midnight.network/api/v3/graphql',
  wardenUrl: 'https://warden.wastedp.io',
};

const CONFIG_FIELDS: { key: keyof typeof CONFIG; label: string }[] = [
  { key: 'attestationHost', label: 'Proof Server Attestation Host' },
  { key: 'applicationId', label: 'Proof Server Application ID (SHA-256 of app key)' },
  { key: 'attestationContractAddress', label: 'Temenos smart contract address' },
  { key: 'indexerUrl', label: 'Midnight Indexer (GraphQL)' },
  { key: 'wardenUrl', label: 'Temenos Warden' },
];

type PhaseId =
  | 'obtain-evidence'
  | 'fetch-expected-values'
  | 'verify-locally'
  | 'warden-verify'
  | 'bind-channel'
  | 'prove';
const PHASES: { id: PhaseId; label: string; sub: string }[] = [
  { id: 'obtain-evidence', label: '1 · Obtain attestation evidence', sub: 'GET /tee_attestation + attestation.json (live, cross-origin)' },
  { id: 'fetch-expected-values', label: '2 · Fetch expected values', sub: 'resolve on-chain registration (indexer + compact-runtime WASM)' },
  { id: 'verify-locally', label: '3 · Verify locally (AMD-rooted)', sub: 'nine checks — WebCrypto (ECDSA/RSA) + pkijs' },
  { id: 'warden-verify', label: '4 · Warden verify', sub: 'POST /dapps/verify_attestation — defense-in-depth (writes an on-chain record)' },
  { id: 'bind-channel', label: '5 · Bind TLS channel (mocked)', sub: 'pin the API cert SPKI from webserver_tls — runs in Lace’s main process (Node); mocked here' },
  { id: 'prove', label: '6 · Prove (mocked)', sub: 'POST /prove over the pinned channel — runs in Lace’s main process (Node); mocked here' },
];

const CHECK_LABELS: Record<string, string> = {
  'snp-signature-chain': 'SNP report signature → VCEK → shipped ARK/ASK',
  'report-data-binding': 'report_data == SHA-256(runtime_data)',
  'nonce-freshness': 'user-data == SHA-256(canonical nonce)',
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

/**
 * Picks the endpoint we'd bind the /prove channel to: the one explicitly named
 * "api", else the first whose host differs from the attestation host, else the
 * first. Returns its real attested host + SPKI pin (from webserver_tls).
 */
function resolveApiPin(tls: WebserverTls, attestationHost: string): { apiHost: string; pin: string } {
  const entries = Object.values(tls.endpoints);
  const chosen = tls.endpoints['api'] ?? entries.find((e) => e.host !== attestationHost) ?? entries[0];
  if (!chosen) throw new Error('attestation webserver_tls carries no endpoints');
  return { apiHost: chosen.host, pin: chosen.spkiSha256 };
}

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
  nonceLine.textContent = `session nonce: ${nonce}`;
  summary.textContent = 'Running live against preprod…';
  summary.className = 'summary running';

  let evidence;
  {
    const t0 = start('obtain-evidence');
    try {
      evidence = await new RawSnpEvidenceProvider({ host: config.attestationHost }).obtainEvidence(nonce);
      finish('obtain-evidence', t0, `report ${evidence.snpResponse.report.length} B · runtime_data ${evidence.snpResponse.runtimeData.length} B · quote present`);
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
      finish('fetch-expected-values', t0, `${r.appDetails.name ?? 'registration'} · id ${r.registrationId.slice(0, 12)}… · issued ${new Date(r.issuedAt).toISOString().slice(0, 10)} · revoked=${expected.revocation.revoked}`);
    } catch (e) {
      fail('fetch-expected-values', t0, (e as Error).message);
      return void endSummary(summary, false, 'fetch-expected-values', (e as Error).message);
    }
  }

  let localOk = false;
  {
    const t0 = start('verify-locally');
    try {
      const result = await new RealLocalVerifier().verify(evidence, expected, MILAN_AMD_ROOTS);
      const passed = result.checks.filter((c) => c.status === 'passed').length;
      localOk = result.ok;
      const state: StepState = { status: result.ok ? 'done' : 'failed', ms: now() - t0, detail: `${passed}/${result.checks.length} checks passed`, checks: result.checks };
      states.set('verify-locally', state);
      render();
    } catch (e) {
      fail('verify-locally', t0, (e as Error).message);
      return void endSummary(summary, false, 'verify-locally', (e as Error).message);
    }
  }

  // Phase 4 — Warden defense-in-depth. Independent of phase 3; writes an
  // on-chain verification record on success.
  let wardenOk = false;
  {
    const t0 = start('warden-verify');
    try {
      const verdict = await new RealWardenClient({ wardenUrl: config.wardenUrl }).verifyAttestation(
        expected.record.registrationId,
        evidence,
      );
      wardenOk = verdict.verified;
      const detail = verdict.verified
        ? `verified · on-chain record ${verdict.onChainRecordId ?? '(recorded)'}`
        : `rejected: ${verdict.detail ?? 'not verified'}`;
      states.set('warden-verify', { status: verdict.verified ? 'done' : 'failed', ms: now() - t0, detail });
      render();
    } catch (e) {
      fail('warden-verify', t0, (e as Error).message);
    }
  }

  // Phases 5–6 — MOCKED. Channel binding pins the API certificate's SPKI, which
  // needs the peer cert (unavailable to browser fetch); in Lace this runs in the
  // main process. We only reach it once local verification has passed. The pin
  // shown is the real attested value; MockChannelBinder simulates the transport.
  let channel: BoundChannel | undefined;
  if (localOk) {
    const t0 = start('bind-channel');
    try {
      const { apiHost, pin } = resolveApiPin(evidence.attestationJson.webserverTls, config.attestationHost);
      channel = await new MockChannelBinder({ latencyMs: 30 }).bind(`https://${apiHost}`, {
        kind: 'spki-pin',
        spkiSha256: pin,
      });
      finish('bind-channel', t0, `pinned SPKI ${pin.slice(0, 16)}… → ${apiHost} (mock transport)`);
    } catch (e) {
      fail('bind-channel', t0, (e as Error).message);
    }
  }

  if (channel) {
    const t0 = start('prove');
    try {
      const res = await channel.prove({ body: new TextEncoder().encode(JSON.stringify({ nonce, demo: true })) });
      finish('prove', t0, `HTTP ${res.status} · ${new TextDecoder().decode(res.body).slice(0, 48)} (mock)`);
      await channel.close();
    } catch (e) {
      fail('prove', t0, (e as Error).message);
    }
  }

  endSummary(summary, localOk && wardenOk, localOk ? 'warden-verify' : 'verify-locally', '');
}

function endSummary(summary: HTMLElement, ok: boolean, phase: string, err: string): void {
  if (ok) {
    summary.textContent = '✓ Phases 1–4 verified live — AMD-rooted, matches the on-chain registration, and confirmed by the Warden. Phases 5–6 shown mocked (they run in Lace’s main process).';
    summary.className = 'summary ok';
  } else {
    const step = document.querySelector(`.step.failed`);
    const reason = err || (step ? '' : 'a phase failed');
    summary.textContent = `✗ Verification did not fully pass${phase ? ` (see "${phase}")` : ''}${reason ? `: ${reason}` : ''}`;
    summary.className = 'summary fail';
  }
}

boot();
