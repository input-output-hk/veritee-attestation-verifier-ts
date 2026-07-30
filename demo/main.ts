/**
 * Lace UI/UX simulator (issue #14). A self-contained browser demo of the
 * attestation verification flow, driven by the library's mocked pipeline so it
 * runs fully in-browser with no network — the mock path needs only WebCrypto.
 *
 * Bundled into a single HTML file by demo/build.mjs.
 */
import { AttestationVerifier } from '../src/verifier.js';
import { createMockDependencies, FIXTURE_CONFIG } from '../src/mocks/index.js';
import { LOCAL_CHECK_IDS, VERIFICATION_PHASES } from '../src/types.js';
import type { LocalCheckId, PhaseEvent, VerificationPhase } from '../src/types.js';

// ---------------------------------------------------------------------------
// Phase / check display metadata
// ---------------------------------------------------------------------------

const PHASE_LABELS: Record<VerificationPhase, string> = {
  'obtain-evidence': '1 · Obtain evidence',
  'fetch-expected-values': '2 · Fetch expected values',
  'verify-locally': '3 · Verify locally (AMD-rooted)',
  'warden-verify': '4 · Warden verify',
  'bind-channel': '5 · Bind TLS channel',
  prove: '6 · Prove',
};

const PHASE_SUBTITLES: Record<VerificationPhase, string> = {
  'obtain-evidence': 'GET /tee_attestation + attestation.json',
  'fetch-expected-values': 'resolve latest non-revoked on-chain registration',
  'verify-locally': 'nine checks rooted in the shipped AMD ARK/ASK',
  'warden-verify': 'POST /dapps/verify_attestation (defense-in-depth)',
  'bind-channel': 'pin the API cert SPKI attested in PCR15',
  prove: 'POST /prove over the pinned connection',
};

const CHECK_LABELS: Record<LocalCheckId, string> = {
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

// ---------------------------------------------------------------------------
// Config pane
// ---------------------------------------------------------------------------

const CONFIG_FIELDS: { key: keyof typeof FIXTURE_CONFIG; label: string }[] = [
  { key: 'attestationHost', label: 'Attestation host' },
  { key: 'proofServerApiUrl', label: 'Proof-server API URL' },
  { key: 'applicationId', label: 'Application ID (SHA-256 of app key)' },
  { key: 'attestationContractAddress', label: 'Attestation contract address' },
  { key: 'indexerUrl', label: 'Indexer (GraphQL)' },
  { key: 'wardenUrl', label: 'Warden URL' },
];

interface FailureToggles {
  revoked: boolean;
  failCheck: LocalCheckId | '';
  wardenReject: boolean;
  bindingFail: boolean;
}

const now = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  ...children: (Node | string)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(typeof c === 'string' ? document.createTextNode(c) : c);
  return node;
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

function boot(): void {
  const app = document.getElementById('app')!;
  app.append(buildLayout());
}

function buildLayout(): HTMLElement {
  const config = { ...FIXTURE_CONFIG };
  const toggles: FailureToggles = { revoked: false, failCheck: '', wardenReject: false, bindingFail: false };

  const stepsHost = el('div', { class: 'steps', id: 'steps' });
  const summary = el('div', { class: 'summary', id: 'summary' });

  const proveBtn = el('button', { class: 'prove', id: 'prove' }, 'Prove');
  const resetBtn = el('button', { class: 'reset', id: 'reset' }, 'Reset');

  const run = async () => {
    proveBtn.setAttribute('disabled', 'true');
    resetBtn.removeAttribute('disabled');
    await runFlow(config, toggles, stepsHost, summary);
    proveBtn.removeAttribute('disabled');
  };
  proveBtn.addEventListener('click', () => void run());
  resetBtn.addEventListener('click', () => {
    renderSteps(stepsHost, new Map());
    summary.textContent = '';
    summary.className = 'summary';
  });

  renderSteps(stepsHost, new Map());

  const left = el(
    'aside',
    { class: 'pane left' },
    el('h2', {}, 'Configuration'),
    el('p', { class: 'muted' }, 'Shipped in Lace via VerifierConfig. Editable here for the demo; the mocked pipeline ignores the values and simulates each phase.'),
    buildConfigForm(config),
    el('h3', {}, 'Simulate failures'),
    buildToggles(toggles),
    el('div', { class: 'actions' }, proveBtn, resetBtn),
  );

  const right = el('section', { class: 'pane right' }, el('h2', {}, 'Verification flow'), summary, stepsHost);

  return el('div', { class: 'grid' }, left, right);
}

function buildConfigForm(config: Record<string, unknown>): HTMLElement {
  const form = el('div', { class: 'config' });
  for (const { key, label } of CONFIG_FIELDS) {
    const input = el('input', { type: 'text', value: String(config[key] ?? '') });
    input.addEventListener('input', () => {
      (config as Record<string, unknown>)[key] = input.value;
    });
    form.append(el('label', {}, el('span', {}, label), input));
  }
  return form;
}

function buildToggles(toggles: FailureToggles): HTMLElement {
  const wrap = el('div', { class: 'toggles' });

  const checkbox = (labelText: string, onChange: (v: boolean) => void) => {
    const cb = el('input', { type: 'checkbox' });
    cb.addEventListener('change', () => onChange(cb.checked));
    return el('label', { class: 'cb' }, cb, el('span', {}, labelText));
  };

  wrap.append(checkbox('Phase 2 — registration revoked', (v) => (toggles.revoked = v)));
  wrap.append(checkbox('Phase 4 — Warden rejects', (v) => (toggles.wardenReject = v)));
  wrap.append(checkbox('Phase 5 — channel binding fails', (v) => (toggles.bindingFail = v)));

  const select = el('select', {});
  select.append(el('option', { value: '' }, 'Phase 3 — no failing check'));
  for (const id of LOCAL_CHECK_IDS) select.append(el('option', { value: id }, `Phase 3 — fail: ${id}`));
  select.addEventListener('change', () => (toggles.failCheck = select.value as LocalCheckId | ''));
  wrap.append(el('label', { class: 'cb' }, select));

  return wrap;
}

// ---------------------------------------------------------------------------
// Step rendering
// ---------------------------------------------------------------------------

type Status = 'pending' | 'running' | 'done' | 'failed';
interface StepState {
  status: Status;
  ms?: number;
  detail?: string;
  checks?: { id: LocalCheckId; status: 'passed' | 'failed'; detail: string; mocked: boolean }[];
}

function renderSteps(host: HTMLElement, states: Map<VerificationPhase, StepState>): void {
  host.replaceChildren();
  for (const phase of VERIFICATION_PHASES) {
    const s = states.get(phase) ?? { status: 'pending' as Status };
    const dot = el('span', { class: `dot ${s.status}` });
    const timing = el('span', { class: 'timing' }, s.ms !== undefined ? `${Math.round(s.ms)} ms` : '');
    const head = el(
      'div',
      { class: 'step-head' },
      dot,
      el('div', { class: 'step-titles' }, el('span', { class: 'step-title' }, PHASE_LABELS[phase]), el('span', { class: 'step-sub' }, s.detail ?? PHASE_SUBTITLES[phase])),
      timing,
    );
    const step = el('div', { class: `step ${s.status}` }, head);

    if (phase === 'verify-locally' && s.checks) {
      const list = el('div', { class: 'checks' });
      for (const c of s.checks) {
        list.append(
          el(
            'div',
            { class: `check ${c.status}` },
            el('span', { class: `mini ${c.status}` }),
            el('span', { class: 'check-label' }, CHECK_LABELS[c.id] ?? c.id),
            el('span', { class: 'check-detail' }, c.mocked ? 'mocked' : c.detail),
          ),
        );
      }
      step.append(list);
    }
    host.append(step);
  }
}

// ---------------------------------------------------------------------------
// Run the mocked verification flow
// ---------------------------------------------------------------------------

async function runFlow(
  config: typeof FIXTURE_CONFIG,
  toggles: FailureToggles,
  host: HTMLElement,
  summary: HTMLElement,
): Promise<void> {
  const states = new Map<VerificationPhase, StepState>();
  const startedAt = new Map<VerificationPhase, number>();
  const render = () => renderSteps(host, states);
  render();
  summary.textContent = 'Running…';
  summary.className = 'summary running';

  // ~450 ms per phase so the choreography is visible in the demo.
  const deps = createMockDependencies({ latencyMs: 450 });
  deps.ledgerClient.simulateRevoked = toggles.revoked;
  deps.wardenClient.simulateRejection = toggles.wardenReject;
  deps.channelBinder.simulateBindingFailure = toggles.bindingFail;
  if (toggles.failCheck) deps.localVerifier.failCheck = toggles.failCheck;

  const onPhase = (event: PhaseEvent) => {
    if (event.status === 'check') {
      // Per-check progress: append the row as each local check settles, so
      // the checklist animates instead of appearing as a batch.
      const local = states.get('verify-locally') ?? { status: 'running' as Status };
      local.checks = [...(local.checks ?? []), event.check];
      states.set('verify-locally', local);
    } else if (event.status === 'started') {
      startedAt.set(event.phase, now());
      states.set(event.phase, { status: 'running' });
    } else {
      const ms = now() - (startedAt.get(event.phase) ?? now());
      const prev = states.get(event.phase) ?? { status: 'pending' as Status };
      states.set(event.phase, {
        ...prev,
        status: event.status === 'completed' ? 'done' : 'failed',
        ms,
        detail: event.status === 'failed' ? event.error.message : ('detail' in event ? event.detail : undefined),
      });
    }
    render();
  };

  const verifier = new AttestationVerifier(deps, config);
  try {
    // The per-check breakdown streams in via 'check' events during phase 3.
    const session = await verifier.establishVerifiedSession(onPhase);
    await session.prove({ body: new TextEncoder().encode('{"demo":"proof-request"}') });
    summary.textContent = '✓ Session verified and /prove succeeded';
    summary.className = 'summary ok';
    await session.close();
  } catch (err) {
    const e = err as { phase?: VerificationPhase; message?: string };
    // If phase 3 failed, still surface the sub-check breakdown from the failed run.
    summary.textContent = `✗ Verification failed at "${e.phase ?? '?'}": ${e.message ?? String(err)}`;
    summary.className = 'summary fail';
  }
}

boot();
