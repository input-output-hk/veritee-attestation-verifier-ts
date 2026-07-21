# temenos-attestation-verifier-ts

TypeScript client library for the **Proof Server × Temenos attestation verification flow** used by the Lace wallet ([temenos-warden#47](https://github.com/input-output-hk/temenos-warden/issues/47)).

The proof server runs inside a Temenos TEE (Azure Confidential VM, AMD SEV-SNP + vTPM) in **raw SEV-SNP attestation mode**, so Lace's trust is rooted directly in AMD hardware certificates — not in the Warden and not in the cloud host.

> **Status: interface + mock stage.** The phase interfaces and orchestration are final enough to integrate against; every phase implementation is a mock returning coherent fixture data (each result is flagged `mocked: true`). The Lace team can wire the full flow — including every failure path — today, and the mocks get swapped for real implementations one at a time without changing the Lace-facing API.

## The flow

Six phases per session, run in order by `AttestationVerifier`:

| # | Phase | Interface | What the real implementation does |
|---|-------|-----------|------------------------------------|
| 1 | `obtain-evidence` | `EvidenceProvider` | `GET https://<attestation-host>/tee_attestation?nonce=<fresh nonce>` → `{ report, vcek, runtime_data }` (+ quote); fetch `attestation.json` (`webserver_tls` SPKI pins, `application_disk_roothash`) |
| 2 | `fetch-expected-values` | `LedgerClient` | Query the attestation contract (via the indexer) and resolve the **latest non-revoked** registration grouped under the baked `applicationId` |
| 3 | `verify-locally` | `LocalVerifier` | Nine hard-failure checks rooted in the shipped AMD ARK/ASK — see below |
| 4 | `warden-verify` | `WardenClient` | `POST /dapps/verify_attestation` (defense-in-depth; writes an on-chain record, hence per-session cadence) |
| 5 | `bind-channel` | `ChannelBinder` | Open TLS to the proof-server API hostname; the presented cert's SPKI must match the attested pin (sealed in PCR15); pin it for the session |
| 6 | `prove` | `BoundChannel.prove()` | `POST /prove` (never `/prove-tx`) over the pinned connection |

Phase 3 checks (`LocalCheckId`), in order:

1. `snp-signature-chain` — SNP report signature → VCEK → shipped AMD ARK/ASK (VCEK trusted only as a leaf)
2. `report-data-binding` — `report_data[0..32]` == SHA-256 of the raw `runtime_data` bytes
3. `nonce-freshness` — `user-data` in runtime data == SHA-256 of the canonical `{ nonce, payload }` encoding; **missing user-data is a hard failure** (the server allows nonce-less requests for dev; the client must enforce)
4. `ak-extraction` — AK public key taken *exclusively* from `runtime_data["keys"]` (kid `HCLAkPub`)
5. `report-fields-vs-record` — launch measurement, imageId, microcode/SNP-fw SVNs, debug bits vs the on-chain record
6. `tpm-quote-signature` — quote signature verifies against the AK
7. `tpm-quote-pcr-digest` — quote's PCR digest covers the returned PCR bank
8. `pcrs-0-4-vs-record` — PCR 0–4 equal the on-chain record
9. `pcr15-recompute` — `extend(extend(extend(0³², app_disk_roothash), 0³²), SHA256(boundValue))` matches quoted PCR15, roothash cross-checked on-chain. Since the server redeploy the bound value is the `webserver_tls` SPKI pin (was a root-CA PEM); the exact input is being reconciled in issue #3.

**Re-verification cadence is per-session, not per-request**: `session.prove()` transparently re-runs phases 1–5 only when the pinned SPKI stops matching (cert rotation, e.g. VM reboot / renewal) or the session TTL elapses.

## Usage from Lace

```ts
import { AttestationVerifier, type VerifierConfig } from '@midnight-ntwrk/temenos-attestation-verifier';
import { createMockDependencies, FIXTURE_CONFIG } from '@midnight-ntwrk/temenos-attestation-verifier/mocks';

// Until real implementations land, wire the mocks (FIXTURE_CONFIG works as-is):
const deps = createMockDependencies();
const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);

// Phase events drive the verification UI ("verifying enclave… 3/5").
const session = await verifier.establishVerifiedSession((event) => {
  console.log(event.phase, event.status);
});

// session.report holds the full per-check breakdown for a details panel.
for (const check of session.report.localVerification.checks) {
  console.log(check.id, check.status, check.mocked ? '(mocked)' : '');
}

// Phase 6 — repeatable within the session; re-verifies itself when needed.
const response = await session.prove({ body: provingPayload });
```

Failure handling is typed per phase — `DappRevokedError`, `LocalCheckFailedError` (carries the `checkId`), `WardenRejectedError`, `ChannelBindingError`, all extending `AttestationVerificationError` with a `.phase`.

Every failure path can be exercised today via the mocks:

```ts
deps.ledgerClient.simulateRevoked = true;          // phase 2 failure
deps.localVerifier.failCheck = 'nonce-freshness';  // any phase-3 check
deps.wardenClient.simulateRejection = true;        // phase 4 failure
deps.channelBinder.simulateBindingFailure = true;  // phase 5 (MITM)
deps.channelBinder.channels[0].simulateReboot();   // mid-session CA rotation
```

## What is real vs mocked

| Component | Status |
|-----------|--------|
| Types, phase interfaces, errors, orchestration & session lifecycle | **Real** — stable to integrate against |
| **Phase 1 — `RawSnpEvidenceProvider`** (fetch + parse VM evidence) | **Real** (issue #1) |
| **Phase 2 — `RealLedgerClient`** (resolve on-chain registration) | **Real** (issue #2) |
| **Phase 3 — `RealLocalVerifier`** all 9 checks (SNP report + VCEK chain, bindings, report fields, TPM quote, PCRs) | **Real** (issue #3) |
| **Phase 4 — `RealWardenClient`** (`verify_attestation`, defense-in-depth) | **Real** (issue #4) |
| PCR15 recomputation (`computeExpectedPcr15`, `extendPcr`) | **Real** (pure WebCrypto SHA-256) |
| Nonce generation | **Real** (`crypto.getRandomValues`) |
| attestation.json ↔ on-chain roothash cross-check | **Real** (inside the mock verifier) |
| Channel binding (SPKI pin) + prove | **Mocked** |

### Phase 1 — obtaining evidence (real)

```ts
import { RawSnpEvidenceProvider } from '@midnight-ntwrk/temenos-attestation-verifier';

const evidenceProvider = new RawSnpEvidenceProvider({
  host: 'attestation.proofserver.wastedp.io',
  // fetchImpl?: supply a transport for your runtime (optional; see TLS note below)
});

// Or build it from the shared VerifierConfig so the host is single-sourced:
const fromConfig = RawSnpEvidenceProvider.fromConfig(config /* { attestationHost, … } */);
```

From one attestation `host` it derives the two HTTPS endpoints — `https://<host>/tee_attestation?nonce=…`
(the raw SEV-SNP report `{ report, vcek, runtime_data }` plus the TPM quote `msg`/`sig`/`pcr`) and
`https://<host>/attestation.json` (`webserver_tls` SPKI pins + `application_disk_roothash`). It
decodes them into `AttestationEvidence`, preserving `runtime_data` byte-exact (phase 3 checks
`report_data == SHA-256(runtime_data)`) and keeping `vcek` as a PEM string. It verifies nothing —
that is phase 3. Both `reportUrl` and `attestationJsonUrl` can be overridden if the real
deployment splits hosts/ports.

**TLS note:** the attestation and API hosts now present **publicly-valid (Let's Encrypt)
certificates**, so a normal browser/Node `fetch` verifies them and no custom transport is needed —
this is what unblocked verifying directly from the browser. The attestation→connection binding is
carried by the `webserver_tls` SPKI pin (sealed into PCR15, checked in phase 5), not by the
transport CA. `insecureTls` therefore defaults to **`false`**; set it to `true` only for a dev
deployment still serving a self-signed cert (honored via an `undici` dispatcher under Node, ignored
elsewhere). If you do use `insecureTls`, call `provider.close()` when discarding a provider to
release the undici connection pool.

### Phase 2 — expected values from the ledger (real)

```ts
import { RealLedgerClient } from '@midnight-ntwrk/temenos-attestation-verifier';

const ledgerClient = RealLedgerClient.fromConfig(config /* { indexerUrl, attestationContractAddress } */);
const { record, revocation } = await ledgerClient.fetchExpectedValues(config.applicationId);
```

Registrations are grouped on-chain by **`applicationId`** (`SHA256(temenos_app_key)`, baked into
Lace — never discovered from the Warden). The client reads the contract state from the indexer over
plain GraphQL, decodes it with `@midnight-ntwrk/compact-runtime` + the vendored Compact bindings
(`src/vendor/attestation/`, matching the deployed `feat/tls_mode` contract), then returns the
**latest non-revoked** registration by `issued_at`. It throws `NotRegisteredError` if the
application has no registration, and reports `revoked: true` (→ `DappRevokedError`) if every
registration under it is revoked. The `attestation` blob is parsed into the expected policy
(`launchMeasurement`, `imageId`, `microcode-svn`, `snpfw-svn`); `extra_pcrs` yields PCRs
**[0,1,2,3,4,12,13]** (PCR15 is dynamic — recomputed in phase 3). Decoding uses WASM
(`compact-runtime`), so in Lace it belongs in the Electron main process, same as the other
transport-bound phases.

## Roadmap to real implementations (per phase)

- **Phase 1** — ✅ done (`RawSnpEvidenceProvider`, issue #1).
- **Phase 2** — ✅ done (`RealLedgerClient`, issue #2).
- **Phase 3** — Option B of the design doc, staged:
  - **3a (done, `RealLocalVerifier` checks 1–5)** — fixed-offset `DataView` parser for the 1184-byte SNP report; ECDSA-P384/SHA-384 report-signature verify via WebCrypto; VCEK chain via [`pkijs`](https://github.com/PeculiarVentures/PKI.js) whose **trust anchor is always a shipped `amdRootCertificates` cert** (the pinned ARK suffices; the response ASK/ARK are used only as path-building intermediates, never as anchors) + VCEK↔report (HWID/TCB) binding; report_data↔runtime_data binding; canonical nonce freshness; HCLAkPub extraction; report-fields-vs-record (handles both `bare-policy` and `raw-sev-snp` on-chain blobs).
  - **3b (done, checks 6–9)** — big-endian `TPMS_ATTEST`/`TPMT_SIGNATURE` parsers (TPM 2.0 spec Part 2); RSASSA-PKCS1-v1_5 quote-signature verify against the HCLAkPub (WebCrypto); pcr-digest coverage (the returned PCR bank must hash to the quote's `pcrDigest`); PCR 0–4 vs record; PCR15 recompute (`computeExpectedPcr15` with the canonical `webserver_tls` bound value). All confirmed end-to-end against live evidence.
  - Follow-up: AMD KDS CRL / revocation checking (deferred).
- **Phase 4** — ✅ done (`RealWardenClient`, issue #4): reconstructs the `tee_attestation` from the parsed evidence and POSTs `/dapps/verify_attestation`, mapping 202/verified→verdict and non-2xx→not-verified. Pinning the Warden TLS cert is the caller's transport concern (injectable `fetchImpl`), shared with phase 5.
- **Phase 5** — SPKI-pin the API connection: the servers present publicly-valid certs (so the TLS handshake succeeds in a plain browser fetch), and binding is confirming the peer cert's SPKI SHA-256 equals the attested pin from `webserver_tls`. Reading the peer cert's public key from a renderer is the open integration question (Electron main process, or a platform TLS hook) — to settle with the Lace team (issue #5).

Trust anchors (AMD ARK/ASK roots, attestation contract address + indexer, pinned Warden TLS cert) are **shipped in Lace** via `VerifierConfig`, never fetched from the VM at runtime.

## Development

```sh
npm install
npm test          # vitest — the tests double as integration examples
npm run build     # tsc → dist/
npm run demo      # build the self-contained Lace simulator → demo/index.html
```

Layout: `src/types.ts` (domain types), `src/phases/*` (one interface per phase, with implementation notes), `src/verifier.ts` (orchestrator + session), `src/pcr15.ts` (real PCR15 math), `src/mocks/*` (mock implementations + fixtures).

## Demo — Lace UI simulator

`npm run demo` bundles the browser-safe **mocked** pipeline into a single self-contained
`demo/index.html` (all JS inlined; no server, no network — open it directly). It mirrors how the
flow would look from the Lace wallet: a config pane and a **Prove** button on the left, and the six
phases executing on the right with per-phase timing, the nine local checks expanded under
`verify-locally`, and toggles to inject failures (revoked registration, a failing check, Warden
rejection, channel-binding failure). It only reaches the mock path, so none of the Node/WASM
dependencies (pkijs, compact-runtime, undici) are pulled in.

## Live demo — browser extension (phases 1–4)

`npm run extension` builds a Chrome MV3 extension into `extension/dist/` that runs phases 1–4
**live against the preprod deployment**, using the real providers — the runtime Lace itself uses:

- **Phase 1** — `RawSnpEvidenceProvider` fetches `/tee_attestation` + `attestation.json` from
  `attestation.proofserver.wastedp.io`. This works because an extension's `host_permissions` remove
  the CORS wall a plain web page hits (the proof server sends no CORS header).
- **Phase 2** — `RealLedgerClient` queries the preprod indexer and decodes the contract state with
  the real `compact-runtime` **WASM** (bundled via Vite + `vite-plugin-wasm`).
- **Phase 3** — `RealLocalVerifier` runs all nine AMD-rooted checks with WebCrypto + pkijs, against
  the shipped Milan ARK/ASK anchors and the resolved on-chain registration.
- **Phase 4** — `RealWardenClient` POSTs `/dapps/verify_attestation` to the Warden (defense-in-depth).
  This **writes an on-chain verification record on success**, so it hits the ledger each run.

Config is prefilled with the real values (application id `a80f497e…`, contract `027929cc…`, preprod
indexer, Warden). Load it via `chrome://extensions` → enable Developer mode → **Load unpacked** →
`extension/dist`, then click the toolbar icon. Phases 5–6 (channel binding, prove) are out of scope
for this demo. `extension/dist` is a build artifact (gitignored); the source lives in `extension/`.
