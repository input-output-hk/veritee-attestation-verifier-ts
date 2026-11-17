# veritee-attestation-verifier-ts

> **Disclaimer:** This software is experimental and has not been audited. It is
> provided "AS IS", without warranties or conditions of any kind, express or
> implied, and is not intended for production use. See sections 7 and 8 of the
> [license](LICENSE).

TypeScript client library for the **Proof Server × Veritee attestation verification flow** used by the Lace wallet.

The proof server runs inside a Veritee TEE (Azure Confidential VM, AMD SEV-SNP + vTPM) in **raw SEV-SNP attestation mode**, so Lace's trust is rooted directly in AMD hardware certificates — not in the Warden and not in the cloud host.

> **Status: all six phases real and live-validated.** Every phase has a real implementation, verified end-to-end against the preprod deployment — including a genuine ZK proof generated through the AKX attested channel. Phases 5–6 ship in two interchangeable flavors (TLS SPKI pinning and the AKX attested key exchange, see below). The mocks remain available for UI integration and failure-path testing (each mock result is flagged `mocked: true`).

## The flow

Six phases per session, run in order by `AttestationVerifier`:

| # | Phase | Interface | What the real implementation does |
|---|-------|-----------|------------------------------------|
| 1 | `obtain-evidence` | `EvidenceProvider` | Classic (`RawSnpEvidenceProvider`): `GET https://<attestation-host>/tee_attestation?nonce=<fresh nonce>` → `{ report, vcek, runtime_data }` (+ quote). AKX (`AkxEvidenceProvider`): `GET <akx-server>/enclave-key` → the epoch-cached attestation binding the enclave's epoch Ed25519 key. Both also fetch `attestation.json` (`webserver_tls` SPKI pins, `application_disk_roothash`) |
| 2 | `fetch-expected-values` | `LedgerClient` | Query the attestation contract (via the indexer) and resolve the **latest non-revoked** registration grouped under the baked `applicationId` |
| 3 | `verify-locally` | `LocalVerifier` | Nine hard-failure checks rooted in the shipped AMD ARK (`AMD_ROOT_CERTIFICATES`) — see below |
| 4 | `warden-verify` | `WardenClient` | `POST /dapps/verify_attestation` (defense-in-depth; every decision is recorded off-chain and anchored on-chain per batch, hence per-session cadence). AKX evidence is forwarded with its epoch-binding nonce and payload; the caller-pinned application ID accompanies the registration ID |
| 5 | `bind-channel` | `ChannelBinder` | SPKI (`NodeTlsChannelBinder`, Node/Electron-main): open TLS to the proof-server API host; the presented cert's SPKI must match the PCR15-attested pin. AKX (`AkxChannelBinder`, plain `fetch` — browser-capable): session handshake signed by the attested epoch key → HPKE → directional AEAD record keys |
| 6 | `prove` | `BoundChannel.prove()` | SPKI: `POST /prove` (never `/prove-tx`) over the pinned connection. AKX: a version-1 HTTP envelope travels as an AEAD record through `POST /proxy`; the enclave forwards `POST /prove` and encrypts an envelope with the upstream status, headers, and body |

Phase 3 checks (`LocalCheckId`), in order:

1. `snp-signature-chain` — SNP report signature → VCEK → shipped AMD ARK (VCEK trusted only as a leaf; the bundle's ASK is path-building material)
2. `report-data-binding` — `report_data[0..32]` == SHA-256 of the raw `runtime_data` bytes
3. `nonce-freshness` — `user-data` in runtime data == SHA-256 of the canonical `{ nonce, payload }` encoding; **missing user-data is a hard failure** (the server allows nonce-less requests for dev; the client must enforce). In the AKX flow this check becomes `epoch-key-binding`: user-data commits to `report_data_for(epoch, pk_e)` instead of a client nonce, and per-session freshness moves to the signed `nonce_c` in phase 5's handshake
4. `ak-extraction` — AK public key taken *exclusively* from `runtime_data["keys"]` (kid `HCLAkPub`)
5. `report-fields-vs-record` — launch measurement, imageId, microcode/SNP-fw SVNs, debug bits vs the on-chain record
6. `tpm-quote-signature` — quote signature verifies against the AK
7. `tpm-quote-pcr-digest` — quote's PCR digest covers the returned PCR bank
8. `pcrs-0-4-vs-record` — PCR 0–4 equal the on-chain record
9. `pcr15-recompute` — `extend(extend(extend(0³², app_disk_roothash), 0³²), SHA256(boundValue))` matches quoted PCR15, roothash cross-checked on-chain. The bound value is the canonical (sorted-key, compact) `webserver_tls` JSON; attestation documents carrying `version: "1"` hash it with the `temenos-tls-spki-v1\0` domain-separation prefix, legacy documents hash it bare — both confirmed against live deployments.

**Re-verification cadence is per-session, not per-request**: `session.prove()` transparently re-runs phases 1–5 only when the channel stops being usable (SPKI: the pinned cert rotated, e.g. VM reboot / renewal; AKX: the session was dropped or desynchronised) or the session TTL elapses.

## The AKX attested channel (veritee-vm#16)

The AKX flavor of phases 1/5/6 implements the client side of the **two-tier attested key
exchange** from [veritee-vm#16](https://github.com/input-output-hk/veritee-vm/pull/16): the enclave
attests a medium-lived **epoch Ed25519 key** once (`report_data = H("temenos-akx-v1" ‖ "epoch" ‖
epoch ‖ pk_e)`, checked by the `epoch-key-binding` local check), then authenticates each session by
signing a transcript over the client's fresh `sid`/`nonce_c`. HPKE (RFC 9180,
`DHKEM(X25519, HKDF-SHA256)` / `HKDF-SHA256` / `AES-256-GCM`) derives directional record keys, and
`prove()` tunnels requests as AEAD records through `POST /proxy` — end-to-end encrypted to the
enclave, so no TLS pinning is needed and the whole thing runs on plain `fetch` (which is what makes
phases 5–6 possible in a browser, where the peer certificate is unreachable).

AKX proving requires the version-1 HTTP envelope protocol from
[veritee-vm#53](https://github.com/input-output-hk/veritee-vm/pull/53), now used
by both preprod and mainnet. `channel.prove({ body, headers })` encrypts
`{ version: 1, request: { method: "POST", path: "/prove", query: [], headers,
body: "<base64>" } }`. Only Content-Type is forwarded (case-insensitive,
default `application/octet-stream`); other request headers are omitted to
match the proxy allowlist. The authenticated response envelope is decoded
into `ProveResponse` with the actual upstream status, supported headers, and
binary body. Upstream HTTP errors leave the session usable; transport,
authentication, and envelope errors invalidate it. Legacy raw-byte proxy
deployments must be upgraded before using this client.

The crypto core lives in `src/akx/` (WebCrypto only: Node ≥ 20 and Chromium). Byte-compatibility
with the server is pinned three ways: vectors captured from the Rust `akx` crate
(`test/akx.test.ts`), an interop suite driving the production `AkxChannelBinder` against the
crate's `enclave_stub` (`AKX_ENCLAVE_STUB=<path> npm test`), and a live smoke suite
(`AKX_LIVE_URL=https://<host>/tee_attestation npm test`) that verifies a deployment's epoch binding and
generates a real ZK proof through the tunnel.

Which flavor runs is decided per session by the orchestrator from the evidence
(`ChannelBindingMaterial`: `spki-pin` | `akx-epoch-key`) — wire an `AkxEvidenceProvider` +
`AkxChannelBinder` for AKX, or `RawSnpEvidenceProvider` + `NodeTlsChannelBinder` for SPKI pinning.

## Usage from Lace

```ts
import { AttestationVerifier, type VerifierConfig } from '@input-output-hk/veritee-attestation-verifier';
import { createMockDependencies, FIXTURE_CONFIG } from '@input-output-hk/veritee-attestation-verifier/mocks';

// Until real implementations land, wire the mocks (FIXTURE_CONFIG works as-is):
const deps = createMockDependencies();
const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);

// Phase events drive the verification UI ("verifying enclave… 3/5").
// Phase 3 additionally streams one 'check' event per local check as it
// settles (in LOCAL_CHECK_IDS / AKX_LOCAL_CHECK_IDS order), so a nine-row
// checklist can animate individually; on a failing run the failing check's
// event arrives before LocalCheckFailedError is thrown. The batch in
// session.report.localVerification is unchanged.
const session = await verifier.establishVerifiedSession((event) => {
  if (event.status === 'check') {
    console.log('  check:', event.check.id, event.check.status);
    return;
  }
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

## Local attestation session

`LocalAttestationVerifier` runs phase 1 (fresh evidence), phase 3 (the same local checks, against a pin shipped by the caller), phase 5 (bind the channel), and then `prove()`. It has no ledger client and no Warden client. A report from this session has no Warden verdict.

```ts
import {
  LocalAttestationVerifier,
  type LocalMeasurementPin,
} from '@input-output-hk/veritee-attestation-verifier';
import { createMockDependencies, FIXTURE_CONFIG, FIXTURE_LOCAL_PIN } from '@input-output-hk/veritee-attestation-verifier/mocks';

const deps = createMockDependencies();
const verifier = new LocalAttestationVerifier(
  {
    evidenceProvider: deps.evidenceProvider,
    localVerifier: deps.localVerifier,
    channelBinder: deps.channelBinder,
  },
  {
    proofServerApiUrl: FIXTURE_CONFIG.proofServerApiUrl,
    amdRootCertificates: FIXTURE_CONFIG.amdRootCertificates,
  },
);

const session = await verifier.establishLocalSession(FIXTURE_LOCAL_PIN satisfies LocalMeasurementPin);
const response = await session.prove({ body: provingPayload });
```

The pin is the expected launch measurement, image id, SVNs, PCR 0–4, and the application-disk root hash. It must not be taken from the attestation endpoint being checked. A failed local check throws `LocalCheckFailedError` before the channel is bound.

## Component status

Everything is real; the mocks exist alongside for UI integration and failure injection.

| Component | Status |
|-----------|--------|
| Types, phase interfaces, errors, orchestration & session lifecycle | **Real** — stable to integrate against |
| **Phase 1 — `RawSnpEvidenceProvider`** (`/tee_attestation` + attestation.json) | **Real** (issue #1) |
| **Phase 1 — `AkxEvidenceProvider`** (`/enclave-key` + attestation.json) | **Real** (veritee-vm#16) |
| **Phase 2 — `RealLedgerClient`** (resolve on-chain registration) | **Real** (issue #2) |
| **Phase 3 — `RealLocalVerifier`** all 9 checks, incl. the `epoch-key-binding` AKX variant | **Real** (issue #3) |
| **Phase 4 — `RealWardenClient`** (`verify_attestation`; verbatim bundle for AKX evidence) | **Real** (issue #4) |
| **Phases 5–6 — `NodeTlsChannelBinder`** (SPKI pin + `/prove`; Node/Electron main) | **Real** (issue #5) |
| **Phases 5–6 — `AkxChannelBinder`** + `src/akx/` crypto core (handshake + AEAD `/proxy` tunnel) | **Real** — Rust-interop and live-validated |
| PCR15 recomputation (`computeExpectedPcr15`, incl. domain-separated documents) | **Real** (pure WebCrypto SHA-256) |
| Nonce generation | **Real** (`crypto.getRandomValues`) |

### Phase 1 — obtaining evidence (real)

```ts
import { RawSnpEvidenceProvider } from '@input-output-hk/veritee-attestation-verifier';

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
import { RealLedgerClient } from '@input-output-hk/veritee-attestation-verifier';

const ledgerClient = RealLedgerClient.fromConfig(config /* { indexerUrl, pointerContractAddress } */);
const { record, revocation, ledger } = await ledgerClient.fetchExpectedValues(config.applicationId);
// ledger?.ledgerAddress — the attestation contract the pointer named for this run
```

Lace bakes exactly one on-chain constant: the **pointer contract** address (`sc-pointer`). The
client first reads the pointer's `current` cell to learn the attestation **ledger** contract
address, then reads that ledger — two `contractAction(address) { state }` indexer queries. This is
fail-closed: an unreadable or undecodable pointer, or one naming no address, fails phase 2; there
is no fallback to a cached or baked ledger address. A ledger redeploy (key rotation, circuit
change) therefore needs a pointer update, not a Lace release.

The reader requires ledger 9 serialized state and OS registry schema 1. Older
serialized formats, the previous registration-contract layout, and unknown schemas
are rejected; there is no compatibility fallback. The pointer must name the intended
OS-registry contract. Updating its address does not update the SDK's generated bindings.

Registrations are grouped on-chain by **`applicationId`** (`SHA256(temenos_app_key)`, baked into
Lace — never discovered from the Warden). The client reads the contract state from the indexer over
plain GraphQL, decodes it with `@midnight-ntwrk/compact-runtime` + the vendored Compact bindings
(`src/vendor/attestation/` and `src/vendor/pointer/`, compiled with Compact 0.36.0 /
compact-runtime 0.21.0 for the staging OS-registry contract), then returns the **latest non-revoked** registration by
`issued_at`. It throws `NotRegisteredError` if the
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
- **Phase 4** — `RealWardenClient.fromConfig(config)` sends the registration ID and the caller-pinned `config.applicationId` as `expected_application_id`. Classic evidence carries the client nonce. AKX evidence is forwarded verbatim with `nonce: "temenos-akx-v1-epoch"` and `payload: base64(report_data_for(epoch, epochPublic))`, matching the CLI. Warden verifies the epoch binding as well as its registered measurements and OS policy; session freshness comes from the signed phase-5 challenge. The response exposes `callId` and `recordingJobId`. The Warden signs nothing. Warden TLS pinning remains the caller's transport concern (`fetchImpl`).
- **Phases 5–6** — ✅ done twice: `NodeTlsChannelBinder` (SPKI pin; needs the peer certificate, so Node/Electron main) and `AkxChannelBinder` (AKX attested channel; plain `fetch`, browser-capable). The orchestrator selects per session via `ChannelBindingMaterial` resolved from the evidence.
- Open follow-ups: expose a general channel request API for multi-endpoint flows (`/check`, health GETs) using the VM's HTTP envelope protocol; AMD KDS CRL / revocation checking (deferred); the canonical public route for the AKX endpoints (today Caddy's `/tee_attestation*` prefix-strip) is a VM/Lace owner decision.

Trust anchors (AMD ARKs, pointer contract address + indexer, pinned Warden TLS cert) are **shipped in Lace** via `VerifierConfig`, never fetched from the VM at runtime. The AMD anchors come from this package: `AMD_ROOT_CERTIFICATES` (ARK-Milan + ARK-Genoa, fetched from AMD KDS, fingerprint-pinned and self-signature-tested — see [`TRUST_ANCHORS.md`](TRUST_ANCHORS.md)); pass it as `amdRootCertificates` rather than copying PEMs into the wallet.

**HTTPS only.** Every URL the library is given (`akxServerUrl`, `wardenUrl`, `indexerUrl`, and the derived `attestation.json` / `enclave-key` endpoints) must be `https:`; constructors reject `http:` up front (`requireHttpsUrl`). The Veritee VM exposes its attestation server only through Caddy on 443 — plaintext `:8000` is firewalled — so on veritee-vm `main` the AKX base URL is the `/tee_attestation` route, e.g. `https://attestation.<domain>/tee_attestation`. The only exception is the test-only `allowInsecureHttp` constructor option (for the local Rust `enclave_stub`), which `fromConfig` can never set.

## Development

```sh
npm install
npm test          # vitest — the tests double as integration examples
npm run check:deps  # every bare import under src/ must be a declared dependency (release gate)
npm run build     # tsc → dist/
npm run demo      # build the self-contained Lace simulator → demo/index.html
```

Layout: `src/types.ts` (domain types), `src/phases/*` (one interface per phase, with implementation notes), `src/akx/*` (AKX client crypto: transcript, epoch key, HPKE sender, record layer), `src/verifier.ts` (orchestrator + session), `src/pcr15.ts` (real PCR15 math), `src/mocks/*` (mock implementations + fixtures).

### Installing (GitHub Packages)

Published as `@input-output-hk/veritee-attestation-verifier` to GitHub Packages by the tag-driven
`release` workflow. GitHub Packages requires authentication to install npm packages even when they
are public, so map the scope to that registry and authenticate with a GitHub token that has
`read:packages` (in CI, `GITHUB_TOKEN`; locally, a fine-grained PAT):

```ini
# .npmrc (dependencies keep resolving from npmjs; only this scope is redirected)
@input-output-hk:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

```sh
npm install @input-output-hk/veritee-attestation-verifier@^0.6.0
```

**Swapping Lace off the tarball** (`third-party/midnight-ntwrk-temenos-attestation-verifier-0.1.0.tgz`,
a `file:` dependency): add the two `.npmrc` lines above, replace the `file:` entry with the version
range, delete `third-party/`, change imports from `@midnight-ntwrk/…` to `@input-output-hk/…`, and
apply the 0.2.0 breaking changes in [`CHANGELOG.md`](CHANGELOG.md) (`pointerContractAddress`,
`recordingJobId`, HTTPS-only URLs, `AMD_ROOT_CERTIFICATES`).

**Releasing:** bump `version` in `package.json`, update `CHANGELOG.md`, commit, then
`git tag vX.Y.Z && git push origin vX.Y.Z`. The workflow refuses a tag that does not match the
version, runs typecheck + `check:deps` + tests, packs, publishes, signs a build-provenance
attestation for the tarball (`gh attestation verify <tgz> --owner input-output-hk`), and attaches
tarball + `SHA256SUMS` to a GitHub Release. `prepack` rebuilds `dist/` from scratch, so
`npm pack` from a clean clone reproduces the published contents.

## Demo — Lace UI simulator

`npm run demo` bundles the browser-safe **mocked** pipeline into a single self-contained
`demo/index.html` (all JS inlined; no server, no network — open it directly). It mirrors how the
flow would look from the Lace wallet: a config pane and a **Prove** button on the left, and the six
phases executing on the right with per-phase timing, the nine local checks expanded under
`verify-locally`, and toggles to inject failures (revoked registration, a failing check, Warden
rejection, channel-binding failure). It only reaches the mock path, so none of the Node/WASM
dependencies (pkijs, compact-runtime, undici) are pulled in.

## Live demo — browser extension (phases 1–6)

`npm run extension` builds a Chrome MV3 extension into `extension/dist/` that runs **all six
phases live against the preprod deployment** via the AKX attested channel, using the real
providers — the runtime Lace itself uses:

- **Phase 1** — `AkxEvidenceProvider` fetches the epoch attestation from `/enclave-key` (the AKX
  server on `:8000`) plus `attestation.json`. This works because an extension's `host_permissions`
  remove the CORS wall a plain web page hits (the proof server sends no CORS header).
- **Phase 2** — `RealLedgerClient` queries the preprod indexer and decodes the contract state with
  the real `compact-runtime` **WASM** (bundled via Vite + `vite-plugin-wasm`).
- **Phase 3** — `RealLocalVerifier` runs all nine AMD-rooted checks (with `epoch-key-binding`) with
  WebCrypto + pkijs, against the package's `AMD_ROOT_CERTIFICATES` and the on-chain registration.
- **Phase 4** — `RealWardenClient` POSTs `/dapps/verify_attestation` (defense-in-depth). Shown
  **best-effort/non-blocking** here: trust is rooted in phase 3; for AKX evidence the Warden checks
  measurements and epoch-key binding. Every decision is recorded off-chain and anchored on-chain per batch.
- **Phase 5** — `AkxChannelBinder` runs the live AKX handshake: the attested epoch key signs a
  transcript over our fresh `nonce_c`, HPKE derives the AES-256-GCM record keys.
- **Phase 6** — a **real zswap proving request** (a replayable single-output circuit call embedded
  as `extension/src/prove-payload.ts`) is sealed, tunneled through `POST /proxy`, proven by the
  proof server, and the genuine ~4.9 kB ZK proof comes back sealed on the return key.

Config is prefilled with the real values (application id `afe48970…`, pointer `a58974f1…`, preprod
indexer, Warden, AKX server). Load it via `chrome://extensions` → enable Developer mode →
**Load unpacked** → **`extension/dist`** (the build output — loading `extension/` itself fails with
a MIME error, since its index.html references TypeScript), then click the toolbar icon.
`extension/dist` is a build artifact (gitignored); the source lives in `extension/`.

One demo-only relaxation: phases 5–6 proceed when the *enclave-trust* subset of the local checks
passes even if the on-chain comparisons fail (e.g. a redeployed VM awaiting re-registration) — the
relaxation is labeled in the phase detail, and the library's orchestrator hard-fails on any check.
