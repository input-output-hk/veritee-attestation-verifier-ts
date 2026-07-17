# temenos-attestation-verifier-ts

TypeScript client library for the **Proof Server × Temenos attestation verification flow** used by the Lace wallet ([temenos-warden#47](https://github.com/input-output-hk/temenos-warden/issues/47)).

The proof server runs inside a Temenos TEE (Azure Confidential VM, AMD SEV-SNP + vTPM) in **raw SEV-SNP attestation mode**, so Lace's trust is rooted directly in AMD hardware certificates — not in the Warden and not in the cloud host.

> **Status: interface + mock stage.** The phase interfaces and orchestration are final enough to integrate against; every phase implementation is a mock returning coherent fixture data (each result is flagged `mocked: true`). The Lace team can wire the full flow — including every failure path — today, and the mocks get swapped for real implementations one at a time without changing the Lace-facing API.

## The flow

Six phases per session, run in order by `AttestationVerifier`:

| # | Phase | Interface | What the real implementation does |
|---|-------|-----------|------------------------------------|
| 1 | `obtain-evidence` | `EvidenceProvider` | `GET http://<vm>:8000/?nonce=<fresh nonce>` → `{ report, vcek, runtime_data }`; fetch Caddy-served `attestation.json` (`webserver_rootca`, `application_disk_roothash`) |
| 2 | `fetch-expected-values` | `LedgerClient` | Query the attestation contract (via indexer) for the registered measurement record; check the revocation map for the `dapp_id` |
| 3 | `verify-locally` | `LocalVerifier` | Nine hard-failure checks rooted in the shipped AMD ARK/ASK — see below |
| 4 | `warden-verify` | `WardenClient` | `POST /dapps/verify_attestation` (defense-in-depth; writes an on-chain record, hence per-session cadence) |
| 5 | `bind-channel` | `ChannelBinder` | Open TLS to the proof-server API hostname; presented cert must chain to the attested `webserver_rootca` (the CA hashed into PCR15); pin it for the session |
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
9. `pcr15-recompute` — `extend(extend(extend(0³², app_disk_roothash), 0³²), SHA256(webserver_rootca))` matches quoted PCR15, roothash cross-checked on-chain

**Re-verification cadence is per-session, not per-request**: `session.prove()` transparently re-runs phases 1–5 only when the pinned CA stops validating (VM rebooted → new ephemeral Caddy CA) or the session TTL elapses.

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
| PCR15 recomputation (`computeExpectedPcr15`, `extendPcr`) | **Real** (pure WebCrypto SHA-256) |
| Nonce generation | **Real** (`crypto.getRandomValues`) |
| attestation.json ↔ on-chain roothash cross-check | **Real** (inside the mock verifier) |
| Everything else (indexer, SNP chain, TPM quote, Warden, TLS pinning) | **Mocked** |

### Phase 1 — obtaining evidence (real)

```ts
import { RawSnpEvidenceProvider } from '@midnight-ntwrk/temenos-attestation-verifier';

const evidenceProvider = new RawSnpEvidenceProvider({
  host: 'attestation-endpoint.api.mydapp.midnight.io',
  // fetchImpl?: supply a transport for your runtime (see TLS note below)
});
```

From one `host` it derives the two live endpoints — `http://<host>:8000/?nonce=…` (the raw
SEV-SNP report `{ report, vcek, runtime_data }` plus the TPM quote `msg`/`sig`/`pcr`) and
`https://<host>/attestation.json` (`webserver_rootca` + `application_disk_roothash`). It decodes
them into `AttestationEvidence`, preserving `runtime_data` byte-exact (phase 3 checks
`report_data == SHA-256(runtime_data)`) and keeping `vcek` as a PEM string. It verifies nothing —
that is phase 3. Both `reportUrl` and `attestationJsonUrl` can be overridden if the real
deployment splits hosts/ports.

**TLS note:** `attestation.json` is served by Caddy under a **self-signed per-boot CA** — trust in
it is established cryptographically via PCR15 (phase 3), not by the transport. So phase 1 fetches
it with certificate verification disabled **by default only for the derived Caddy endpoint**: if
you override `attestationJsonUrl`, verification stays on unless you pass `insecureTls: true`
explicitly, so pointing at a public host can't silently drop TLS. The skip is honored via an
`undici` dispatcher **when undici is importable**; in runtimes where it isn't (many
browser/renderer contexts), supply a `fetchImpl` that skips verification for this host. Drop-in
recipe used by the live smoke test in `test/`: a `fetch` shelling to `curl -k`. Call
`provider.close()` when discarding a provider to release the undici connection pool.

## Roadmap to real implementations (per phase)

- **Phase 1** — ✅ done (`RawSnpEvidenceProvider`, issue #1).
- **Phase 2** — indexer query against the attestation contract; decode the packed PCR record `[0,1,2,3,4,12,13,15]`.
- **Phase 3** — the bulk of the work (Option B of the design doc):
  - WebCrypto (`crypto.subtle`) for all signatures — ECDSA P-384 for the SNP/VCEK chain, `RSASSA-PKCS1-v1_5` for the AK quote signature; no custom crypto;
  - manual `TPMS_ATTEST` parser with `DataView` against TPM 2.0 Library Spec Part 2 (no generic binary-blob libraries);
  - [`pkijs`](https://github.com/PeculiarVentures/PKI.js) for X.509/ASN.1 (VCEK chain validation against the shipped ARK/ASK);
  - fixed-offset parsing of the 1184-byte SNP report;
  - unit tests against static vectors captured from a live raw-mode VM (and CRL handling for AMD KDS revocation).
- **Phase 4** — HTTPS POST to the Warden with the shipped pinned certificate.
- **Phase 5** — needs a transport hook: browser/Electron `fetch` cannot pin a custom root CA, so in Lace this lands in the Electron main process (Node `https.Agent` with `ca: attestedRootCa`) exposed over IPC. This is the main integration decision to settle with the Lace team.

Trust anchors (AMD ARK/ASK roots, attestation contract address + indexer, pinned Warden TLS cert) are **shipped in Lace** via `VerifierConfig`, never fetched from the VM at runtime.

## Development

```sh
npm install
npm test          # vitest — the tests double as integration examples
npm run build     # tsc → dist/
```

Layout: `src/types.ts` (domain types), `src/phases/*` (one interface per phase, with implementation notes), `src/verifier.ts` (orchestrator + session), `src/pcr15.ts` (real PCR15 math), `src/mocks/*` (mock implementations + fixtures).
