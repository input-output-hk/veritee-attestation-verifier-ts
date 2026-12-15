# Changelog

## 0.8.0 — 2026-12-15

### Changed

- **The local pin requires PCR 12** (#41). `LocalMeasurementPin.pcrs` gains a
  required `12`, and the local check compares it to the quoted value along
  with PCR 0–4. A missing or different PCR 12 fails `pcrs-0-4-vs-record`
  before the channel is bound, on both the Node TLS and AKX paths. The
  approved Azure profile expects `PCR12_CLEAN_BOOT`, 32 zero bytes: a boot
  that accepted no kernel command line supplied through EFI. The Warden
  already enforces this; a local session does not call the Warden. Callers
  must add `12` to their pin. The ledger path is unchanged and still compares
  PCR 0–4 only.

## 0.7.0 — 2026-12-14

### Added

- **`request()` on bound channels and sessions**, for endpoints other than
  `/prove`. `session.request({ method, path, query, body, headers })` sends the
  request over the bound channel; over AKX it travels in the same HTTP
  envelope as `/prove`. The proof-server deployments allow `/check` and
  `/prove` through the enclave proxy, and until now the client could only name
  `/prove` (#38). `prove()` is unchanged and is now the `POST /prove` case of
  `request()`.
- **`timeoutMs` on `prove()` and `request()`**, replacing the binder's default
  for that call. The AKX default stays 30 seconds.

### Changed

- **An AKX channel sends one request at a time, in call order.** Records are
  sequence-numbered, so two requests in flight on one session could arrive
  swapped and drop it. Concurrent calls now wait their turn. If a request
  breaks the channel, the ones waiting behind it fail without being sent.
- **Concurrent calls on a session share one re-verification.** When the
  channel has expired or stopped being usable, the session re-runs the
  pipeline once for all waiting calls.
- `BoundChannel` gains a required `request()` method. A custom `BoundChannel`
  implementation outside this package must add it.

## 0.6.3 — 2026-12-11

### Changed

- **npmjs releases use npm trusted publishing** (GitHub OIDC) instead of a
  stored token. No library changes since 0.6.0.

## 0.6.2 — 2026-12-11

### Added

- **Published on npmjs as `@veritee-io/attestation-verifier`**, public and with
  npm provenance, so it installs without a GitHub token. GitHub Packages keeps
  publishing `@input-output-hk/veritee-attestation-verifier` with the same
  contents; existing consumers need no change.

No library changes since 0.6.0.

## 0.6.1 — 2026-12-11

Published to GitHub Packages only; the npmjs publish failed on
authentication. No library changes since 0.6.0.

## 0.6.0 — 2026-11-13

### Breaking

- **Ledger 9 only.** Phase 2 requires ledger 9 contract-state encoding and the
  schema-1 OS registry. The generated attestation and pointer bindings are
  regenerated with Compact 0.36.0 and `@midnight-ntwrk/compact-runtime` is
  pinned to 0.21.0. Older serialized formats, the previous registration-contract
  layout and unknown schemas are rejected with no fallback. The production
  pointer (`a58974f1…9122`) was repointed to a ledger 9 registry on
  2026-11-13, so 0.5.0 and earlier can no longer read it.
- **`RealWardenClient` requires `applicationId`.** The constructor throws
  without a 64-hex application identity, and sends it as
  `expected_application_id` alongside the registration ID; the Warden rejects a
  mismatch with HTTP 403. Callers using `RealWardenClient.fromConfig(config)`
  with a full `VerifierConfig` (as Lace does) need no change.
- **Node 20.19 or later** is required by the updated runtime dependencies.

### Changed

- AKX evidence is sent to the Warden with the epoch-binding nonce and payload,
  matching the CLI, so the Warden verifies the same epoch-key binding as phase
  3. Session freshness remains enforced by the signed AKX handshake.

### Added

- Opt-in full-session live test (`test/fullSessionLive.test.ts`) driving all
  six phases against a real deployment: pointer → ledger 9 registry, the nine
  local checks, Warden approval and wrong-application rejection, the AKX
  channel and a proving round-trip. The ledger live test now defaults to the
  Blockfrost preprod indexer; the old preprod indexer was decommissioned.

## 0.5.0 — 2026-11-04

### Added

- **Local attestation session.** `LocalAttestationVerifier.establishLocalSession(pin)` runs
  phase 1 (fresh evidence), phase 3 (the same nine AMD-rooted local checks) and phase 5 (bind the
  channel), then `prove()`, against a `LocalMeasurementPin` supplied by the caller: launch
  measurement, image id, microcode and SNP-firmware SVNs, PCR 0–4 and the application-disk root
  hash. It has no ledger client and no Warden client, and its report has no `wardenVerdict`.
  For wallets that check the attestation on the machine holding the keys (Moth). Also exported:
  `expectedValuesFromPin`, `LOCAL_ATTESTATION_PHASES`, the `Local*` types and `FIXTURE_LOCAL_PIN`.
- Opt-in end-to-end test against the preview proof server
  (`LOCAL_LIVE_HOST=attestation.proofserver.preview.wastedp.io npm test`), pinned to the
  measurements of the server's Veritee registration.

### Changed

- The channel-binding material helper moved to `src/phases/bindingMaterial.ts` so both sessions
  pick the SPKI pin or AKX epoch key the same way. No behaviour change: the six-phase Lace session
  is untouched and this release is additive-only.

## 0.4.0 — 2026-11-03

### Changed

- **Renamed Temenos to Veritee.** The package is now `@input-output-hk/veritee-attestation-verifier`
  (the `temenos-attestation-verifier` package stays on the registry at 0.3.0 but receives no further
  releases). Names in docs, comments, the extension UI and the demo follow suit, as do links to the
  renamed sibling repos (veritee-vm, veritee-warden, veritee-smart-contracts). No API changes.
  The one observable side effect: the pkijs crypto engine this library registers process-wide
  is now named `veritee` instead of `temenos`.
- **Wire-format labels are unchanged on purpose** so existing deployments keep verifying:
  `temenos-akx-v1` (AKX transcript, HPKE exports and epoch report_data), `temenos-akx-v1-epoch`
  (Warden nonce), the `temenos-tls-spki-v1\0` PCR15 domain prefix, and the on-chain `temenos_app_key`
  field. Renaming those is a coordinated protocol change for a later release.

## 0.3.0 — 2026-10-13

### Changed

- AKX proving now uses the version-1 encrypted HTTP request/response envelopes
  from temenos-vm #53. `prove()` sends `POST /prove`, base64-encodes the binary
  payload inside the encrypted envelope, and returns the upstream status,
  response headers, and decoded body. Content-Type is the only forwarded
  request header and defaults to application/octet-stream.
- Requires an envelope-capable deployment; the legacy raw-byte proxy protocol
  is no longer supported. The public `prove()` API is unchanged.

### Fixed

- Upstream HTTP errors are returned as ordinary responses without invalidating
  the AKX session. Malformed or unsupported response envelopes, transport
  failures, and authentication failures invalidate the channel.

### Validation

- 166 automated tests passed, plus typecheck, build, and dependency checks.
- Full six-phase live tests passed against the envelope-capable preprod and
  mainnet deployments, each returning HTTP 200 with a 4,860-byte proof response.

## 0.2.0 — 2026-09-30

First registry release: `@input-output-hk/temenos-attestation-verifier` on
GitHub Packages (was the vendored `@midnight-ntwrk/…-0.1.0.tgz` tarball).
Brings the verifier in line with the September 2026 state of
the Veritee smart contracts, Warden and VM. Tracking issues
#21–#26.

### Breaking

- **Package renamed** to `@input-output-hk/temenos-attestation-verifier`
  (GitHub Packages scopes to the owning org). Update imports and add the
  scope mapping to `.npmrc` — see README "Installing".
- **`VerifierConfig.attestationContractAddress` → `pointerContractAddress`.**
  Phase 2 now resolves the attestation ledger through the pointer contract
  (`current` cell) and fails closed if the pointer cannot be read or decoded.
  Preprod pointer: `a58974f1cacda177edfea3bdc76c1cd48d5e3107b9a543b9d65cee6b454c9122`.
  `RealLedgerClient` takes `pointerContractAddress`; `ContractStateSource`
  gained `readPointer`. `ExpectedValues.ledger` reports the resolved
  `LedgerSource`.
- **`WardenVerdict.onChainRecordId` → `recordingJobId` + `callId`.**
  Verifications are off-chain records anchored on-chain per batch; the Warden
  returns the recording job, not a record id.
- **HTTPS only.** `akxServerUrl`, `wardenUrl`, `indexerUrl`,
  `proofServerApiUrl` and the derived `enclave-key` / `attestation.json` /
  `reportUrl` endpoints must be `https:`; `attestationHost` / `host` must be a
  bare hostname. Constructors throw (`requireHttpsUrl`, `requireHostname`).
  The AKX base URL is now the Caddy-fronted route, e.g.
  `https://attestation.<domain>/tee_attestation` (plaintext `:8000` is gone).
- **AMD anchors must be self-signed roots.** `verifyVcekChain` rejects an
  ASK or VCEK placed in `amdRootCertificates`. Ship `AMD_ROOT_CERTIFICATES`.
- `MeasurementRecord.attestationUrl` / `tlsMode` now come from
  `app_details` (empty on pre-migration entries); `AppDetails` gained
  `attestationUrl`, `address`, `tlsMode`.

### Added

- `AMD_ARK_MILAN`, `AMD_ARK_GENOA`, `AMD_ROOT_CERTIFICATES`, `AMD_ARK_SHA256`
  — KDS-sourced ARK anchors with provenance (`TRUST_ANCHORS.md`) and tests.
- `decodePointerFromStateHex`, `PointerState`, `RealLedgerClient.resolveLedger()`,
  vendored pointer bindings (`src/vendor/pointer`).
- `requireHttpsUrl`, `requireHostname`.
- Phase-2 completion events name the registration and resolved ledger.
- `npm run check:deps` (undeclared-import gate, run on release).
- `LEDGER_LIVE=1` gated live test: preprod pointer → ledger.

### Fixed

- Attestation contract bindings re-vendored for the migrated ledger layout
  (`anchors` map, content-derived ids, `verifications` retired); the old
  bindings failed to decode the live contract.
- Revocation decode failures are verification failures, not "nothing revoked".
- Application ids are validated (64-hex) before the ledger is consulted.
- The AKX verify request no longer carries `expected_report_data`, a field the
  Warden never had.
- `asn1js` declared as a direct dependency.
- Build script copied the vendor tree into a nested `dist/vendor/vendor` on a
  second build.

## 0.1.0 — 2026-07-30

Vendored tarball for the Lace integration: compact-runtime 0.15, reproducible
`npm pack`, per-check progress events.
