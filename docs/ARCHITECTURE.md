# Architecture

This document describes the verification flow in detail: what each phase
fetches and checks, how the AKX attested channel works, and where trust is
rooted. For installation and a quick start, see the [README](../README.md).

## Overview

The proof server runs inside a Veritee TEE (Azure Confidential VM, AMD SEV-SNP
+ vTPM) in **raw SEV-SNP attestation mode**. The client's trust is rooted
directly in AMD hardware certificates, not in the Warden and not in the cloud
host.

`AttestationVerifier` runs six phases per session, in order:

| # | Phase | Interface | What the implementation does |
|---|-------|-----------|------------------------------|
| 1 | `obtain-evidence` | `EvidenceProvider` | Classic (`RawSnpEvidenceProvider`): `GET https://<attestation-host>/tee_attestation?nonce=<fresh nonce>` → `{ report, vcek, runtime_data }` (+ quote). AKX (`AkxEvidenceProvider`): `GET <akx-server>/enclave-key` → the epoch-cached attestation binding the enclave's epoch Ed25519 key. Both also fetch `attestation.json` (`webserver_tls` SPKI pins, `application_disk_roothash`) |
| 2 | `fetch-expected-values` | `LedgerClient` | Query the attestation contract (via the indexer) and resolve the **latest non-revoked** registration grouped under the configured `applicationId` |
| 3 | `verify-locally` | `LocalVerifier` | Nine hard-failure checks rooted in the shipped AMD ARK (`AMD_ROOT_CERTIFICATES`), listed below |
| 4 | `warden-verify` | `WardenClient` | `POST /dapps/verify_attestation` (defense-in-depth; every decision is recorded off-chain and anchored on-chain per batch, hence per-session cadence). AKX evidence is forwarded with its epoch-binding nonce and payload; the caller-pinned application ID accompanies the registration ID |
| 5 | `bind-channel` | `ChannelBinder` | SPKI (`NodeTlsChannelBinder`, Node/Electron main): open TLS to the proof-server API host; the presented cert's SPKI must match the PCR15-attested pin. AKX (`AkxChannelBinder`, plain `fetch`, browser-capable): session handshake signed by the attested epoch key → HPKE → directional AEAD record keys |
| 6 | `prove` | `BoundChannel.prove()`, `BoundChannel.request()` | SPKI: `POST /prove` (never `/prove-tx`) over the pinned connection. AKX: a version-1 HTTP envelope travels as an AEAD record through `POST /proxy`; the enclave forwards `POST /prove` and encrypts an envelope with the upstream status, headers, and body. `request()` does the same for another method and path, such as `POST /check` |

**Re-verification cadence is per-session, not per-request.** `session.prove()`
re-runs phases 1–5 only when the channel stops being usable (SPKI: the pinned
cert rotated, e.g. VM reboot or renewal; AKX: the session was dropped or
desynchronised) or the session TTL elapses.

## Phase 1: obtaining evidence

```ts
import { RawSnpEvidenceProvider } from '@veritee-io/attestation-verifier';

const evidenceProvider = new RawSnpEvidenceProvider({
  host: 'attestation.example.com',
  // fetchImpl?: supply a transport for your runtime (optional; see TLS note below)
});

// Or build it from the shared VerifierConfig so the host is single-sourced:
const fromConfig = RawSnpEvidenceProvider.fromConfig(config /* { attestationHost, … } */);
```

From one attestation `host` it derives two HTTPS endpoints:

- `https://<host>/tee_attestation?nonce=…`: the raw SEV-SNP report
  `{ report, vcek, runtime_data }` plus the TPM quote `msg`/`sig`/`pcr`.
- `https://<host>/attestation.json`: `webserver_tls` SPKI pins and
  `application_disk_roothash`.

It decodes them into `AttestationEvidence`, preserving `runtime_data`
byte-exact (phase 3 checks `report_data == SHA-256(runtime_data)`) and keeping
`vcek` as a PEM string. It verifies nothing; that is phase 3. Both `reportUrl`
and `attestationJsonUrl` can be overridden if a deployment splits hosts or
ports.

**TLS note:** the attestation and API hosts present publicly valid
certificates, so a normal browser or Node `fetch` verifies them and no custom
transport is needed. The binding between attestation and connection is carried
by the `webserver_tls` SPKI pin (sealed into PCR15, checked in phase 5), not by
the transport CA. `insecureTls` therefore defaults to `false`; set it to `true`
only for a dev deployment still serving a self-signed cert (honored via an
`undici` dispatcher under Node, ignored elsewhere). If you use `insecureTls`,
call `provider.close()` when discarding a provider to release the undici
connection pool.

## Phase 2: expected values from the ledger

```ts
import { RealLedgerClient } from '@veritee-io/attestation-verifier';

const ledgerClient = RealLedgerClient.fromConfig(config /* { indexerUrl, pointerContractAddress } */);
const { record, revocation, ledger } = await ledgerClient.fetchExpectedValues(config.applicationId);
// ledger?.ledgerAddress: the attestation contract the pointer named for this run
```

The client ships exactly one on-chain constant: the **pointer contract**
address (`sc-pointer`). It first reads the pointer's `current` cell to learn
the attestation **ledger** contract address, then reads that ledger, using two
`contractAction(address) { state }` indexer queries. This is fail-closed: an
unreadable or undecodable pointer, or one naming no address, fails phase 2;
there is no fallback to a cached or built-in ledger address. A ledger redeploy
(key rotation, circuit change) therefore needs a pointer update, not a client
release.

The reader requires ledger 9 serialized state and OS registry schema 1. Older
serialized formats, the previous registration-contract layout, and unknown
schemas are rejected; there is no compatibility fallback. The pointer must name
the intended OS-registry contract. Updating its address does not update the
SDK's generated bindings.

Registrations are grouped on-chain by **`applicationId`**
(`SHA256(temenos_app_key)`), which the client configures and never discovers
from the Warden. The client reads the contract state from the indexer over
plain GraphQL, decodes it with `@midnight-ntwrk/compact-runtime` and the
vendored Compact bindings (`src/vendor/attestation/` and `src/vendor/pointer/`,
compiled with Compact 0.36.0 / compact-runtime 0.21.0), then returns the
**latest non-revoked** registration by `issued_at`.

- It throws `NotRegisteredError` if the application has no registration.
- It reports `revoked: true` (→ `DappRevokedError`) if every registration
  under it is revoked.

The `attestation` blob is parsed into the expected policy (`launchMeasurement`,
`imageId`, `microcode-svn`, `snpfw-svn`); `extra_pcrs` yields PCRs
**[0,1,2,3,4,12,13]** (PCR15 is dynamic and recomputed in phase 3). Decoding
uses WASM (`compact-runtime`), so in an Electron app it belongs in the main
process, like the other transport-bound phases.

## Phase 3: local checks

`LocalCheckId`, in order:

1. `snp-signature-chain`: SNP report signature → VCEK → shipped AMD ARK. The
   VCEK is trusted only as a leaf; the bundle's ASK is path-building material.
2. `report-data-binding`: `report_data[0..32]` == SHA-256 of the raw
   `runtime_data` bytes.
3. `nonce-freshness`: `user-data` in runtime data == SHA-256 of the canonical
   `{ nonce, payload }` encoding. **Missing user-data is a hard failure** (the
   server allows nonce-less requests for dev; the client must enforce). In the
   AKX flow this check becomes `epoch-key-binding`: user-data commits to
   `report_data_for(epoch, pk_e)` instead of a client nonce, and per-session
   freshness moves to the signed `nonce_c` in phase 5's handshake.
4. `ak-extraction`: the AK public key is taken *exclusively* from
   `runtime_data["keys"]` (kid `HCLAkPub`).
5. `report-fields-vs-record`: launch measurement, imageId, microcode/SNP-fw
   SVNs, and debug bits vs the on-chain record.
6. `tpm-quote-signature`: the quote signature verifies against the AK.
7. `tpm-quote-pcr-digest`: the quote's PCR digest covers the returned PCR bank.
8. `pcrs-0-4-vs-record`: PCR 0–4 equal the on-chain record. A local pin also
   requires PCR 12 (`requiredPcrIndices`), because a local session has no
   Warden to enforce the clean-boot value. PCR 12 on the ledger path is not
   compared yet.
9. `pcr15-recompute`:
   `extend(extend(extend(0³², app_disk_roothash), 0³²), SHA256(boundValue))`
   matches the quoted PCR15, with the roothash cross-checked on-chain. The
   bound value is the canonical (sorted-key, compact) `webserver_tls` JSON.
   Attestation documents carrying `version: "1"` hash it with the
   `temenos-tls-spki-v1\0` domain-separation prefix; legacy documents hash it
   bare.

### Implementation notes

- **Checks 1–5:** a fixed-offset `DataView` parser for the 1184-byte SNP
  report; ECDSA-P384/SHA-384 report-signature verification via WebCrypto; the
  VCEK chain via [`pkijs`](https://github.com/PeculiarVentures/PKI.js), whose
  trust anchor is always a shipped `amdRootCertificates` cert (the pinned ARK
  suffices; the response ASK/ARK are used only as path-building intermediates,
  never as anchors) plus VCEK↔report (HWID/TCB) binding. Report-fields-vs-record
  handles both `bare-policy` and `raw-sev-snp` on-chain blobs.
- **Checks 6–9:** big-endian `TPMS_ATTEST`/`TPMT_SIGNATURE` parsers (TPM 2.0
  spec Part 2); RSASSA-PKCS1-v1_5 quote-signature verification against the
  HCLAkPub (WebCrypto); PCR15 recomputation via `computeExpectedPcr15`.

## Phase 4: Warden verification

`RealWardenClient.fromConfig(config)` sends the registration ID and the
caller-pinned `config.applicationId` as `expected_application_id`.

- Classic evidence carries the client nonce.
- AKX evidence is forwarded verbatim with `nonce: "temenos-akx-v1-epoch"` and
  `payload: base64(report_data_for(epoch, epochPublic))`. The Warden verifies
  the epoch binding as well as its registered measurements and OS policy;
  session freshness comes from the signed phase-5 challenge.

The response exposes `callId` and `recordingJobId`. The Warden signs nothing.
Pinning the Warden's TLS certificate is the caller's transport concern
(`fetchImpl`).

## Phases 5–6: the AKX attested channel

The AKX flavor of phases 1, 5 and 6 implements the client side of the
**two-tier attested key exchange** from
[veritee-vm#16](https://github.com/input-output-hk/veritee-vm/pull/16):

1. The enclave attests a medium-lived **epoch Ed25519 key** once
   (`report_data = H("temenos-akx-v1" ‖ "epoch" ‖ epoch ‖ pk_e)`, checked by
   the `epoch-key-binding` local check).
2. It authenticates each session by signing a transcript over the client's
   fresh `sid`/`nonce_c`.
3. HPKE (RFC 9180, `DHKEM(X25519, HKDF-SHA256)` / `HKDF-SHA256` /
   `AES-256-GCM`) derives directional record keys.
4. `request()` tunnels requests as AEAD records through `POST /proxy`;
   `prove()` is the `POST /prove` case.

Traffic is end-to-end encrypted to the enclave, so no TLS pinning is needed and
everything runs on plain `fetch`. That is what makes phases 5–6 possible in a
browser, where the peer certificate is unreachable.

### HTTP envelope

AKX proving uses the version-1 HTTP envelope protocol from
[veritee-vm#53](https://github.com/input-output-hk/veritee-vm/pull/53).
`channel.prove({ body, headers })` encrypts:

```json
{ "version": 1, "request": { "method": "POST", "path": "/prove", "query": [], "headers": [...], "body": "<base64>" } }
```

`channel.request({ method, path, query, body, headers })` encrypts the same
envelope with the method, path, and query it names. The method is one of
`GET`, `POST`, `PUT`, `PATCH`, `DELETE` (default `POST`). The enclave forwards a
path only when the deployment's measured `proxy_allowed_paths` names it; the
proof-server deployments name `/check` and `/prove`. A path outside the
allowlist is answered with HTTP 403 and the enclave drops the session. A
request the proxy would reject as malformed (a relative path, a query string
or fragment in the path, an unsupported method) is refused by the client
before a record is sealed, and leaves the channel usable.

Records carry per-direction sequence numbers, and the enclave opens them in
order. A channel therefore sends one request at a time: concurrent calls wait
in call order, and each record is sealed only when its turn comes. If a request
breaks the channel, the requests waiting behind it fail without being sent.
`timeoutMs` on a request bounds its network call, not the wait before it, and
replaces the binder's `requestTimeoutMs` (default 30 s) for that request.

Only `Content-Type` is forwarded (case-insensitive, default
`application/octet-stream`); other request headers are omitted to match the
proxy allowlist. The authenticated response envelope is decoded into
`ProveResponse` with the upstream status, supported headers, and binary body.
Upstream HTTP errors leave the session usable; transport, authentication, and
envelope errors invalidate it. Deployments using the older raw-byte proxy must
be upgraded before using this client.

### Choosing a channel flavor

The orchestrator picks the flavor per session from the evidence
(`ChannelBindingMaterial`: `spki-pin` | `akx-epoch-key`):

| Flavor | Evidence provider | Channel binder | Runtime |
|--------|-------------------|----------------|---------|
| AKX | `AkxEvidenceProvider` | `AkxChannelBinder` | Browser and Node (plain `fetch`) |
| SPKI pinning | `RawSnpEvidenceProvider` | `NodeTlsChannelBinder` | Node / Electron main (needs the peer certificate) |

### Crypto core and interoperability

The crypto core lives in `src/akx/` (WebCrypto only: Node ≥ 20 and Chromium).
Byte-compatibility with the server is pinned three ways:

- vectors captured from the Rust `akx` crate (`test/akx.test.ts`);
- an interop suite driving the production `AkxChannelBinder` against the
  crate's `enclave_stub` (`AKX_ENCLAVE_STUB=<path> npm test`);
- a live smoke suite (`AKX_LIVE_URL=https://<host>/tee_attestation npm test`)
  that verifies a deployment's epoch binding and generates a real ZK proof
  through the tunnel.

## Trust anchors and transport

Trust anchors (AMD ARKs, pointer contract address and indexer, pinned Warden
TLS cert) are **shipped with the client** via `VerifierConfig` and never
fetched from the VM at runtime. The AMD anchors come from this package:
`AMD_ROOT_CERTIFICATES` (ARK-Milan and ARK-Genoa, fetched from AMD KDS,
fingerprint-pinned and self-signature-tested; see
[`TRUST_ANCHORS.md`](../TRUST_ANCHORS.md)). Pass it as `amdRootCertificates`
rather than copying PEMs into your application.

**HTTPS only.** Every URL the library is given (`akxServerUrl`, `wardenUrl`,
`indexerUrl`, and the derived `attestation.json` / `enclave-key` endpoints)
must be `https:`; constructors reject `http:` up front (`requireHttpsUrl`). The
Veritee VM exposes its attestation server only through Caddy on port 443
(plaintext `:8000` is firewalled), so the AKX base URL is the
`/tee_attestation` route, e.g. `https://attestation.<domain>/tee_attestation`.
The only exception is the test-only `allowInsecureHttp` constructor option (for
the local Rust `enclave_stub`), which `fromConfig` can never set.

## Known limitations

- No AMD KDS CRL / revocation checking yet.
- Over AKX a request reaches only the paths in the deployment's measured proxy
  allowlist. The proof-server deployments name `/check` and `/prove`, so a
  health `GET /ready` cannot go through the tunnel. It carries no witness, so
  call it directly on the proof-server API host. Its answer is not
  authenticated and must not decide whether a witness is sent.
