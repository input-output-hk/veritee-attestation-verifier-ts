# veritee-attestation-verifier-ts

> **Disclaimer:** This software is experimental and has not been audited. It is
> provided "AS IS", without warranties or conditions of any kind, express or
> implied, and is not intended for production use. See sections 7 and 8 of the
> [license](LICENSE).

TypeScript client library that verifies a proof server running inside a
**Veritee TEE** before sending it proving requests. It is used by the Lace
wallet.

The proof server runs on an Azure Confidential VM (AMD SEV-SNP + vTPM) in raw
SEV-SNP attestation mode. The client checks the hardware attestation itself,
so trust is rooted directly in AMD's certificates, not in the cloud host or in
any intermediate service.

## Features

- **Six-phase verification** of the proof server: fetch evidence, resolve the
  expected measurements on-chain, verify the evidence locally against AMD's
  root certificates, cross-check with the Warden, bind a channel, prove.
- **Two channel flavors:**
  - **AKX**, an attested key exchange with end-to-end encryption to the
    enclave. It runs on plain `fetch` and works in browsers.
  - **SPKI pinning** of the proof server's TLS certificate, for Node and
    Electron's main process.
- **Per-session re-verification**: a session re-verifies itself when the
  channel stops being usable or its TTL elapses.
- **Typed errors** per phase, plus a per-check report for UI display.
- **Mock implementations** of every phase for UI work and failure-path testing.

## Installation

The package is published to npmjs as `@veritee-io/attestation-verifier`:

```sh
npm install @veritee-io/attestation-verifier
```

Every release is also published to GitHub Packages as
`@input-output-hk/veritee-attestation-verifier` (same contents, only the name
differs), so existing consumers keep working unchanged. GitHub Packages
requires a token with `read:packages`, even for public packages:

```ini
# .npmrc (only this scope is redirected; other dependencies still come from npmjs)
@input-output-hk:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

Release tarballs carry a signed build-provenance attestation; see
[CONTRIBUTING.md](CONTRIBUTING.md#releasing) for how to verify one.

## Quick start

```ts
import {
  AttestationVerifier,
  AkxChannelBinder,
  AkxEvidenceProvider,
  AMD_ROOT_CERTIFICATES,
  RealLedgerClient,
  RealLocalVerifier,
  RealWardenClient,
  type VerifierConfig,
} from '@veritee-io/attestation-verifier';

const config: VerifierConfig = {
  attestationHost: 'attestation.example.com',
  akxServerUrl: 'https://attestation.example.com/tee_attestation',
  proofServerApiUrl: 'https://api.example.com',
  wardenUrl: 'https://warden.example.com',
  applicationId: '<hex SHA-256 application id>',
  pointerContractAddress: '<pointer contract address>',
  indexerUrl: 'https://indexer.example.com/api/v3/graphql',
  amdRootCertificates: [...AMD_ROOT_CERTIFICATES],
  wardenTlsCertificate: '<pinned Warden certificate PEM>',
};

const verifier = new AttestationVerifier(
  {
    evidenceProvider: AkxEvidenceProvider.fromConfig(config),
    ledgerClient: RealLedgerClient.fromConfig(config),
    localVerifier: new RealLocalVerifier(),
    wardenClient: RealWardenClient.fromConfig(config),
    channelBinder: AkxChannelBinder.fromConfig(config),
  },
  config,
);

// Phases 1–5. Events drive a progress UI; phase 3 also emits one
// 'check' event per local check as it settles.
const session = await verifier.establishVerifiedSession((event) => {
  if (event.status === 'check') {
    console.log('  check:', event.check.id, event.check.status);
    return;
  }
  console.log(event.phase, event.status);
});

// session.report holds the full per-check breakdown for a details panel.
for (const check of session.report.localVerification.checks) {
  console.log(check.id, check.status);
}

// Phase 6: repeatable within the session; re-verifies itself when needed.
const response = await session.prove({ body: provingPayload });

await session.close();
```

`session.prove()` is `POST /prove`. `session.request()` reaches the proof
server's other endpoints on the same session:

```ts
const check = await session.request({ path: '/check', body: checkPayload });
const proof = await session.prove({ body: provingPayload, timeoutMs: 300_000 });
```

Over AKX the enclave forwards only the paths in the deployment's measured
allowlist (`/check` and `/prove` on the proof-server deployments); any other
path is refused and ends the session. Requests on one session are sent one at a
time, in call order, so concurrent calls are safe. `timeoutMs` replaces the
binder's 30-second default for that request.

To use SPKI pinning instead of AKX, wire `RawSnpEvidenceProvider` and
`NodeTlsChannelBinder` (Node only).

## How it works

| # | Phase | What happens |
|---|-------|--------------|
| 1 | `obtain-evidence` | Fetch the SEV-SNP report, VCEK, TPM quote and `attestation.json` from the VM |
| 2 | `fetch-expected-values` | Resolve the latest non-revoked registration for `applicationId` from the on-chain attestation contract |
| 3 | `verify-locally` | Run nine checks: AMD signature chain, nonce or epoch-key binding, TPM quote, and PCRs vs the on-chain record |
| 4 | `warden-verify` | Ask the Warden to verify the same evidence (defense-in-depth) |
| 5 | `bind-channel` | Bind a channel to the attested enclave (AKX handshake or SPKI pin) |
| 6 | `prove` | Send proving requests over the bound channel |

Any failed phase stops the session. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full protocol: each
check, the AKX key exchange, and how trust anchors are handled.

## Local attestation session

`LocalAttestationVerifier` skips the ledger and the Warden. It runs phases 1,
3 and 5 against a measurement pin you supply, then `prove()`:

```ts
import {
  LocalAttestationVerifier,
  RealLocalVerifier,
  AkxEvidenceProvider,
  AkxChannelBinder,
  type LocalMeasurementPin,
} from '@veritee-io/attestation-verifier';

const verifier = new LocalAttestationVerifier(
  {
    evidenceProvider: AkxEvidenceProvider.fromConfig(config),
    localVerifier: new RealLocalVerifier(),
    channelBinder: AkxChannelBinder.fromConfig(config),
  },
  {
    proofServerApiUrl: config.proofServerApiUrl,
    amdRootCertificates: config.amdRootCertificates,
  },
);

const session = await verifier.establishLocalSession(pin satisfies LocalMeasurementPin);
const response = await session.prove({ body: provingPayload });
```

The pin holds the expected launch measurement, image id, SVNs, PCR 0–4,
PCR 12, and the application-disk root hash. PCR 12 is `PCR12_CLEAN_BOOT`
(32 zero bytes) for the approved Azure profile: the VM booted without a kernel
command line supplied through EFI. A quote with another PCR 12 is rejected
before the channel is bound. Do not take it from the attestation endpoint
being checked. Reports from this session have no Warden verdict.

## Error handling

Every failure extends `AttestationVerificationError` and carries a `.phase`:

| Error | Raised when |
|-------|-------------|
| `NotRegisteredError` | The application has no on-chain registration |
| `DappRevokedError` | Every registration for the application is revoked |
| `LocalCheckFailedError` | A local check fails (carries the `checkId`) |
| `WardenRejectedError` | The Warden rejects the evidence |
| `ChannelBindingError` | The channel cannot be bound to the attested enclave |

## Testing with mocks

The `/mocks` entry point provides mock implementations of every phase and a
ready-made config. Each mock result is flagged `mocked: true`.

```ts
import { AttestationVerifier } from '@veritee-io/attestation-verifier';
import { createMockDependencies, FIXTURE_CONFIG } from '@veritee-io/attestation-verifier/mocks';

const deps = createMockDependencies();
const verifier = new AttestationVerifier(deps, FIXTURE_CONFIG);

// Inject failures:
deps.ledgerClient.simulateRevoked = true;          // phase 2
deps.localVerifier.failCheck = 'nonce-freshness';  // any phase-3 check
deps.wardenClient.simulateRejection = true;        // phase 4
deps.channelBinder.simulateBindingFailure = true;  // phase 5

// After a session is established, simulate certificate rotation mid-session:
deps.channelBinder.channels[0]?.simulateReboot();
```

`FIXTURE_LOCAL_PIN` is available for `LocalAttestationVerifier`.

## Security

- **Trust anchors** (AMD root certificates, pointer contract address, pinned
  Warden certificate) are supplied by the caller and never fetched from the VM.
  The package ships `AMD_ROOT_CERTIFICATES`; see
  [TRUST_ANCHORS.md](TRUST_ANCHORS.md) for their provenance.
- **HTTPS only**: constructors reject `http:` URLs.
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Demos

- [`demo/`](demo/README.md): a self-contained, mocked wallet UI simulator
  (`npm run demo`).
- [`extension/`](extension/README.md): a Chrome extension that runs all six
  phases against a live deployment (`npm run extension`).

## Development

```sh
npm install
npm test
npm run build
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full set of checks, optional
live and interop test suites, and the release process. Source layout:

| Path | Contents |
|------|----------|
| `src/verifier.ts` | Orchestrator and session lifecycle |
| `src/types.ts` | Domain types |
| `src/phases/` | One interface per phase and its implementations |
| `src/akx/` | AKX client crypto: transcript, epoch key, HPKE, record layer |
| `src/pcr15.ts` | PCR15 recomputation |
| `src/mocks/` | Mock implementations and fixtures |

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) for third-party attributions.
