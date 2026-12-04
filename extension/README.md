# Live demo: browser extension

```sh
npm run extension
```

This builds a Chrome MV3 extension into `extension/dist/` that runs **all six
phases live** against a deployment over the AKX attested channel, using the
real providers:

| Phase | Implementation | Notes |
|-------|----------------|-------|
| 1 | `AkxEvidenceProvider` | Fetches the epoch attestation from `/enclave-key` plus `attestation.json`. This works because an extension's `host_permissions` remove the CORS restriction a plain web page hits (the proof server sends no CORS header). |
| 2 | `RealLedgerClient` | Queries the indexer and decodes the contract state with the `compact-runtime` WASM (bundled via Vite and `vite-plugin-wasm`). |
| 3 | `RealLocalVerifier` | Runs all nine AMD-rooted checks (with `epoch-key-binding`) using WebCrypto and pkijs. |
| 4 | `RealWardenClient` | POSTs `/dapps/verify_attestation`. Shown as best-effort here: trust is rooted in phase 3. |
| 5 | `AkxChannelBinder` | Runs the AKX handshake: the attested epoch key signs a transcript over a fresh `nonce_c`, and HPKE derives the AES-256-GCM record keys. |
| 6 | `BoundChannel.prove()` | Sends a real zswap proving request (a replayable single-output circuit call in `src/prove-payload.ts`) through `POST /proxy`, and receives the ZK proof (about 4.9 kB) back over the encrypted channel. |

The config pane is prefilled with the preprod deployment's values.

## Loading the extension

1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select **`extension/dist`**. Loading `extension/`
   itself fails with a MIME error, because its `index.html` references
   TypeScript.
3. Click the toolbar icon.

`extension/dist` is a build artifact (gitignored); the source lives in
`extension/`.

## Demo-only relaxation

Phases 5–6 proceed when the *enclave-trust* subset of the local checks passes,
even if the on-chain comparisons fail (for example, a redeployed VM awaiting
re-registration). The relaxation is labeled in the phase detail. The library's
orchestrator always hard-fails on any check.
