# Vendored attestation-contract bindings

`contract.js` / `contract.d.ts` are the **unmodified** `compactc` output for the
Temenos attestation contract — do not edit them by hand (in particular, never
touch the `checkRuntimeVersion(...)` pin; regenerate instead). `index.js.map`
is the accompanying source map, kept under its generated name so the
`sourceMappingURL` comment in `contract.js` resolves.

## Provenance

- **Contract source:** [`input-output-hk/temenos-smart-contracts`](https://github.com/input-output-hk/temenos-smart-contracts),
  branch `main` at commit `5eb6856` (24 Sep 2026, "Merge pull request #36 from
  input-output-hk/feat/verification-table-index"), file
  `contract/src/attestation.compact`. This is the ledger contract deployed on
  preprod at `b49a06484fd5c286f821e77586006fbf8a5dfcd93991a0eb13b6a2f6d1aab18a`
  (the address the pointer contract's `current` cell names). Layout vs. the
  previous vendoring: `attestation_url` / `tls_mode` columns removed from
  `Attestation` (now inside the `app_details` JSON), `verifications` map and
  `put_verification` circuit retired, `anchors: Map<Uint<64>, Anchor>` and
  `put_anchor` added.
- **Compiler:** `compactc` **v0.30.0** (from the
  [`midnightntwrk/compact`](https://github.com/midnightntwrk/compact/releases/tag/compactc-v0.30.0)
  release) — its codegen targets **compact-runtime 0.15.0**, matching this
  package's `@midnight-ntwrk/compact-runtime` dependency range.

## Regenerating (e.g. for a new runtime version)

1. Pick the `compactc` release whose notes state the desired
   **"Compact runtime version"** (e.g. compactc v0.30.0 → runtime 0.15.0,
   v0.31.x → 0.16.0), download the binary for your platform, and confirm with
   `compactc --runtime-version`.
2. Compile the contract (proving keys are not needed for the ledger decode
   this package does, hence `--skip-zk`):

   ```sh
   # With the `compact` toolchain manager (https://docs.midnight.network/relnotes/compact-tools):
   compact update 0.30.0
   compact compile +0.30.0 --skip-zk \
     <temenos-smart-contracts>/contract/src/attestation.compact out/
   # Or the bare compiler release:
   gh release download compactc-v0.30.0 --repo midnightntwrk/compact \
     --pattern 'compactc_v0.30.0_aarch64-darwin.zip' && unzip compactc_v0.30.0_*.zip
   ./compactc --skip-zk <temenos-smart-contracts>/contract/src/attestation.compact out/
   ```

3. Copy the generated files (renaming only, no content changes):

   ```sh
   cp out/contract/index.js     src/vendor/attestation/contract.js
   cp out/contract/index.d.ts   src/vendor/attestation/contract.d.ts
   cp out/contract/index.js.map src/vendor/attestation/index.js.map
   ```

4. Bump `@midnight-ntwrk/compact-runtime` in `package.json` to the matching
   version, then `npm install && npm run typecheck && npm test` — the ledger
   decode test against the captured preprod state fixture
   (`test/fixtures/contract-state.hex`, re-captured from the indexer's
   `contractAction(address) { state }` for the address above) is the
   compatibility gate.
