# Vendored attestation-contract bindings

`contract.js` / `contract.d.ts` are the **unmodified** `compactc` output for the
Temenos attestation contract — do not edit them by hand (in particular, never
touch the `checkRuntimeVersion(...)` pin; regenerate instead). `index.js.map`
is the accompanying source map, kept under its generated name so the
`sourceMappingURL` comment in `contract.js` resolves.

## Provenance

- **Contract source:** [`input-output-hk/temenos-smart-contracts`](https://github.com/input-output-hk/temenos-smart-contracts),
  branch `feat/tls_mode`, file `contract/src/attestation.compact` (the deployed contract).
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
   decode test against the captured preprod state fixture is the
   compatibility gate.
