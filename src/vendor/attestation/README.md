# Vendored attestation-contract bindings

`contract.js` / `contract.d.ts` are the **unmodified** `compactc` output for the
Veritee attestation contract — do not edit them by hand (in particular, never
touch the `checkRuntimeVersion(...)` pin; regenerate instead). `index.js.map`
is the accompanying source map, kept under its generated name so the
`sourceMappingURL` comment in `contract.js` resolves.

## Provenance

- **Contract source:** the Veritee smart contracts, file
  `contract/src/attestation.compact`, as deployed at the ledger 9 registry
  the production pointer names (`4ae6b827…7e0a`, registry schema 1). The
  schema-1 OS registry holds `registry_schema`, `attestations`, `os_releases`,
  `dapp_os_release`, `anchors`, `revocations`, and the Warden key. The old
  four-slot layout is unsupported.
- **Compiler:** `compactc` **v0.36.0** (from the
  [`midnightntwrk/compact`](https://github.com/midnightntwrk/compact/releases/tag/compactc-v0.36.0)
  release) — its codegen targets **compact-runtime 0.21.0**, matching this
  package's `@midnight-ntwrk/compact-runtime` dependency range.

## Regenerating (e.g. for a new runtime version)

1. Pick the `compactc` release whose notes state the desired
   **"Compact runtime version"** (compactc v0.36.0 → runtime 0.21.0), download the binary for your platform, and confirm with
   `compactc --runtime-version`.
2. Compile the contract (proving keys are not needed for the ledger decode
   this package does, hence `--skip-zk`):

   ```sh
   # With the `compact` toolchain manager (https://docs.midnight.network/relnotes/compact-tools):
   compact update 0.36.0
   compact compile +0.36.0 --skip-zk \
     <veritee-smart-contracts>/contract/src/attestation.compact out/
   # Or the bare compiler release:
   gh release download compactc-v0.36.0 --repo midnightntwrk/compact \
     --pattern 'compactc_v0.36.0_aarch64-darwin.zip' && unzip compactc_v0.36.0_*.zip
   ./compactc --skip-zk <veritee-smart-contracts>/contract/src/attestation.compact out/
   ```

3. Copy the generated files (renaming only, no content changes):

   ```sh
   cp out/contract/index.js     src/vendor/attestation/contract.js
   cp out/contract/index.d.ts   src/vendor/attestation/contract.d.ts
   cp out/contract/index.js.map src/vendor/attestation/index.js.map
   ```

4. Bump `@midnight-ntwrk/compact-runtime` in `package.json` to the matching
   version, then `npm install && npm run typecheck && npm test` — the ledger
   decode test against the ledger-9 OS-registry fixture
   (`test/fixtures/contract-state.hex`, public captured values re-encoded in a
   synthetic schema-1 registry) is the
   compatibility gate.
