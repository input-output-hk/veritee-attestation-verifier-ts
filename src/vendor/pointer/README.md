# Vendored pointer-contract bindings

`contract.js` / `contract.d.ts` are the **unmodified** `compactc` output for the
Veritee pointer contract (sc-pointer) — do not edit them by hand (never touch
the `checkRuntimeVersion(...)` pin; regenerate instead). `index.js.map` is the
accompanying source map, kept under its generated name.

The pointer is the one never-redeployed contract whose `current` cell names the
attestation ledger contract in force. Its ledger is three cells:
`current: Bytes<32>`, `history: Map<Uint<64>, Bytes<32>>` (append-only lineage,
`history[update_count - 1] == current`), `update_count: Uint<64>`, plus the
sealed `admin` key that gates `update`.

## Provenance

- **Contract source:** `input-output-hk/veritee-smart-contracts`, staging
  ledger-9 branch at commit `40c37c8e70d520039dd85684f281c063ad44db18`,
  file `contract/src/pointer.compact`.
- **Compiler:** `compactc` **v0.36.0** targeting **compact-runtime 0.21.0**,
  same toolchain and procedure as `../attestation/README.md`
  (`compact compile +0.36.0 --skip-zk pointer.compact out/`).

The compatibility gate is `test/pointer.test.ts` decoding the ledger-9
pointer fixture (re-encoded from public captured values) in `test/fixtures/pointer-state.hex`.
