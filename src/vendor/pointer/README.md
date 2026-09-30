# Vendored pointer-contract bindings

`contract.js` / `contract.d.ts` are the **unmodified** `compactc` output for the
Temenos pointer contract (sc-pointer) — do not edit them by hand (never touch
the `checkRuntimeVersion(...)` pin; regenerate instead). `index.js.map` is the
accompanying source map, kept under its generated name.

The pointer is the one never-redeployed contract whose `current` cell names the
attestation ledger contract in force. Its ledger is three cells:
`current: Bytes<32>`, `history: Map<Uint<64>, Bytes<32>>` (append-only lineage,
`history[update_count - 1] == current`), `update_count: Uint<64>`, plus the
sealed `admin` key that gates `update`.

## Provenance

- **Contract source:** [`input-output-hk/temenos-smart-contracts`](https://github.com/input-output-hk/temenos-smart-contracts),
  branch `main` at commit `5eb6856` (24 Sep 2026), file `contract/src/pointer.compact`.
- **Deployed on preprod at** `a58974f1cacda177edfea3bdc76c1cd48d5e3107b9a543b9d65cee6b454c9122`
  (`update_count` 2 at capture time, naming
  `b49a06484fd5c286f821e77586006fbf8a5dfcd93991a0eb13b6a2f6d1aab18a`).
- **Compiler:** `compactc` **v0.30.0** targeting **compact-runtime 0.15.0**,
  same toolchain and procedure as `../attestation/README.md`
  (`compact compile +0.30.0 --skip-zk pointer.compact out/`).

The compatibility gate is `test/pointer.test.ts` decoding the captured preprod
pointer state in `test/fixtures/pointer-state.hex`.
