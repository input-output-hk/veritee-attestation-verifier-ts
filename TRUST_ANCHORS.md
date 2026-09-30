# AMD trust anchors

The SNP report chain (`snp-signature-chain`, phase 3 check 1) terminates at a
certificate shipped with the verifier, never at one received from the
attesting machine. This file records which certificates those are, where they
came from, and how to re-verify or refresh them. The certificates themselves
live in `src/amd/anchors.ts` and are exported as `AMD_ARK_MILAN`,
`AMD_ARK_GENOA` and `AMD_ROOT_CERTIFICATES`.

## Decision: ARK only

AMD's SEV-SNP chain is `VCEK ← ASK ← ARK`. The **ARK** (AMD Root Key) is the
self-signed root, one per product line. The **ASK** (AMD SEV Signing Key) is
an intermediate signed by the ARK, and every VCEK bundle a Temenos VM serves
already carries ASK and ARK alongside the VCEK.

We pin the ARK only. `verifyVcekChain` uses the bundle's ASK/ARK strictly for
path building (`certs`, not `trustedCerts`), so a forged intermediate cannot
root the chain, and the pinned ARK is what the path must terminate at. Pinning
the ASK too — as the earlier extension/Lace copies did — adds nothing to the
trust decision (the ASK is only trusted because the ARK signed it), but would
force a re-pin if AMD ever rotated the ASK under the same ARK, and it
contradicted the accompanying "the ARK is the root of trust" comment.

## Recorded anchors

Fetched 2026-09-30T13:07Z from AMD KDS, `GET https://kdsintf.amd.com/vcek/v1/<product>/cert_chain`
(a PEM bundle `[ASK, ARK]`; the ARK is the second, self-signed block).

| Product | Subject CN | Serial | Validity | SHA-256 (DER) |
|---|---|---|---|---|
| Milan | `ARK-Milan` | `010000` | 2020-10-22 → 2045-10-22 | `69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd` |
| Genoa | `ARK-Genoa` | `020000` | 2022-01-26 → 2047-01-26 | `4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1` |

For reference, the ASKs seen in the same bundles (not pinned): `SEV-Milan`
`67d303bd3905fd38db8b20e0793699870e7fa612eaad5dec358293fd8c0bac1b`, `SEV-Genoa`
`5464738c1546aed5f2cecf1dc98c5c960a92e8913238a61711bc90ec6e828521`.

The ARK-Milan above is byte-identical to the one the extension simulator and
the Lace branch shipped before this file existed (fingerprint checked
2026-09-30), so nothing in the field changes; the ASK copy and a trailing
literal `\n` inside those PEM strings (which made OpenSSL reject the file) are
what went away.

## Verifying

```sh
curl -sS https://kdsintf.amd.com/vcek/v1/Milan/cert_chain \
  | awk '/BEGIN CERT/{n++} n==2' \
  | openssl x509 -noout -subject -fingerprint -sha256
```

`test/amdAnchors.test.ts` checks, on every run: each constant is exactly one
PEM block ending in a single newline; it parses; subject equals issuer and the
self-signature verifies under its own key; the DER SHA-256 matches
`AMD_ARK_SHA256`; the live Milan evidence fixture chains under `AMD_ARK_MILAN`
and under `AMD_ROOT_CERTIFICATES`, and does **not** chain under
`AMD_ARK_GENOA` alone.

## Refreshing

Only needed if AMD publishes a new product line Temenos deploys on (e.g. Turin)
or, exceptionally, rotates an ARK. Fetch as above, add the constant and its
fingerprint to `src/amd/anchors.ts`, extend the table here, add the product to
the test, and note it in the changelog. Revocation checking against the AMD
KDS CRL is a separate follow-up (issue #13).
