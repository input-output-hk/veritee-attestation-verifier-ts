# Contributing

Contributions are welcome. Open an issue to discuss larger changes before
sending a pull request.

## Development

```sh
npm install
npm test            # vitest; the tests double as integration examples
npm run typecheck
npm run check:deps  # every bare import under src/ must be a declared dependency
npm run build       # tsc → dist/
```

### Optional test suites

- **AKX interop:** `AKX_ENCLAVE_STUB=<path> npm test` drives the production
  `AkxChannelBinder` against the Rust `akx` crate's `enclave_stub`.
- **Live smoke:** `AKX_LIVE_URL=https://<host>/tee_attestation npm test`
  verifies a deployment's epoch binding and generates a real ZK proof through
  the tunnel.

## Releasing

1. Bump `version` in `package.json` and update `CHANGELOG.md`.
2. Commit, then `git tag vX.Y.Z && git push origin vX.Y.Z`.

The `release` workflow refuses a tag that does not match the version, runs
typecheck, `check:deps` and the tests, then packs the tree twice, differing
only in the package name, and publishes
`@input-output-hk/veritee-attestation-verifier` to GitHub Packages and
`@veritee-io/attestation-verifier` to npmjs (public, with npm provenance). It
signs a build-provenance attestation for both tarballs and attaches them and
`SHA256SUMS` to a GitHub Release.

npmjs publishing authenticates through npm trusted publishing (configured on
the package's npmjs settings for this repo and `release.yml`), with the
`NPM_TOKEN` repo secret as a fallback until that is set up. Delete the secret
once trusted publishing works.

Consumers can verify a tarball with:

```sh
gh attestation verify <tgz> --owner input-output-hk
```

`prepack` rebuilds `dist/` from scratch, so `npm pack` from a clean clone
reproduces the published contents.

## License

This project is licensed under [Apache-2.0](LICENSE). By submitting a
contribution, you agree that it is licensed under Apache-2.0, as set out in
section 5 of the license, and that you have the right to submit it.
