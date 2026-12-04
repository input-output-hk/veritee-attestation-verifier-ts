# Demo: wallet UI simulator

```sh
npm run demo
```

This bundles the browser-safe **mocked** pipeline into a single self-contained
`demo/index.html` (all JS inlined, no server, no network). Open the file
directly in a browser.

The page shows how the flow looks from a wallet:

- a config pane and a **Prove** button on the left;
- the six phases executing on the right, with per-phase timing and the nine
  local checks expanded under `verify-locally`;
- toggles to inject failures (revoked registration, a failing check, Warden
  rejection, channel-binding failure).

It only uses the mock path, so none of the Node/WASM dependencies (pkijs,
compact-runtime, undici) are bundled.
