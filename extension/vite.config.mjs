import { copyFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import wasm from 'vite-plugin-wasm';
import topLevelAwait from 'vite-plugin-top-level-await';

const dir = path.dirname(fileURLToPath(import.meta.url));

// Copy the static MV3 files (manifest + service worker) into the build output.
const copyExtensionFiles = {
  name: 'copy-extension-files',
  closeBundle() {
    for (const f of ['manifest.json', 'service-worker.js']) {
      copyFileSync(path.join(dir, f), path.join(dir, 'dist', f));
    }
  },
};

export default defineConfig({
  root: dir,
  plugins: [wasm(), topLevelAwait(), copyExtensionFiles],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    target: 'es2022',
    rollupOptions: { input: path.join(dir, 'index.html') },
  },
});
