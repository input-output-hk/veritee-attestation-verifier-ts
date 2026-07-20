// Builds the self-contained Lace simulator page: bundles demo/main.ts (and the
// library's browser-safe mock pipeline) into one IIFE and inlines it into a
// single demo/index.html — no server, no external requests, opens from file://.
import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const dir = path.dirname(fileURLToPath(import.meta.url));

// Resolve the library's NodeNext ".js" import specifiers to their ".ts" sources
// so we can bundle straight from src without a prior tsc build.
const jsToTs = {
  name: 'js-to-ts',
  setup(build) {
    build.onResolve({ filter: /\.js$/ }, (args) => {
      if (!args.path.startsWith('.')) return undefined;
      const abs = path.resolve(args.resolveDir, args.path);
      return { path: abs.replace(/\.js$/, '.ts') };
    });
  },
};

const result = await esbuild.build({
  entryPoints: [path.join(dir, 'main.ts')],
  bundle: true,
  format: 'iife',
  target: 'es2022',
  platform: 'browser',
  write: false,
  logLevel: 'info',
  plugins: [jsToTs],
});

const js = result.outputFiles[0].text;
const template = readFileSync(path.join(dir, 'index.template.html'), 'utf8');
const html = template.replace('<!--BUNDLE-->', `<script>\n${js}\n</script>`);
const out = path.join(dir, 'index.html');
writeFileSync(out, html);
console.log(`Wrote ${out} (${(html.length / 1024).toFixed(1)} KB, self-contained)`);
