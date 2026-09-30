#!/usr/bin/env node
// Fails when a source file imports a package that package.json does not
// declare. asn1js used to reach us only as a transitive dependency of pkijs
// (Lace review L4) — a lockfile change upstream would have broken the SNP
// chain check silently. Static and dynamic imports are both checked; Node
// builtins (`node:*` or bare builtin names) and relative paths are ignored.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { join, relative } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const declared = new Set([
  ...Object.keys(pkg.dependencies ?? {}),
  ...Object.keys(pkg.peerDependencies ?? {}),
  ...Object.keys(pkg.optionalDependencies ?? {}),
]);
const builtins = new Set(builtinModules);

const SPECIFIER = /(?:from\s*|import\s*\(\s*)['"]([^'"]+)['"]/g;

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (/\.(ts|js|mjs)$/.test(name) && !name.endsWith('.d.ts')) yield p;
  }
}

function packageOf(specifier) {
  if (specifier.startsWith('.') || specifier.startsWith('/') || specifier.startsWith('node:')) return null;
  const parts = specifier.split('/');
  const name = specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
  return builtins.has(name) ? null : name;
}

const problems = [];
for (const file of walk(join(root, 'src'))) {
  const text = readFileSync(file, 'utf8');
  for (const m of text.matchAll(SPECIFIER)) {
    const name = packageOf(m[1]);
    if (name && !declared.has(name)) problems.push(`${relative(root, file)}: '${m[1]}' → ${name} is not in dependencies`);
  }
}

if (problems.length) {
  console.error('Undeclared imports:\n  ' + [...new Set(problems)].join('\n  '));
  process.exit(1);
}
console.log(`check-deps: all bare imports under src/ are declared (${declared.size} deps)`);
