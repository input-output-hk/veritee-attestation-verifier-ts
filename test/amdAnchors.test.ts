// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as pkijs from 'pkijs';
import { describe, expect, it } from 'vitest';
import {
  AMD_ARK_GENOA,
  AMD_ARK_MILAN,
  AMD_ARK_SHA256,
  AMD_ROOT_CERTIFICATES,
  parseSnpReport,
  verifySnpSignatureChain,
} from '../src/index.js';

pkijs.setEngine('test', new pkijs.CryptoEngine({ name: 'test', crypto: globalThis.crypto }));

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

function derOf(pem: string): Uint8Array {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}
function certOf(pem: string): pkijs.Certificate {
  return pkijs.Certificate.fromBER(derOf(pem).slice().buffer as ArrayBuffer);
}
function cn(name: pkijs.RelativeDistinguishedNames): string {
  // 2.5.4.3 = commonName
  return name.typesAndValues.find((t) => t.type === '2.5.4.3')?.value.valueBlock.value ?? '';
}
async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', bytes.slice().buffer as ArrayBuffer);
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join('');
}

const ANCHORS = [
  { product: 'Milan' as const, pem: AMD_ARK_MILAN, cn: 'ARK-Milan' },
  { product: 'Genoa' as const, pem: AMD_ARK_GENOA, cn: 'ARK-Genoa' },
];

describe('AMD trust anchors (TRUST_ANCHORS.md)', () => {
  it.each(ANCHORS)('$product: one clean PEM block, no stray escapes', ({ pem }) => {
    expect(pem.match(PEM_BLOCK)).toHaveLength(1);
    expect(pem.startsWith('-----BEGIN CERTIFICATE-----\n')).toBe(true);
    expect(pem.endsWith('-----END CERTIFICATE-----\n')).toBe(true);
    expect(pem).not.toContain('\\n'); // the literal-backslash artifact of the old copies
    expect(pem).not.toMatch(/\n\n/);
    expect(pem).not.toMatch(/\r/);
  });

  it.each(ANCHORS)('$product: parses, is self-signed, and its signature verifies', async ({ pem, cn: expected }) => {
    const cert = certOf(pem);
    expect(cn(cert.subject)).toBe(expected);
    expect(cert.subject.isEqual(cert.issuer)).toBe(true);
    // Self-signature: verify with no issuer certificate (pkijs uses the cert's own key).
    expect(await cert.verify()).toBe(true);
    // It is a CA and it is AMD's.
    const basicConstraints = cert.extensions?.find((e) => e.extnID === '2.5.29.19');
    expect(basicConstraints?.critical).toBe(true);
    expect(cert.subject.typesAndValues.find((t) => t.type === '2.5.4.10')?.value.valueBlock.value).toBe(
      'Advanced Micro Devices',
    );
  });

  it.each(ANCHORS)('$product: DER SHA-256 matches the fingerprint recorded from AMD KDS', async ({ pem, product }) => {
    expect(AMD_ARK_SHA256[product]).toMatch(/^[0-9a-f]{64}$/);
    expect(await sha256Hex(derOf(pem))).toBe(AMD_ARK_SHA256[product]);
  });

  it('AMD_ROOT_CERTIFICATES is exactly the two ARKs, and no ASK', () => {
    expect([...AMD_ROOT_CERTIFICATES]).toEqual([AMD_ARK_MILAN, AMD_ARK_GENOA]);
    for (const pem of AMD_ROOT_CERTIFICATES) {
      expect(cn(certOf(pem).subject)).toMatch(/^ARK-/);
    }
  });
});

// ---------------------------------------------------------------------------
// The anchors against real evidence: a live Milan VCEK chain.
// ---------------------------------------------------------------------------

const tee = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/tee_attestation.json', import.meta.url)), 'utf8'),
) as { attestation: { evidence: { report: string; vcek: string } } };
const report = parseSnpReport(Uint8Array.from(atob(tee.attestation.evidence.report), (c) => c.charCodeAt(0)));
const vcekBundle = tee.attestation.evidence.vcek;

describe('AMD trust anchors against live Milan evidence', () => {
  it('the bundle carries an ASK whose issuer is our pinned ARK-Milan', () => {
    const certs = (vcekBundle.match(PEM_BLOCK) ?? []).map(certOf);
    expect(certs.length).toBeGreaterThanOrEqual(2);
    const ask = certs[1]!;
    expect(cn(ask.subject)).toBe('SEV-Milan');
    expect(ask.issuer.isEqual(certOf(AMD_ARK_MILAN).subject)).toBe(true);
  });

  it('chains under ARK-Milan alone and under AMD_ROOT_CERTIFICATES', async () => {
    expect((await verifySnpSignatureChain(report, vcekBundle, [AMD_ARK_MILAN])).ok).toBe(true);
    expect((await verifySnpSignatureChain(report, vcekBundle, [...AMD_ROOT_CERTIFICATES])).ok).toBe(true);
  });

  it('does not chain under ARK-Genoa alone (wrong product line)', async () => {
    const r = await verifySnpSignatureChain(report, vcekBundle, [AMD_ARK_GENOA]);
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/chain/);
  });
});
