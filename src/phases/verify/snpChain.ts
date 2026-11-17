// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import { base64ToBytes, bytesToHex } from '../../pcr15.js';
import type { PemString } from '../../types.js';
import { timingSafeEqual } from './binding.js';
import type { SnpReport } from './snpReport.js';

/**
 * Check 1 — snp-signature-chain: verify the report signature with the VCEK,
 * chain the VCEK to the shipped AMD ARK, and bind the VCEK to the report.
 *
 * Trust model: the report is signed by the VCEK; the VCEK's public key is used
 * only after the report signature verifies. The chain's TRUST ANCHOR is always
 * a certificate shipped in Lace (`amdRootCertificates`) — typically the pinned
 * ARK. The ASK/ARK that arrive in the response bundle are used only as
 * candidate intermediates for path building; they can never serve as a trust
 * anchor, so a forged ASK/ARK cannot root the chain. This lets Lace ship just
 * the ARK (the true root) or both ARK and ASK.
 */

// AMD VCEK extension OIDs (AMD SEV-SNP; see the Warden's amd.rs).
const OID = {
  blSpl: '1.3.6.1.4.1.3704.1.3.1',
  teeSpl: '1.3.6.1.4.1.3704.1.3.2',
  snpSpl: '1.3.6.1.4.1.3704.1.3.3',
  ucodeSpl: '1.3.6.1.4.1.3704.1.3.8',
  hwId: '1.3.6.1.4.1.3704.1.4',
} as const;

let engineReady = false;
function ensurePkijsEngine(): void {
  if (engineReady) return;
  pkijs.setEngine(
    'veritee',
    new pkijs.CryptoEngine({ name: 'veritee', crypto: globalThis.crypto }),
  );
  engineReady = true;
}

/** Splits a PEM bundle into individual DER certificate buffers. */
function pemBundleToDer(pem: string): Uint8Array[] {
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (!blocks) return [];
  return blocks.map((block) =>
    base64ToBytes(block.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')),
  );
}

function parseCert(der: Uint8Array): pkijs.Certificate {
  return pkijs.Certificate.fromBER(der.slice().buffer as ArrayBuffer);
}

/** Parses every certificate in a PEM bundle (leaf first). */
function parseBundle(bundle: PemString): pkijs.Certificate[] {
  return pemBundleToDer(bundle).map((der) => parseCert(der));
}

/** The VCEK is the first certificate in the response bundle. */
export function parseVcekLeaf(vcekBundle: PemString): pkijs.Certificate {
  const certs = parseBundle(vcekBundle);
  if (certs.length === 0) throw new Error('VCEK bundle contains no certificates');
  return certs[0]!;
}

/** Imports the VCEK's P-384 public key for WebCrypto ECDSA verification. */
async function importVcekPublicKey(vcek: pkijs.Certificate): Promise<CryptoKey> {
  const spki = vcek.subjectPublicKeyInfo.toSchema().toBER(false);
  return globalThis.crypto.subtle.importKey(
    'spki',
    spki,
    { name: 'ECDSA', namedCurve: 'P-384' },
    false,
    ['verify'],
  );
}

/** Verifies the SEV-SNP report's ECDSA-P384/SHA-384 signature with the VCEK. */
export async function verifyReportSignature(
  report: SnpReport,
  vcek: pkijs.Certificate,
): Promise<boolean> {
  const key = await importVcekPublicKey(vcek);
  // signedBody and signatureRawRS are already standalone, exact-size copies;
  // the casts satisfy the DOM BufferSource type (they are ArrayBuffer-backed).
  return globalThis.crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-384' },
    key,
    report.signatureRawRS as BufferSource,
    report.signedBody as BufferSource,
  );
}

/**
 * Chains the VCEK to a shipped AMD trust anchor. `intermediates` are the other
 * certificates from the response bundle (typically the ASK/ARK); they are used
 * only for path building — the terminating trust anchor is always one of the
 * shipped `amdRootCertificates`, so a forged intermediate cannot root the chain.
 */
export async function verifyVcekChain(
  vcek: pkijs.Certificate,
  intermediates: pkijs.Certificate[],
  amdRootCertificates: PemString[],
): Promise<boolean> {
  ensurePkijsEngine();
  const anchors = amdRootCertificates.flatMap((pem) => parseBundle(pem));
  if (anchors.length === 0) throw new Error('no shipped AMD ARK certificates configured');

  // Anchors are roots by definition (TRUST_ANCHORS.md: ARK only). pkijs would
  // happily treat any certificate placed in `trustedCerts` as a root, so a
  // misconfiguration that pins an ASK or a VCEK would silently widen the trust
  // decision. Refuse anything that is not a self-signed certificate.
  for (const anchor of anchors) {
    const selfSigned = anchor.subject.isEqual(anchor.issuer) && (await anchor.verify());
    if (!selfSigned) {
      const cn = anchor.subject.typesAndValues.find((t) => t.type === '2.5.4.3')?.value.valueBlock.value;
      throw new Error(
        `configured AMD anchor ${cn ? `'${String(cn)}' ` : ''}is not a self-signed root (only the ARK may be pinned)`,
      );
    }
  }

  const engine = new pkijs.CertificateChainValidationEngine({
    trustedCerts: anchors,
    // Leaf + response intermediates only; the anchors live in trustedCerts.
    certs: [vcek, ...intermediates],
  });
  const result = await engine.verify();
  return result.result === true;
}

/**
 * Binds the VCEK to the report: its TCB SPL extensions must equal the report's
 * reported_tcb, and its HWID must equal the report's chip_id.
 */
export function verifyVcekReportBinding(
  vcek: pkijs.Certificate,
  report: SnpReport,
): { ok: boolean; detail: string } {
  const byOid = new Map<string, Uint8Array>();
  for (const ext of vcek.extensions ?? []) {
    byOid.set(ext.extnID, new Uint8Array(ext.extnValue.valueBlock.valueHexView));
  }

  const readInt = (oid: string): number | null => {
    const raw = byOid.get(oid);
    if (!raw) return null;
    const asn = asn1js.fromBER(raw);
    if (asn.offset === -1 || !(asn.result instanceof asn1js.Integer)) return null;
    return asn.result.valueBlock.valueDec;
  };
  const readOctets = (oid: string): Uint8Array | null => {
    const raw = byOid.get(oid);
    if (!raw) return null;
    const asn = asn1js.fromBER(raw);
    if (asn.offset !== -1 && asn.result instanceof asn1js.OctetString) {
      return new Uint8Array(asn.result.valueBlock.valueHexView);
    }
    // Older VCEKs place the HWID bytes directly in extnValue.
    return raw;
  };

  const tcb = report.reportedTcb;
  const spls: Array<[string, number | null, number]> = [
    ['blSPL', readInt(OID.blSpl), tcb.bootloader],
    ['teeSPL', readInt(OID.teeSpl), tcb.tee],
    ['snpSPL', readInt(OID.snpSpl), tcb.snp],
    ['ucodeSPL', readInt(OID.ucodeSpl), tcb.microcode],
  ];
  for (const [name, got, expected] of spls) {
    if (got === null) return { ok: false, detail: `VCEK missing ${name} extension` };
    if (got !== expected) {
      return { ok: false, detail: `VCEK ${name}=${got} != report reported_tcb ${expected}` };
    }
  }

  const hwid = readOctets(OID.hwId);
  if (!hwid) return { ok: false, detail: 'VCEK missing HWID extension' };
  const chipPrefix = report.chipId.subarray(0, hwid.length);
  if (!timingSafeEqual(hwid, chipPrefix)) {
    return { ok: false, detail: `VCEK HWID ${bytesToHex(hwid)} != report chip_id prefix` };
  }
  return { ok: true, detail: 'VCEK TCB SPLs and HWID match the report' };
}

/** Runs the full check 1: report signature → VCEK → shipped ARK → binding. */
export async function verifySnpSignatureChain(
  report: SnpReport,
  vcekBundle: PemString,
  amdRootCertificates: PemString[],
): Promise<{ ok: boolean; detail: string }> {
  let certs: pkijs.Certificate[];
  try {
    certs = parseBundle(vcekBundle);
  } catch (e) {
    return { ok: false, detail: `VCEK parse failed: ${(e as Error).message}` };
  }
  if (certs.length === 0) return { ok: false, detail: 'VCEK bundle contains no certificates' };
  const vcek = certs[0]!;
  const intermediates = certs.slice(1); // response ASK/ARK — path-building only

  if (!(await verifyReportSignature(report, vcek))) {
    return { ok: false, detail: 'SNP report signature is invalid under the VCEK' };
  }

  const binding = verifyVcekReportBinding(vcek, report);
  if (!binding.ok) return binding;

  let chained: boolean;
  try {
    chained = await verifyVcekChain(vcek, intermediates, amdRootCertificates);
  } catch (e) {
    return { ok: false, detail: `VCEK chain validation failed: ${(e as Error).message}` };
  }
  if (!chained) {
    return {
      ok: false,
      detail: 'VCEK does not chain to a shipped AMD trust anchor (is the right product ARK shipped?)',
    };
  }
  return { ok: true, detail: 'report signed by VCEK; VCEK chains to a shipped AMD anchor; HWID/TCB bound' };
}
