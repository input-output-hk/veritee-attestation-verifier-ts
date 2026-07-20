import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import { bytesToHex } from '../../pcr15.js';
import type { PemString } from '../../types.js';
import { timingSafeEqual } from './binding.js';
import type { SnpReport } from './snpReport.js';

/**
 * Check 1 — snp-signature-chain: verify the report signature with the VCEK,
 * chain the VCEK to the shipped AMD ARK/ASK, and bind the VCEK to the report.
 * The response VCEK is trusted ONLY as a leaf; the ASK/ARK come from Lace.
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
    'temenos',
    new pkijs.CryptoEngine({ name: 'temenos', crypto: globalThis.crypto }),
  );
  engineReady = true;
}

/** Splits a PEM bundle into individual DER certificate buffers. */
function pemBundleToDer(pem: string): Uint8Array[] {
  const blocks = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (!blocks) return [];
  return blocks.map((block) => {
    const b64 = block.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  });
}

function parseCert(der: Uint8Array): pkijs.Certificate {
  return pkijs.Certificate.fromBER(der.slice().buffer as ArrayBuffer);
}

/** The VCEK is the first certificate in the response bundle. */
export function parseVcekLeaf(vcekBundle: PemString): pkijs.Certificate {
  const ders = pemBundleToDer(vcekBundle);
  if (ders.length === 0) throw new Error('VCEK bundle contains no certificates');
  return parseCert(ders[0]!);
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
  return globalThis.crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-384' },
    key,
    report.signatureRawRS.slice().buffer,
    report.signedBody.slice().buffer,
  );
}

/** Chains the VCEK to the shipped AMD ARK/ASK trust anchors. */
export async function verifyVcekChain(
  vcek: pkijs.Certificate,
  amdRootCertificates: PemString[],
): Promise<boolean> {
  ensurePkijsEngine();
  const anchors = amdRootCertificates
    .flatMap((pem) => pemBundleToDer(pem))
    .map((der) => parseCert(der));
  if (anchors.length === 0) throw new Error('no shipped AMD ARK/ASK certificates configured');

  const engine = new pkijs.CertificateChainValidationEngine({
    trustedCerts: anchors,
    // The leaf plus the shipped anchors form the candidate chain; the engine
    // roots it at a trusted ARK. The response's own ASK/ARK are never used.
    certs: [vcek, ...anchors],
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

/** Runs the full check 1: report signature → VCEK → shipped ARK/ASK → binding. */
export async function verifySnpSignatureChain(
  report: SnpReport,
  vcekBundle: PemString,
  amdRootCertificates: PemString[],
): Promise<{ ok: boolean; detail: string }> {
  let vcek: pkijs.Certificate;
  try {
    vcek = parseVcekLeaf(vcekBundle);
  } catch (e) {
    return { ok: false, detail: `VCEK parse failed: ${(e as Error).message}` };
  }

  if (!(await verifyReportSignature(report, vcek))) {
    return { ok: false, detail: 'SNP report signature is invalid under the VCEK' };
  }

  const binding = verifyVcekReportBinding(vcek, report);
  if (!binding.ok) return binding;

  let chained: boolean;
  try {
    chained = await verifyVcekChain(vcek, amdRootCertificates);
  } catch (e) {
    return { ok: false, detail: `VCEK chain validation failed: ${(e as Error).message}` };
  }
  if (!chained) {
    return { ok: false, detail: 'VCEK does not chain to a shipped AMD ARK/ASK' };
  }
  return { ok: true, detail: 'report signed by VCEK; VCEK chains to shipped ARK/ASK; HWID/TCB bound' };
}
