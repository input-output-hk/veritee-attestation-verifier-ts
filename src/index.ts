// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * @input-output-hk/veritee-attestation-verifier
 *
 * Attestation verification flow for the Midnight proof server running inside
 * a Veritee TEE (Azure Confidential VM, AMD SEV-SNP + vTPM), raw SEV-SNP
 * attestation mode.
 *
 * Entry point for Lace:
 *
 *   const verifier = new AttestationVerifier(deps, config);
 *   const session = await verifier.establishVerifiedSession(onPhase);
 *   const response = await session.prove({ body });
 *
 * Local attestation entry point (pinned measurements, no Warden):
 *
 *   const verifier = new LocalAttestationVerifier(deps, config);
 *   const session = await verifier.establishLocalSession(pin, onPhase);
 *   const response = await session.prove({ body });
 *
 * Mocked dependencies for integration: import from './mocks' or the
 * `/mocks` subpath export.
 */

export * from './types.js';
export * from './errors.js';
export { requireHostname, requireHttpsUrl } from './url.js';
export {
  AMD_ARK_GENOA,
  AMD_ARK_MILAN,
  AMD_ARK_SHA256,
  AMD_ROOT_CERTIFICATES,
} from './amd/anchors.js';
export {
  AttestationVerifier,
  type VerifierDependencies,
  type VerifiedSession,
} from './verifier.js';
export {
  LocalAttestationVerifier,
  LOCAL_ATTESTATION_PHASES,
  type LocalAttestationDependencies,
  type LocalAttestationConfig,
  type LocalAttestationReport,
  type LocalAttestationSession,
} from './localAttestationVerifier.js';
export {
  expectedValuesFromPin,
  PCR12_CLEAN_BOOT,
  PIN_REQUIRED_PCR_INDICES,
  type LocalMeasurementPin,
} from './localMeasurementPin.js';
export {
  generateNonce,
  parseAttestationJsonWire,
  parseRawSnpWireResponse,
  RawSnpEvidenceProvider,
  type AttestationJsonWire,
  type EvidenceProvider,
  type RawSnpEvidenceProviderOptions,
  type RawSnpWireResponse,
} from './phases/evidence.js';
export {
  AkxEvidenceProvider,
  type AkxEvidenceProviderOptions,
} from './phases/evidence/akxEvidenceProvider.js';
export type { LedgerClient } from './phases/expectedValues.js';
export {
  RealLedgerClient,
  type RealLedgerClientOptions,
} from './phases/ledger/realLedgerClient.js';
export {
  GraphQlContractStateSource,
  decodeLedgerFromStateHex,
  type ContractStateSource,
  type GraphQlContractStateSourceOptions,
} from './phases/ledger/contractState.js';
export {
  CONTRACT_ADDRESS_RE,
  decodePointerFromStateHex,
  type PointerState,
} from './phases/ledger/pointer.js';
export {
  toMeasurementRecord,
  readApplicationId,
  extractPcrs,
  type DecodedLedger,
  type AttestationEntry,
  type RevocationEntry,
} from './phases/ledger/decode.js';
export type { LocalVerifier } from './phases/localVerify.js';
export { RealLocalVerifier } from './phases/verify/realLocalVerifier.js';
export {
  parseSnpReport,
  SNP_REPORT_SIZE,
  type SnpReport,
  type TcbVersion,
} from './phases/verify/snpReport.js';
export {
  verifyReportDataBinding,
  verifyNonceFreshness,
  verifyEpochKeyBinding,
  extractHclAkPub,
  AKX_EPOCH_ATTESTATION_NONCE,
  type HclAkPub,
} from './phases/verify/binding.js';
export { verifySnpSignatureChain } from './phases/verify/snpChain.js';
export { verifyReportFieldsVsRecord } from './phases/verify/reportFields.js';
export {
  parseTpmsAttest,
  parseTpmtSignature,
  parsePcrDigests,
  importAkPublicKey,
  verifyTpmQuoteSignature,
  verifyPcrBank,
  bitmapToIndices,
  type TpmsAttest,
  type TpmtSignature,
} from './phases/verify/tpmQuote.js';
export type { WardenClient } from './phases/warden.js';
export {
  RealWardenClient,
  type RealWardenClientOptions,
} from './phases/warden/realWardenClient.js';
export type { ChannelBinder } from './phases/channel.js';
export {
  NodeTlsChannelBinder,
  type NodeTlsChannelBinderOptions,
} from './phases/channel/nodeTlsChannelBinder.js';
export {
  AkxChannelBinder,
  type AkxChannelBinderOptions,
} from './phases/channel/akxChannelBinder.js';
export * as akx from './akx/index.js';
export {
  computeExpectedPcr15,
  TLS_SPKI_EVIDENCE_DOMAIN,
  extendPcr,
  sha256,
  hexToBytes,
  bytesToHex,
  base64ToBytes,
  bytesToBase64,
} from './pcr15.js';
