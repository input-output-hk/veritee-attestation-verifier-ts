/**
 * @midnight-ntwrk/temenos-attestation-verifier
 *
 * Attestation verification flow for the Midnight proof server running inside
 * a Temenos TEE (Azure Confidential VM, AMD SEV-SNP + vTPM), raw SEV-SNP
 * attestation mode.
 *
 * Entry point for Lace:
 *
 *   const verifier = new AttestationVerifier(deps, config);
 *   const session = await verifier.establishVerifiedSession(onPhase);
 *   const response = await session.prove({ body });
 *
 * Mocked dependencies for integration: import from './mocks' or the
 * `/mocks` subpath export.
 */

export * from './types.js';
export * from './errors.js';
export {
  AttestationVerifier,
  type VerifierDependencies,
  type VerifiedSession,
} from './verifier.js';
export {
  generateNonce,
  RawSnpEvidenceProvider,
  type EvidenceProvider,
  type RawSnpEvidenceProviderOptions,
} from './phases/evidence.js';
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
  extractHclAkPub,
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
  computeExpectedPcr15,
  extendPcr,
  sha256,
  hexToBytes,
  bytesToHex,
} from './pcr15.js';
