import * as __compactRuntime from '@midnight-ntwrk/compact-runtime';
__compactRuntime.checkRuntimeVersion('0.21.0');

export var PcrBank;
(function (PcrBank) {
  PcrBank[PcrBank['sha256'] = 0] = 'sha256';
  PcrBank[PcrBank['reserved'] = 1] = 'reserved';
})(PcrBank || (PcrBank = {}));

export var PcrProfile;
(function (PcrProfile) {
  PcrProfile[PcrProfile['azure_cvm'] = 0] = 'azure_cvm';
  PcrProfile[PcrProfile['reserved'] = 1] = 'reserved';
})(PcrProfile || (PcrProfile = {}));

export var OsAttestationMode;
(function (OsAttestationMode) {
  OsAttestationMode[OsAttestationMode['maa'] = 0] = 'maa';
  OsAttestationMode[OsAttestationMode['raw_sev_snp'] = 1] = 'raw_sev_snp';
})(OsAttestationMode || (OsAttestationMode = {}));

export var OsAcceptance;
(function (OsAcceptance) {
  OsAcceptance[OsAcceptance['dev_signature_verified'] = 0] = 'dev_signature_verified';
  OsAcceptance[OsAcceptance['warden_reproduced'] = 1] = 'warden_reproduced';
})(OsAcceptance || (OsAcceptance = {}));

const _descriptor_0 = new __compactRuntime.CompactTypeUnsignedInteger(18446744073709551615n, 8);

const _descriptor_1 = new __compactRuntime.CompactTypeUnsignedInteger(4294967295n, 4);

const _descriptor_2 = new __compactRuntime.CompactTypeBytes(32);

class _Anchor_0 {
  alignment() {
    return _descriptor_1.alignment().concat(_descriptor_2.alignment().concat(_descriptor_0.alignment().concat(_descriptor_0.alignment().concat(_descriptor_0.alignment()))));
  }
  fromValue(value_0) {
    return {
      version: _descriptor_1.fromValue(value_0),
      root: _descriptor_2.fromValue(value_0),
      batch_start: _descriptor_0.fromValue(value_0),
      batch_end: _descriptor_0.fromValue(value_0),
      count: _descriptor_0.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_1.toValue(value_0.version).concat(_descriptor_2.toValue(value_0.root).concat(_descriptor_0.toValue(value_0.batch_start).concat(_descriptor_0.toValue(value_0.batch_end).concat(_descriptor_0.toValue(value_0.count)))));
  }
}

const _descriptor_3 = new _Anchor_0();

const _descriptor_4 = __compactRuntime.CompactTypeBoolean;

class _Revocation_0 {
  alignment() {
    return _descriptor_1.alignment().concat(_descriptor_2.alignment().concat(_descriptor_0.alignment()));
  }
  fromValue(value_0) {
    return {
      version: _descriptor_1.fromValue(value_0),
      registration_id: _descriptor_2.fromValue(value_0),
      revoked_at: _descriptor_0.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_1.toValue(value_0.version).concat(_descriptor_2.toValue(value_0.registration_id).concat(_descriptor_0.toValue(value_0.revoked_at)));
  }
}

const _descriptor_5 = new _Revocation_0();

const _descriptor_6 = new __compactRuntime.CompactTypeBytes(16384);

const _descriptor_7 = new __compactRuntime.CompactTypeBytes(224);

const _descriptor_8 = new __compactRuntime.CompactTypeBytes(1024);

class _Attestation_0 {
  alignment() {
    return _descriptor_1.alignment().concat(_descriptor_6.alignment().concat(_descriptor_7.alignment().concat(_descriptor_2.alignment().concat(_descriptor_2.alignment().concat(_descriptor_2.alignment().concat(_descriptor_0.alignment().concat(_descriptor_8.alignment().concat(_descriptor_2.alignment()))))))));
  }
  fromValue(value_0) {
    return {
      version: _descriptor_1.fromValue(value_0),
      attestation: _descriptor_6.fromValue(value_0),
      extra_pcrs: _descriptor_7.fromValue(value_0),
      maa_hash: _descriptor_2.fromValue(value_0),
      pcrs_hash: _descriptor_2.fromValue(value_0),
      application_root_hash: _descriptor_2.fromValue(value_0),
      issued_at: _descriptor_0.fromValue(value_0),
      app_details: _descriptor_8.fromValue(value_0),
      app_hash: _descriptor_2.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_1.toValue(value_0.version).concat(_descriptor_6.toValue(value_0.attestation).concat(_descriptor_7.toValue(value_0.extra_pcrs).concat(_descriptor_2.toValue(value_0.maa_hash).concat(_descriptor_2.toValue(value_0.pcrs_hash).concat(_descriptor_2.toValue(value_0.application_root_hash).concat(_descriptor_0.toValue(value_0.issued_at).concat(_descriptor_8.toValue(value_0.app_details).concat(_descriptor_2.toValue(value_0.app_hash)))))))));
  }
}

const _descriptor_9 = new _Attestation_0();

const _descriptor_10 = new __compactRuntime.CompactTypeEnum(1, 1);

const _descriptor_11 = new __compactRuntime.CompactTypeEnum(1, 1);

const _descriptor_12 = new __compactRuntime.CompactTypeEnum(1, 1);

const _descriptor_13 = new __compactRuntime.CompactTypeEnum(1, 1);

class _OsRelease_0 {
  alignment() {
    return _descriptor_1.alignment().concat(_descriptor_2.alignment().concat(_descriptor_2.alignment().concat(_descriptor_2.alignment().concat(_descriptor_10.alignment().concat(_descriptor_11.alignment().concat(_descriptor_12.alignment().concat(_descriptor_13.alignment().concat(_descriptor_2.alignment()))))))));
  }
  fromValue(value_0) {
    return {
      version: _descriptor_1.fromValue(value_0),
      release_version: _descriptor_2.fromValue(value_0),
      raw_disk_sha256: _descriptor_2.fromValue(value_0),
      pcr4: _descriptor_2.fromValue(value_0),
      pcr4_bank: _descriptor_10.fromValue(value_0),
      pcr4_profile: _descriptor_11.fromValue(value_0),
      attestation_mode: _descriptor_12.fromValue(value_0),
      acceptance: _descriptor_13.fromValue(value_0),
      evidence_digest: _descriptor_2.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_1.toValue(value_0.version).concat(_descriptor_2.toValue(value_0.release_version).concat(_descriptor_2.toValue(value_0.raw_disk_sha256).concat(_descriptor_2.toValue(value_0.pcr4).concat(_descriptor_10.toValue(value_0.pcr4_bank).concat(_descriptor_11.toValue(value_0.pcr4_profile).concat(_descriptor_12.toValue(value_0.attestation_mode).concat(_descriptor_13.toValue(value_0.acceptance).concat(_descriptor_2.toValue(value_0.evidence_digest)))))))));
  }
}

const _descriptor_14 = new _OsRelease_0();

class _ZswapCoinPublicKey_0 {
  alignment() {
    return _descriptor_2.alignment();
  }
  fromValue(value_0) {
    return {
      bytes: _descriptor_2.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_2.toValue(value_0.bytes);
  }
}

const _descriptor_15 = new _ZswapCoinPublicKey_0();

class _Either_0 {
  alignment() {
    return _descriptor_4.alignment().concat(_descriptor_2.alignment().concat(_descriptor_2.alignment()));
  }
  fromValue(value_0) {
    return {
      is_left: _descriptor_4.fromValue(value_0),
      left: _descriptor_2.fromValue(value_0),
      right: _descriptor_2.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_4.toValue(value_0.is_left).concat(_descriptor_2.toValue(value_0.left).concat(_descriptor_2.toValue(value_0.right)));
  }
}

const _descriptor_16 = new _Either_0();

const _descriptor_17 = new __compactRuntime.CompactTypeUnsignedInteger(340282366920938463463374607431768211455n, 16);

class _ContractAddress_0 {
  alignment() {
    return _descriptor_2.alignment();
  }
  fromValue(value_0) {
    return {
      bytes: _descriptor_2.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_2.toValue(value_0.bytes);
  }
}

const _descriptor_18 = new _ContractAddress_0();

class _UserAddress_0 {
  alignment() {
    return _descriptor_2.alignment();
  }
  fromValue(value_0) {
    return {
      bytes: _descriptor_2.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_2.toValue(value_0.bytes);
  }
}

const _descriptor_19 = new _UserAddress_0();

class _Either_1 {
  alignment() {
    return _descriptor_4.alignment().concat(_descriptor_18.alignment().concat(_descriptor_19.alignment()));
  }
  fromValue(value_0) {
    return {
      is_left: _descriptor_4.fromValue(value_0),
      left: _descriptor_18.fromValue(value_0),
      right: _descriptor_19.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_4.toValue(value_0.is_left).concat(_descriptor_18.toValue(value_0.left).concat(_descriptor_19.toValue(value_0.right)));
  }
}

const _descriptor_20 = new _Either_1();

class _Maybe_0 {
  alignment() {
    return _descriptor_4.alignment().concat(_descriptor_20.alignment());
  }
  fromValue(value_0) {
    return {
      is_some: _descriptor_4.fromValue(value_0),
      value: _descriptor_20.fromValue(value_0)
    }
  }
  toValue(value_0) {
    return _descriptor_4.toValue(value_0.is_some).concat(_descriptor_20.toValue(value_0.value));
  }
}

const _descriptor_21 = new _Maybe_0();

const _descriptor_22 = new __compactRuntime.CompactTypeUnsignedInteger(255n, 1);

export class Contract {
  witnesses;
  constructor(...args_0) {
    if (args_0.length !== 1) {
      throw new __compactRuntime.CompactError(`Contract constructor: expected 1 argument, received ${args_0.length}`);
    }
    const witnesses_0 = args_0[0];
    if (typeof(witnesses_0) !== 'object') {
      throw new __compactRuntime.CompactError('first (witnesses) argument to Contract constructor is not an object');
    }
    this.witnesses = witnesses_0;
    this.circuits = {
      put: async (...args_1) => {
        if (args_1.length !== 3) {
          throw new __compactRuntime.CompactError(`put: expected 3 arguments (as invoked from Typescript), received ${args_1.length}`);
        }
        const contextOrig_0 = args_1[0];
        const id_0 = args_1[1];
        const att_0 = args_1[2];
        if (!(typeof(contextOrig_0) === 'object' && contextOrig_0.callContext.currentQueryContext != undefined)) {
          __compactRuntime.typeError('put',
                                     'argument 1 (as invoked from Typescript)',
                                     'attestation.compact line 143 char 1',
                                     'CircuitContext',
                                     contextOrig_0)
        }
        if (!(id_0.buffer instanceof ArrayBuffer && id_0.BYTES_PER_ELEMENT === 1 && id_0.length === 32)) {
          __compactRuntime.typeError('put',
                                     'argument 1 (argument 2 as invoked from Typescript)',
                                     'attestation.compact line 143 char 1',
                                     'Bytes<32>',
                                     id_0)
        }
        if (!(typeof(att_0) === 'object' && typeof(att_0.version) === 'bigint' && att_0.version >= 0n && att_0.version <= 4294967295n && att_0.attestation.buffer instanceof ArrayBuffer && att_0.attestation.BYTES_PER_ELEMENT === 1 && att_0.attestation.length === 16384 && att_0.extra_pcrs.buffer instanceof ArrayBuffer && att_0.extra_pcrs.BYTES_PER_ELEMENT === 1 && att_0.extra_pcrs.length === 224 && att_0.maa_hash.buffer instanceof ArrayBuffer && att_0.maa_hash.BYTES_PER_ELEMENT === 1 && att_0.maa_hash.length === 32 && att_0.pcrs_hash.buffer instanceof ArrayBuffer && att_0.pcrs_hash.BYTES_PER_ELEMENT === 1 && att_0.pcrs_hash.length === 32 && att_0.application_root_hash.buffer instanceof ArrayBuffer && att_0.application_root_hash.BYTES_PER_ELEMENT === 1 && att_0.application_root_hash.length === 32 && typeof(att_0.issued_at) === 'bigint' && att_0.issued_at >= 0n && att_0.issued_at <= 18446744073709551615n && att_0.app_details.buffer instanceof ArrayBuffer && att_0.app_details.BYTES_PER_ELEMENT === 1 && att_0.app_details.length === 1024 && att_0.app_hash.buffer instanceof ArrayBuffer && att_0.app_hash.BYTES_PER_ELEMENT === 1 && att_0.app_hash.length === 32)) {
          __compactRuntime.typeError('put',
                                     'argument 2 (argument 3 as invoked from Typescript)',
                                     'attestation.compact line 143 char 1',
                                     'struct Attestation<version: Uint<0..4294967296>, attestation: Bytes<16384>, extra_pcrs: Bytes<224>, maa_hash: Bytes<32>, pcrs_hash: Bytes<32>, application_root_hash: Bytes<32>, issued_at: Uint<0..18446744073709551616>, app_details: Bytes<1024>, app_hash: Bytes<32>>',
                                     att_0)
        }
        const context = __compactRuntime.copyCircuitContext(contextOrig_0);
        const partialProofData = {
          input: {
            value: _descriptor_2.toValue(id_0).concat(_descriptor_9.toValue(att_0)),
            alignment: _descriptor_2.alignment().concat(_descriptor_9.alignment())
          },
          output: undefined,
          publicTranscript: [],
          privateTranscriptOutputs: []
        };
        const result_0 = await this._put_0(context,
                                           partialProofData,
                                           id_0,
                                           att_0);
        partialProofData.output = { value: [], alignment: [] };
        __compactRuntime.finalizeCallProofData(context, partialProofData);
        return { result: result_0, context: context, gasCost: context.callContext.currentGasCost };
      },
      put_os_release: async (...args_1) => {
        if (args_1.length !== 3) {
          throw new __compactRuntime.CompactError(`put_os_release: expected 3 arguments (as invoked from Typescript), received ${args_1.length}`);
        }
        const contextOrig_0 = args_1[0];
        const os_key_0 = args_1[1];
        const release_0 = args_1[2];
        if (!(typeof(contextOrig_0) === 'object' && contextOrig_0.callContext.currentQueryContext != undefined)) {
          __compactRuntime.typeError('put_os_release',
                                     'argument 1 (as invoked from Typescript)',
                                     'attestation.compact line 148 char 1',
                                     'CircuitContext',
                                     contextOrig_0)
        }
        if (!(os_key_0.buffer instanceof ArrayBuffer && os_key_0.BYTES_PER_ELEMENT === 1 && os_key_0.length === 32)) {
          __compactRuntime.typeError('put_os_release',
                                     'argument 1 (argument 2 as invoked from Typescript)',
                                     'attestation.compact line 148 char 1',
                                     'Bytes<32>',
                                     os_key_0)
        }
        if (!(typeof(release_0) === 'object' && typeof(release_0.version) === 'bigint' && release_0.version >= 0n && release_0.version <= 4294967295n && release_0.release_version.buffer instanceof ArrayBuffer && release_0.release_version.BYTES_PER_ELEMENT === 1 && release_0.release_version.length === 32 && release_0.raw_disk_sha256.buffer instanceof ArrayBuffer && release_0.raw_disk_sha256.BYTES_PER_ELEMENT === 1 && release_0.raw_disk_sha256.length === 32 && release_0.pcr4.buffer instanceof ArrayBuffer && release_0.pcr4.BYTES_PER_ELEMENT === 1 && release_0.pcr4.length === 32 && typeof(release_0.pcr4_bank) === 'number' && release_0.pcr4_bank >= 0 && release_0.pcr4_bank <= 1 && typeof(release_0.pcr4_profile) === 'number' && release_0.pcr4_profile >= 0 && release_0.pcr4_profile <= 1 && typeof(release_0.attestation_mode) === 'number' && release_0.attestation_mode >= 0 && release_0.attestation_mode <= 1 && typeof(release_0.acceptance) === 'number' && release_0.acceptance >= 0 && release_0.acceptance <= 1 && release_0.evidence_digest.buffer instanceof ArrayBuffer && release_0.evidence_digest.BYTES_PER_ELEMENT === 1 && release_0.evidence_digest.length === 32)) {
          __compactRuntime.typeError('put_os_release',
                                     'argument 2 (argument 3 as invoked from Typescript)',
                                     'attestation.compact line 148 char 1',
                                     'struct OsRelease<version: Uint<0..4294967296>, release_version: Bytes<32>, raw_disk_sha256: Bytes<32>, pcr4: Bytes<32>, pcr4_bank: Enum<PcrBank, sha256, reserved>, pcr4_profile: Enum<PcrProfile, azure_cvm, reserved>, attestation_mode: Enum<OsAttestationMode, maa, raw_sev_snp>, acceptance: Enum<OsAcceptance, dev_signature_verified, warden_reproduced>, evidence_digest: Bytes<32>>',
                                     release_0)
        }
        const context = __compactRuntime.copyCircuitContext(contextOrig_0);
        const partialProofData = {
          input: {
            value: _descriptor_2.toValue(os_key_0).concat(_descriptor_14.toValue(release_0)),
            alignment: _descriptor_2.alignment().concat(_descriptor_14.alignment())
          },
          output: undefined,
          publicTranscript: [],
          privateTranscriptOutputs: []
        };
        const result_0 = await this._put_os_release_0(context,
                                                      partialProofData,
                                                      os_key_0,
                                                      release_0);
        partialProofData.output = { value: [], alignment: [] };
        __compactRuntime.finalizeCallProofData(context, partialProofData);
        return { result: result_0, context: context, gasCost: context.callContext.currentGasCost };
      },
      qualify_os_release: async (...args_1) => {
        if (args_1.length !== 4) {
          throw new __compactRuntime.CompactError(`qualify_os_release: expected 4 arguments (as invoked from Typescript), received ${args_1.length}`);
        }
        const contextOrig_0 = args_1[0];
        const os_key_0 = args_1[1];
        const expected_0 = args_1[2];
        const evidence_0 = args_1[3];
        if (!(typeof(contextOrig_0) === 'object' && contextOrig_0.callContext.currentQueryContext != undefined)) {
          __compactRuntime.typeError('qualify_os_release',
                                     'argument 1 (as invoked from Typescript)',
                                     'attestation.compact line 158 char 1',
                                     'CircuitContext',
                                     contextOrig_0)
        }
        if (!(os_key_0.buffer instanceof ArrayBuffer && os_key_0.BYTES_PER_ELEMENT === 1 && os_key_0.length === 32)) {
          __compactRuntime.typeError('qualify_os_release',
                                     'argument 1 (argument 2 as invoked from Typescript)',
                                     'attestation.compact line 158 char 1',
                                     'Bytes<32>',
                                     os_key_0)
        }
        if (!(expected_0.buffer instanceof ArrayBuffer && expected_0.BYTES_PER_ELEMENT === 1 && expected_0.length === 32)) {
          __compactRuntime.typeError('qualify_os_release',
                                     'argument 2 (argument 3 as invoked from Typescript)',
                                     'attestation.compact line 158 char 1',
                                     'Bytes<32>',
                                     expected_0)
        }
        if (!(evidence_0.buffer instanceof ArrayBuffer && evidence_0.BYTES_PER_ELEMENT === 1 && evidence_0.length === 32)) {
          __compactRuntime.typeError('qualify_os_release',
                                     'argument 3 (argument 4 as invoked from Typescript)',
                                     'attestation.compact line 158 char 1',
                                     'Bytes<32>',
                                     evidence_0)
        }
        const context = __compactRuntime.copyCircuitContext(contextOrig_0);
        const partialProofData = {
          input: {
            value: _descriptor_2.toValue(os_key_0).concat(_descriptor_2.toValue(expected_0).concat(_descriptor_2.toValue(evidence_0))),
            alignment: _descriptor_2.alignment().concat(_descriptor_2.alignment().concat(_descriptor_2.alignment()))
          },
          output: undefined,
          publicTranscript: [],
          privateTranscriptOutputs: []
        };
        const result_0 = await this._qualify_os_release_0(context,
                                                          partialProofData,
                                                          os_key_0,
                                                          expected_0,
                                                          evidence_0);
        partialProofData.output = { value: [], alignment: [] };
        __compactRuntime.finalizeCallProofData(context, partialProofData);
        return { result: result_0, context: context, gasCost: context.callContext.currentGasCost };
      },
      put_dapp: async (...args_1) => {
        if (args_1.length !== 4) {
          throw new __compactRuntime.CompactError(`put_dapp: expected 4 arguments (as invoked from Typescript), received ${args_1.length}`);
        }
        const contextOrig_0 = args_1[0];
        const id_0 = args_1[1];
        const att_0 = args_1[2];
        const os_key_0 = args_1[3];
        if (!(typeof(contextOrig_0) === 'object' && contextOrig_0.callContext.currentQueryContext != undefined)) {
          __compactRuntime.typeError('put_dapp',
                                     'argument 1 (as invoked from Typescript)',
                                     'attestation.compact line 171 char 1',
                                     'CircuitContext',
                                     contextOrig_0)
        }
        if (!(id_0.buffer instanceof ArrayBuffer && id_0.BYTES_PER_ELEMENT === 1 && id_0.length === 32)) {
          __compactRuntime.typeError('put_dapp',
                                     'argument 1 (argument 2 as invoked from Typescript)',
                                     'attestation.compact line 171 char 1',
                                     'Bytes<32>',
                                     id_0)
        }
        if (!(typeof(att_0) === 'object' && typeof(att_0.version) === 'bigint' && att_0.version >= 0n && att_0.version <= 4294967295n && att_0.attestation.buffer instanceof ArrayBuffer && att_0.attestation.BYTES_PER_ELEMENT === 1 && att_0.attestation.length === 16384 && att_0.extra_pcrs.buffer instanceof ArrayBuffer && att_0.extra_pcrs.BYTES_PER_ELEMENT === 1 && att_0.extra_pcrs.length === 224 && att_0.maa_hash.buffer instanceof ArrayBuffer && att_0.maa_hash.BYTES_PER_ELEMENT === 1 && att_0.maa_hash.length === 32 && att_0.pcrs_hash.buffer instanceof ArrayBuffer && att_0.pcrs_hash.BYTES_PER_ELEMENT === 1 && att_0.pcrs_hash.length === 32 && att_0.application_root_hash.buffer instanceof ArrayBuffer && att_0.application_root_hash.BYTES_PER_ELEMENT === 1 && att_0.application_root_hash.length === 32 && typeof(att_0.issued_at) === 'bigint' && att_0.issued_at >= 0n && att_0.issued_at <= 18446744073709551615n && att_0.app_details.buffer instanceof ArrayBuffer && att_0.app_details.BYTES_PER_ELEMENT === 1 && att_0.app_details.length === 1024 && att_0.app_hash.buffer instanceof ArrayBuffer && att_0.app_hash.BYTES_PER_ELEMENT === 1 && att_0.app_hash.length === 32)) {
          __compactRuntime.typeError('put_dapp',
                                     'argument 2 (argument 3 as invoked from Typescript)',
                                     'attestation.compact line 171 char 1',
                                     'struct Attestation<version: Uint<0..4294967296>, attestation: Bytes<16384>, extra_pcrs: Bytes<224>, maa_hash: Bytes<32>, pcrs_hash: Bytes<32>, application_root_hash: Bytes<32>, issued_at: Uint<0..18446744073709551616>, app_details: Bytes<1024>, app_hash: Bytes<32>>',
                                     att_0)
        }
        if (!(os_key_0.buffer instanceof ArrayBuffer && os_key_0.BYTES_PER_ELEMENT === 1 && os_key_0.length === 32)) {
          __compactRuntime.typeError('put_dapp',
                                     'argument 3 (argument 4 as invoked from Typescript)',
                                     'attestation.compact line 171 char 1',
                                     'Bytes<32>',
                                     os_key_0)
        }
        const context = __compactRuntime.copyCircuitContext(contextOrig_0);
        const partialProofData = {
          input: {
            value: _descriptor_2.toValue(id_0).concat(_descriptor_9.toValue(att_0).concat(_descriptor_2.toValue(os_key_0))),
            alignment: _descriptor_2.alignment().concat(_descriptor_9.alignment().concat(_descriptor_2.alignment()))
          },
          output: undefined,
          publicTranscript: [],
          privateTranscriptOutputs: []
        };
        const result_0 = await this._put_dapp_0(context,
                                                partialProofData,
                                                id_0,
                                                att_0,
                                                os_key_0);
        partialProofData.output = { value: [], alignment: [] };
        __compactRuntime.finalizeCallProofData(context, partialProofData);
        return { result: result_0, context: context, gasCost: context.callContext.currentGasCost };
      },
      put_anchor: async (...args_1) => {
        if (args_1.length !== 3) {
          throw new __compactRuntime.CompactError(`put_anchor: expected 3 arguments (as invoked from Typescript), received ${args_1.length}`);
        }
        const contextOrig_0 = args_1[0];
        const window_0 = args_1[1];
        const a_0 = args_1[2];
        if (!(typeof(contextOrig_0) === 'object' && contextOrig_0.callContext.currentQueryContext != undefined)) {
          __compactRuntime.typeError('put_anchor',
                                     'argument 1 (as invoked from Typescript)',
                                     'attestation.compact line 191 char 1',
                                     'CircuitContext',
                                     contextOrig_0)
        }
        if (!(typeof(window_0) === 'bigint' && window_0 >= 0n && window_0 <= 18446744073709551615n)) {
          __compactRuntime.typeError('put_anchor',
                                     'argument 1 (argument 2 as invoked from Typescript)',
                                     'attestation.compact line 191 char 1',
                                     'Uint<0..18446744073709551616>',
                                     window_0)
        }
        if (!(typeof(a_0) === 'object' && typeof(a_0.version) === 'bigint' && a_0.version >= 0n && a_0.version <= 4294967295n && a_0.root.buffer instanceof ArrayBuffer && a_0.root.BYTES_PER_ELEMENT === 1 && a_0.root.length === 32 && typeof(a_0.batch_start) === 'bigint' && a_0.batch_start >= 0n && a_0.batch_start <= 18446744073709551615n && typeof(a_0.batch_end) === 'bigint' && a_0.batch_end >= 0n && a_0.batch_end <= 18446744073709551615n && typeof(a_0.count) === 'bigint' && a_0.count >= 0n && a_0.count <= 18446744073709551615n)) {
          __compactRuntime.typeError('put_anchor',
                                     'argument 2 (argument 3 as invoked from Typescript)',
                                     'attestation.compact line 191 char 1',
                                     'struct Anchor<version: Uint<0..4294967296>, root: Bytes<32>, batch_start: Uint<0..18446744073709551616>, batch_end: Uint<0..18446744073709551616>, count: Uint<0..18446744073709551616>>',
                                     a_0)
        }
        const context = __compactRuntime.copyCircuitContext(contextOrig_0);
        const partialProofData = {
          input: {
            value: _descriptor_0.toValue(window_0).concat(_descriptor_3.toValue(a_0)),
            alignment: _descriptor_0.alignment().concat(_descriptor_3.alignment())
          },
          output: undefined,
          publicTranscript: [],
          privateTranscriptOutputs: []
        };
        const result_0 = await this._put_anchor_0(context,
                                                  partialProofData,
                                                  window_0,
                                                  a_0);
        partialProofData.output = { value: [], alignment: [] };
        __compactRuntime.finalizeCallProofData(context, partialProofData);
        return { result: result_0, context: context, gasCost: context.callContext.currentGasCost };
      },
      put_revocation: async (...args_1) => {
        if (args_1.length !== 2) {
          throw new __compactRuntime.CompactError(`put_revocation: expected 2 arguments (as invoked from Typescript), received ${args_1.length}`);
        }
        const contextOrig_0 = args_1[0];
        const r_0 = args_1[1];
        if (!(typeof(contextOrig_0) === 'object' && contextOrig_0.callContext.currentQueryContext != undefined)) {
          __compactRuntime.typeError('put_revocation',
                                     'argument 1 (as invoked from Typescript)',
                                     'attestation.compact line 205 char 1',
                                     'CircuitContext',
                                     contextOrig_0)
        }
        if (!(typeof(r_0) === 'object' && typeof(r_0.version) === 'bigint' && r_0.version >= 0n && r_0.version <= 4294967295n && r_0.registration_id.buffer instanceof ArrayBuffer && r_0.registration_id.BYTES_PER_ELEMENT === 1 && r_0.registration_id.length === 32 && typeof(r_0.revoked_at) === 'bigint' && r_0.revoked_at >= 0n && r_0.revoked_at <= 18446744073709551615n)) {
          __compactRuntime.typeError('put_revocation',
                                     'argument 1 (argument 2 as invoked from Typescript)',
                                     'attestation.compact line 205 char 1',
                                     'struct Revocation<version: Uint<0..4294967296>, registration_id: Bytes<32>, revoked_at: Uint<0..18446744073709551616>>',
                                     r_0)
        }
        const context = __compactRuntime.copyCircuitContext(contextOrig_0);
        const partialProofData = {
          input: {
            value: _descriptor_5.toValue(r_0),
            alignment: _descriptor_5.alignment()
          },
          output: undefined,
          publicTranscript: [],
          privateTranscriptOutputs: []
        };
        const result_0 = await this._put_revocation_0(context,
                                                      partialProofData,
                                                      r_0);
        partialProofData.output = { value: [], alignment: [] };
        __compactRuntime.finalizeCallProofData(context, partialProofData);
        return { result: result_0, context: context, gasCost: context.callContext.currentGasCost };
      }
    };
    this.impureCircuits = {
      put: this.circuits.put,
      put_os_release: this.circuits.put_os_release,
      qualify_os_release: this.circuits.qualify_os_release,
      put_dapp: this.circuits.put_dapp,
      put_anchor: this.circuits.put_anchor,
      put_revocation: this.circuits.put_revocation
    };
    this.provableCircuits = {
      put: this.circuits.put,
      put_os_release: this.circuits.put_os_release,
      qualify_os_release: this.circuits.qualify_os_release,
      put_dapp: this.circuits.put_dapp,
      put_anchor: this.circuits.put_anchor,
      put_revocation: this.circuits.put_revocation
    };
  }
  async initialState(...args_0) {
    if (args_0.length !== 2) {
      throw new __compactRuntime.CompactError(`Contract state constructor: expected 2 arguments (as invoked from Typescript), received ${args_0.length}`);
    }
    const constructorContext_0 = args_0[0];
    const initial_warden_0 = args_0[1];
    if (typeof(constructorContext_0) !== 'object') {
      throw new __compactRuntime.CompactError(`Contract state constructor: expected 'constructorContext' in argument 1 (as invoked from Typescript) to be an object`);
    }
    if (!('initialZswapLocalState' in constructorContext_0)) {
      throw new __compactRuntime.CompactError(`Contract state constructor: expected 'initialZswapLocalState' in argument 1 (as invoked from Typescript)`);
    }
    if (typeof(constructorContext_0.initialZswapLocalState) !== 'object') {
      throw new __compactRuntime.CompactError(`Contract state constructor: expected 'initialZswapLocalState' in argument 1 (as invoked from Typescript) to be an object`);
    }
    if (!(typeof(initial_warden_0) === 'object' && initial_warden_0.bytes.buffer instanceof ArrayBuffer && initial_warden_0.bytes.BYTES_PER_ELEMENT === 1 && initial_warden_0.bytes.length === 32)) {
      __compactRuntime.typeError('Contract state constructor',
                                 'argument 1 (argument 2 as invoked from Typescript)',
                                 'attestation.compact line 132 char 1',
                                 'struct ZswapCoinPublicKey<bytes: Bytes<32>>',
                                 initial_warden_0)
    }
    const state_0 = new __compactRuntime.ContractState();
    let stateValue_0 = __compactRuntime.StateValue.newArray();
    stateValue_0 = stateValue_0.arrayPush(__compactRuntime.StateValue.newNull());
    stateValue_0 = stateValue_0.arrayPush(__compactRuntime.StateValue.newNull());
    stateValue_0 = stateValue_0.arrayPush(__compactRuntime.StateValue.newNull());
    stateValue_0 = stateValue_0.arrayPush(__compactRuntime.StateValue.newNull());
    stateValue_0 = stateValue_0.arrayPush(__compactRuntime.StateValue.newNull());
    stateValue_0 = stateValue_0.arrayPush(__compactRuntime.StateValue.newNull());
    stateValue_0 = stateValue_0.arrayPush(__compactRuntime.StateValue.newNull());
    state_0.data = new __compactRuntime.ChargedState(stateValue_0);
    state_0.setOperation('put', new __compactRuntime.ContractOperation());
    state_0.setOperation('put_os_release', new __compactRuntime.ContractOperation());
    state_0.setOperation('qualify_os_release', new __compactRuntime.ContractOperation());
    state_0.setOperation('put_dapp', new __compactRuntime.ContractOperation());
    state_0.setOperation('put_anchor', new __compactRuntime.ContractOperation());
    state_0.setOperation('put_revocation', new __compactRuntime.ContractOperation());
    const context = __compactRuntime.createCircuitContext({circuitId: 'constructor', contractAddress: __compactRuntime.dummyContractAddress(), coinPublicKeyOrZswapState: constructorContext_0.initialZswapLocalState.coinPublicKey, contractState: state_0.data, privateState: constructorContext_0.initialPrivateState});
    const partialProofData = {
      input: { value: [], alignment: [] },
      output: undefined,
      publicTranscript: [],
      privateTranscriptOutputs: []
    };
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(0n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_1.toValue(0n),
                                                                                              alignment: _descriptor_1.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(1n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newMap(
                                                          new __compactRuntime.StateMap()
                                                        ).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(2n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newMap(
                                                          new __compactRuntime.StateMap()
                                                        ).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(3n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newMap(
                                                          new __compactRuntime.StateMap()
                                                        ).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(4n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newMap(
                                                          new __compactRuntime.StateMap()
                                                        ).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(5n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newMap(
                                                          new __compactRuntime.StateMap()
                                                        ).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(6n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_15.toValue({ bytes: new Uint8Array(32) }),
                                                                                              alignment: _descriptor_15.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    const tmp_0 = 1n;
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(0n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_1.toValue(tmp_0),
                                                                                              alignment: _descriptor_1.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_22.toValue(6n),
                                                                                              alignment: _descriptor_22.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_15.toValue(initial_warden_0),
                                                                                              alignment: _descriptor_15.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } }]);
    state_0.data = new __compactRuntime.ChargedState(context.callContext.currentQueryContext.state.state);
    return {
      currentContractState: state_0,
      currentPrivateState: context.callContext.currentPrivateState,
      currentZswapLocalState: context.callContext.currentZswapLocalState
    }
  }
  _ownPublicKey_0(context, partialProofData) {
    const result_0 = __compactRuntime.ownPublicKey(context);
    partialProofData.privateTranscriptOutputs.push({
      value: _descriptor_15.toValue(result_0),
      alignment: _descriptor_15.alignment()
    });
    return result_0;
  }
  async _assert_warden_0(context, partialProofData) {
    __compactRuntime.assert(this._equal_0(this._ownPublicKey_0(context,
                                                               partialProofData),
                                          _descriptor_15.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                                     partialProofData,
                                                                                                     [
                                                                                                      { dup: { n: 0 } },
                                                                                                      { idx: { cached: false,
                                                                                                               pushPath: false,
                                                                                                               path: [
                                                                                                                      { tag: 'value',
                                                                                                                        value: { value: _descriptor_22.toValue(6n),
                                                                                                                                 alignment: _descriptor_22.alignment() } }] } },
                                                                                                      { popeq: { cached: false,
                                                                                                                 result: undefined } }]).value)),
                            'not warden');
    return [];
  }
  async _put_0(context, partialProofData, id_0, att_0) {
    await this._assert_warden_0(context, partialProofData);
    __compactRuntime.assert(false, 'unlinked admission disabled; use put_dapp');
    return [];
  }
  async _put_os_release_0(context, partialProofData, os_key_0, release_0) {
    await this._assert_warden_0(context, partialProofData);
    __compactRuntime.assert(release_0.version === 1n, 'unsupported OS version');
    __compactRuntime.assert(release_0.pcr4_bank === 0, 'unsupported PCR bank');
    __compactRuntime.assert(release_0.pcr4_profile === 0,
                            'unsupported PCR profile');
    __compactRuntime.assert(release_0.acceptance === 0,
                            'approval required first');
    __compactRuntime.assert(!_descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                       partialProofData,
                                                                                       [
                                                                                        { dup: { n: 0 } },
                                                                                        { idx: { cached: false,
                                                                                                 pushPath: false,
                                                                                                 path: [
                                                                                                        { tag: 'value',
                                                                                                          value: { value: _descriptor_22.toValue(2n),
                                                                                                                   alignment: _descriptor_22.alignment() } }] } },
                                                                                        { push: { storage: false,
                                                                                                  value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(os_key_0),
                                                                                                                                               alignment: _descriptor_2.alignment() }).encode() } },
                                                                                        'member',
                                                                                        { popeq: { cached: true,
                                                                                                   result: undefined } }]).value),
                            'OS already registered');
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { idx: { cached: false,
                                                pushPath: true,
                                                path: [
                                                       { tag: 'value',
                                                         value: { value: _descriptor_22.toValue(2n),
                                                                  alignment: _descriptor_22.alignment() } }] } },
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(os_key_0),
                                                                                              alignment: _descriptor_2.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_14.toValue(release_0),
                                                                                              alignment: _descriptor_14.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } },
                                       { ins: { cached: true, n: 1 } }]);
    return [];
  }
  async _qualify_os_release_0(context,
                              partialProofData,
                              os_key_0,
                              expected_0,
                              evidence_0)
  {
    await this._assert_warden_0(context, partialProofData);
    __compactRuntime.assert(_descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                      partialProofData,
                                                                                      [
                                                                                       { dup: { n: 0 } },
                                                                                       { idx: { cached: false,
                                                                                                pushPath: false,
                                                                                                path: [
                                                                                                       { tag: 'value',
                                                                                                         value: { value: _descriptor_22.toValue(2n),
                                                                                                                  alignment: _descriptor_22.alignment() } }] } },
                                                                                       { push: { storage: false,
                                                                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(os_key_0),
                                                                                                                                              alignment: _descriptor_2.alignment() }).encode() } },
                                                                                       'member',
                                                                                       { popeq: { cached: true,
                                                                                                  result: undefined } }]).value),
                            'unknown OS');
    const old_0 = _descriptor_14.fromValue(__compactRuntime.queryLedgerState(context,
                                                                             partialProofData,
                                                                             [
                                                                              { dup: { n: 0 } },
                                                                              { idx: { cached: false,
                                                                                       pushPath: false,
                                                                                       path: [
                                                                                              { tag: 'value',
                                                                                                value: { value: _descriptor_22.toValue(2n),
                                                                                                         alignment: _descriptor_22.alignment() } }] } },
                                                                              { idx: { cached: false,
                                                                                       pushPath: false,
                                                                                       path: [
                                                                                              { tag: 'value',
                                                                                                value: { value: _descriptor_2.toValue(os_key_0),
                                                                                                         alignment: _descriptor_2.alignment() } }] } },
                                                                              { popeq: { cached: false,
                                                                                         result: undefined } }]).value);
    __compactRuntime.assert(old_0.acceptance === 0, 'OS already qualified');
    __compactRuntime.assert(this._equal_1(old_0.evidence_digest, expected_0),
                            'OS evidence conflict');
    const tmp_0 = { version: old_0.version,
                    release_version: old_0.release_version,
                    raw_disk_sha256: old_0.raw_disk_sha256,
                    pcr4: old_0.pcr4,
                    pcr4_bank: old_0.pcr4_bank,
                    pcr4_profile: old_0.pcr4_profile,
                    attestation_mode: old_0.attestation_mode,
                    acceptance: 1,
                    evidence_digest: evidence_0 };
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { idx: { cached: false,
                                                pushPath: true,
                                                path: [
                                                       { tag: 'value',
                                                         value: { value: _descriptor_22.toValue(2n),
                                                                  alignment: _descriptor_22.alignment() } }] } },
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(os_key_0),
                                                                                              alignment: _descriptor_2.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_14.toValue(tmp_0),
                                                                                              alignment: _descriptor_14.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } },
                                       { ins: { cached: true, n: 1 } }]);
    return [];
  }
  async _put_dapp_0(context, partialProofData, id_0, att_0, os_key_0) {
    await this._assert_warden_0(context, partialProofData);
    __compactRuntime.assert(!_descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                       partialProofData,
                                                                                       [
                                                                                        { dup: { n: 0 } },
                                                                                        { idx: { cached: false,
                                                                                                 pushPath: false,
                                                                                                 path: [
                                                                                                        { tag: 'value',
                                                                                                          value: { value: _descriptor_22.toValue(1n),
                                                                                                                   alignment: _descriptor_22.alignment() } }] } },
                                                                                        { push: { storage: false,
                                                                                                  value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(id_0),
                                                                                                                                               alignment: _descriptor_2.alignment() }).encode() } },
                                                                                        'member',
                                                                                        { popeq: { cached: true,
                                                                                                   result: undefined } }]).value),
                            'already registered');
    __compactRuntime.assert(!_descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                       partialProofData,
                                                                                       [
                                                                                        { dup: { n: 0 } },
                                                                                        { idx: { cached: false,
                                                                                                 pushPath: false,
                                                                                                 path: [
                                                                                                        { tag: 'value',
                                                                                                          value: { value: _descriptor_22.toValue(3n),
                                                                                                                   alignment: _descriptor_22.alignment() } }] } },
                                                                                        { push: { storage: false,
                                                                                                  value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(id_0),
                                                                                                                                               alignment: _descriptor_2.alignment() }).encode() } },
                                                                                        'member',
                                                                                        { popeq: { cached: true,
                                                                                                   result: undefined } }]).value),
                            'OS association already exists');
    __compactRuntime.assert(_descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                      partialProofData,
                                                                                      [
                                                                                       { dup: { n: 0 } },
                                                                                       { idx: { cached: false,
                                                                                                pushPath: false,
                                                                                                path: [
                                                                                                       { tag: 'value',
                                                                                                         value: { value: _descriptor_22.toValue(2n),
                                                                                                                  alignment: _descriptor_22.alignment() } }] } },
                                                                                       { push: { storage: false,
                                                                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(os_key_0),
                                                                                                                                              alignment: _descriptor_2.alignment() }).encode() } },
                                                                                       'member',
                                                                                       { popeq: { cached: true,
                                                                                                  result: undefined } }]).value),
                            'unknown OS');
    const release_0 = _descriptor_14.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                 partialProofData,
                                                                                 [
                                                                                  { dup: { n: 0 } },
                                                                                  { idx: { cached: false,
                                                                                           pushPath: false,
                                                                                           path: [
                                                                                                  { tag: 'value',
                                                                                                    value: { value: _descriptor_22.toValue(2n),
                                                                                                             alignment: _descriptor_22.alignment() } }] } },
                                                                                  { idx: { cached: false,
                                                                                           pushPath: false,
                                                                                           path: [
                                                                                                  { tag: 'value',
                                                                                                    value: { value: _descriptor_2.toValue(os_key_0),
                                                                                                             alignment: _descriptor_2.alignment() } }] } },
                                                                                  { popeq: { cached: false,
                                                                                             result: undefined } }]).value);
    __compactRuntime.assert(att_0.version === 1n, 'unsupported PCR layout');
    await this._folder_0(context,
                         partialProofData,
                         (async (context, partialProofData, t_0, i_0) =>
                          {
                            __compactRuntime.assert(BigInt(att_0.extra_pcrs[128n
                                                                            +
                                                                            i_0])
                                                    ===
                                                    BigInt(release_0.pcr4[i_0]),
                                                    'OS PCR4 mismatch');
                            return t_0;
                          }),
                         [],
                         [0n,
                          1n,
                          2n,
                          3n,
                          4n,
                          5n,
                          6n,
                          7n,
                          8n,
                          9n,
                          10n,
                          11n,
                          12n,
                          13n,
                          14n,
                          15n,
                          16n,
                          17n,
                          18n,
                          19n,
                          20n,
                          21n,
                          22n,
                          23n,
                          24n,
                          25n,
                          26n,
                          27n,
                          28n,
                          29n,
                          30n,
                          31n]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { idx: { cached: false,
                                                pushPath: true,
                                                path: [
                                                       { tag: 'value',
                                                         value: { value: _descriptor_22.toValue(1n),
                                                                  alignment: _descriptor_22.alignment() } }] } },
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(id_0),
                                                                                              alignment: _descriptor_2.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_9.toValue(att_0),
                                                                                              alignment: _descriptor_9.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } },
                                       { ins: { cached: true, n: 1 } }]);
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { idx: { cached: false,
                                                pushPath: true,
                                                path: [
                                                       { tag: 'value',
                                                         value: { value: _descriptor_22.toValue(3n),
                                                                  alignment: _descriptor_22.alignment() } }] } },
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(id_0),
                                                                                              alignment: _descriptor_2.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(os_key_0),
                                                                                              alignment: _descriptor_2.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } },
                                       { ins: { cached: true, n: 1 } }]);
    return [];
  }
  async _put_anchor_0(context, partialProofData, window_0, a_0) {
    await this._assert_warden_0(context, partialProofData);
    __compactRuntime.assert(a_0.count !== 0n, 'empty anchor');
    let t_0;
    __compactRuntime.assert((t_0 = a_0.batch_end, t_0 >= a_0.batch_start),
                            'invalid batch range');
    __compactRuntime.assert(window_0 === a_0.batch_start || window_0 === 0n,
                            'key/window mismatch');
    __compactRuntime.assert(!_descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                       partialProofData,
                                                                                       [
                                                                                        { dup: { n: 0 } },
                                                                                        { idx: { cached: false,
                                                                                                 pushPath: false,
                                                                                                 path: [
                                                                                                        { tag: 'value',
                                                                                                          value: { value: _descriptor_22.toValue(4n),
                                                                                                                   alignment: _descriptor_22.alignment() } }] } },
                                                                                        { push: { storage: false,
                                                                                                  value: __compactRuntime.StateValue.newCell({ value: _descriptor_0.toValue(window_0),
                                                                                                                                               alignment: _descriptor_0.alignment() }).encode() } },
                                                                                        'member',
                                                                                        { popeq: { cached: true,
                                                                                                   result: undefined } }]).value),
                            'already anchored');
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { idx: { cached: false,
                                                pushPath: true,
                                                path: [
                                                       { tag: 'value',
                                                         value: { value: _descriptor_22.toValue(4n),
                                                                  alignment: _descriptor_22.alignment() } }] } },
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_0.toValue(window_0),
                                                                                              alignment: _descriptor_0.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_3.toValue(a_0),
                                                                                              alignment: _descriptor_3.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } },
                                       { ins: { cached: true, n: 1 } }]);
    return [];
  }
  async _put_revocation_0(context, partialProofData, r_0) {
    await this._assert_warden_0(context, partialProofData);
    let tmp_0;
    __compactRuntime.assert((tmp_0 = r_0.registration_id,
                             _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                       partialProofData,
                                                                                       [
                                                                                        { dup: { n: 0 } },
                                                                                        { idx: { cached: false,
                                                                                                 pushPath: false,
                                                                                                 path: [
                                                                                                        { tag: 'value',
                                                                                                          value: { value: _descriptor_22.toValue(1n),
                                                                                                                   alignment: _descriptor_22.alignment() } }] } },
                                                                                        { push: { storage: false,
                                                                                                  value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(tmp_0),
                                                                                                                                               alignment: _descriptor_2.alignment() }).encode() } },
                                                                                        'member',
                                                                                        { popeq: { cached: true,
                                                                                                   result: undefined } }]).value)),
                            'unknown registration');
    let tmp_1;
    __compactRuntime.assert(!(tmp_1 = r_0.registration_id,
                              _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                                        partialProofData,
                                                                                        [
                                                                                         { dup: { n: 0 } },
                                                                                         { idx: { cached: false,
                                                                                                  pushPath: false,
                                                                                                  path: [
                                                                                                         { tag: 'value',
                                                                                                           value: { value: _descriptor_22.toValue(5n),
                                                                                                                    alignment: _descriptor_22.alignment() } }] } },
                                                                                         { push: { storage: false,
                                                                                                   value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(tmp_1),
                                                                                                                                                alignment: _descriptor_2.alignment() }).encode() } },
                                                                                         'member',
                                                                                         { popeq: { cached: true,
                                                                                                    result: undefined } }]).value)),
                            'already revoked');
    const tmp_2 = r_0.registration_id;
    __compactRuntime.queryLedgerState(context,
                                      partialProofData,
                                      [
                                       { idx: { cached: false,
                                                pushPath: true,
                                                path: [
                                                       { tag: 'value',
                                                         value: { value: _descriptor_22.toValue(5n),
                                                                  alignment: _descriptor_22.alignment() } }] } },
                                       { push: { storage: false,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(tmp_2),
                                                                                              alignment: _descriptor_2.alignment() }).encode() } },
                                       { push: { storage: true,
                                                 value: __compactRuntime.StateValue.newCell({ value: _descriptor_5.toValue(r_0),
                                                                                              alignment: _descriptor_5.alignment() }).encode() } },
                                       { ins: { cached: false, n: 1 } },
                                       { ins: { cached: true, n: 1 } }]);
    return [];
  }
  _equal_0(x0, y0) {
    {
      let x1 = x0.bytes;
      let y1 = y0.bytes;
      if (!x1.every((x, i) => y1[i] === x)) { return false; }
    }
    return true;
  }
  _equal_1(x0, y0) {
    if (!x0.every((x, i) => y0[i] === x)) { return false; }
    return true;
  }
  async _folder_0(context, partialProofData, f, x, a0) {
    for (let i = 0; i < 32; i++) { x = await f(context, partialProofData, x, a0[i]); }
    return x;
  }
}
export function ledger(stateOrChargedState) {
  const state = stateOrChargedState instanceof __compactRuntime.StateValue ? stateOrChargedState : stateOrChargedState.state;
  const chargedState = stateOrChargedState instanceof __compactRuntime.StateValue ? new __compactRuntime.ChargedState(stateOrChargedState) : stateOrChargedState;
  const context = {
    callContext: { currentQueryContext: new __compactRuntime.QueryContext(chargedState, __compactRuntime.dummyContractAddress()), currentGasCost: __compactRuntime.emptyRunningCost() },
    costModel: __compactRuntime.CostModel.initialCostModel()
  };
  const partialProofData = {
    input: { value: [], alignment: [] },
    output: undefined,
    publicTranscript: [],
    privateTranscriptOutputs: []
  };
  return {
    get registry_schema() {
      return _descriptor_1.fromValue(__compactRuntime.queryLedgerState(context,
                                                                       partialProofData,
                                                                       [
                                                                        { dup: { n: 0 } },
                                                                        { idx: { cached: false,
                                                                                 pushPath: false,
                                                                                 path: [
                                                                                        { tag: 'value',
                                                                                          value: { value: _descriptor_22.toValue(0n),
                                                                                                   alignment: _descriptor_22.alignment() } }] } },
                                                                        { popeq: { cached: false,
                                                                                   result: undefined } }]).value);
    },
    attestations: {
      isEmpty(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`isEmpty: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(1n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_0.toValue(0n),
                                                                                                                                 alignment: _descriptor_0.alignment() }).encode() } },
                                                                          'eq',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      size(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`size: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_0.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(1n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      member(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`member: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(key_0.buffer instanceof ArrayBuffer && key_0.BYTES_PER_ELEMENT === 1 && key_0.length === 32)) {
          __compactRuntime.typeError('member',
                                     'argument 1',
                                     'attestation.compact line 89 char 1',
                                     'Bytes<32>',
                                     key_0)
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(1n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(key_0),
                                                                                                                                 alignment: _descriptor_2.alignment() }).encode() } },
                                                                          'member',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      lookup(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`lookup: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(key_0.buffer instanceof ArrayBuffer && key_0.BYTES_PER_ELEMENT === 1 && key_0.length === 32)) {
          __compactRuntime.typeError('lookup',
                                     'argument 1',
                                     'attestation.compact line 89 char 1',
                                     'Bytes<32>',
                                     key_0)
        }
        return _descriptor_9.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(1n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_2.toValue(key_0),
                                                                                                     alignment: _descriptor_2.alignment() } }] } },
                                                                          { popeq: { cached: false,
                                                                                     result: undefined } }]).value);
      },
      [Symbol.iterator](...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`iter: expected 0 arguments, received ${args_0.length}`);
        }
        const self_0 = state.asArray()[1];
        return self_0.asMap().keys().map(  (key) => {    const value = self_0.asMap().get(key).asCell();    return [      _descriptor_2.fromValue(key.value),      _descriptor_9.fromValue(value.value)    ];  })[Symbol.iterator]();
      }
    },
    os_releases: {
      isEmpty(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`isEmpty: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(2n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_0.toValue(0n),
                                                                                                                                 alignment: _descriptor_0.alignment() }).encode() } },
                                                                          'eq',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      size(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`size: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_0.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(2n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      member(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`member: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(key_0.buffer instanceof ArrayBuffer && key_0.BYTES_PER_ELEMENT === 1 && key_0.length === 32)) {
          __compactRuntime.typeError('member',
                                     'argument 1',
                                     'attestation.compact line 112 char 1',
                                     'Bytes<32>',
                                     key_0)
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(2n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(key_0),
                                                                                                                                 alignment: _descriptor_2.alignment() }).encode() } },
                                                                          'member',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      lookup(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`lookup: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(key_0.buffer instanceof ArrayBuffer && key_0.BYTES_PER_ELEMENT === 1 && key_0.length === 32)) {
          __compactRuntime.typeError('lookup',
                                     'argument 1',
                                     'attestation.compact line 112 char 1',
                                     'Bytes<32>',
                                     key_0)
        }
        return _descriptor_14.fromValue(__compactRuntime.queryLedgerState(context,
                                                                          partialProofData,
                                                                          [
                                                                           { dup: { n: 0 } },
                                                                           { idx: { cached: false,
                                                                                    pushPath: false,
                                                                                    path: [
                                                                                           { tag: 'value',
                                                                                             value: { value: _descriptor_22.toValue(2n),
                                                                                                      alignment: _descriptor_22.alignment() } }] } },
                                                                           { idx: { cached: false,
                                                                                    pushPath: false,
                                                                                    path: [
                                                                                           { tag: 'value',
                                                                                             value: { value: _descriptor_2.toValue(key_0),
                                                                                                      alignment: _descriptor_2.alignment() } }] } },
                                                                           { popeq: { cached: false,
                                                                                      result: undefined } }]).value);
      },
      [Symbol.iterator](...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`iter: expected 0 arguments, received ${args_0.length}`);
        }
        const self_0 = state.asArray()[2];
        return self_0.asMap().keys().map(  (key) => {    const value = self_0.asMap().get(key).asCell();    return [      _descriptor_2.fromValue(key.value),      _descriptor_14.fromValue(value.value)    ];  })[Symbol.iterator]();
      }
    },
    dapp_os_release: {
      isEmpty(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`isEmpty: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(3n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_0.toValue(0n),
                                                                                                                                 alignment: _descriptor_0.alignment() }).encode() } },
                                                                          'eq',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      size(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`size: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_0.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(3n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      member(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`member: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(key_0.buffer instanceof ArrayBuffer && key_0.BYTES_PER_ELEMENT === 1 && key_0.length === 32)) {
          __compactRuntime.typeError('member',
                                     'argument 1',
                                     'attestation.compact line 113 char 1',
                                     'Bytes<32>',
                                     key_0)
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(3n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(key_0),
                                                                                                                                 alignment: _descriptor_2.alignment() }).encode() } },
                                                                          'member',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      lookup(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`lookup: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(key_0.buffer instanceof ArrayBuffer && key_0.BYTES_PER_ELEMENT === 1 && key_0.length === 32)) {
          __compactRuntime.typeError('lookup',
                                     'argument 1',
                                     'attestation.compact line 113 char 1',
                                     'Bytes<32>',
                                     key_0)
        }
        return _descriptor_2.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(3n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_2.toValue(key_0),
                                                                                                     alignment: _descriptor_2.alignment() } }] } },
                                                                          { popeq: { cached: false,
                                                                                     result: undefined } }]).value);
      },
      [Symbol.iterator](...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`iter: expected 0 arguments, received ${args_0.length}`);
        }
        const self_0 = state.asArray()[3];
        return self_0.asMap().keys().map(  (key) => {    const value = self_0.asMap().get(key).asCell();    return [      _descriptor_2.fromValue(key.value),      _descriptor_2.fromValue(value.value)    ];  })[Symbol.iterator]();
      }
    },
    anchors: {
      isEmpty(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`isEmpty: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(4n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_0.toValue(0n),
                                                                                                                                 alignment: _descriptor_0.alignment() }).encode() } },
                                                                          'eq',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      size(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`size: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_0.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(4n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      member(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`member: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(typeof(key_0) === 'bigint' && key_0 >= 0n && key_0 <= 18446744073709551615n)) {
          __compactRuntime.typeError('member',
                                     'argument 1',
                                     'attestation.compact line 122 char 1',
                                     'Uint<0..18446744073709551616>',
                                     key_0)
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(4n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_0.toValue(key_0),
                                                                                                                                 alignment: _descriptor_0.alignment() }).encode() } },
                                                                          'member',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      lookup(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`lookup: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(typeof(key_0) === 'bigint' && key_0 >= 0n && key_0 <= 18446744073709551615n)) {
          __compactRuntime.typeError('lookup',
                                     'argument 1',
                                     'attestation.compact line 122 char 1',
                                     'Uint<0..18446744073709551616>',
                                     key_0)
        }
        return _descriptor_3.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(4n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_0.toValue(key_0),
                                                                                                     alignment: _descriptor_0.alignment() } }] } },
                                                                          { popeq: { cached: false,
                                                                                     result: undefined } }]).value);
      },
      [Symbol.iterator](...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`iter: expected 0 arguments, received ${args_0.length}`);
        }
        const self_0 = state.asArray()[4];
        return self_0.asMap().keys().map(  (key) => {    const value = self_0.asMap().get(key).asCell();    return [      _descriptor_0.fromValue(key.value),      _descriptor_3.fromValue(value.value)    ];  })[Symbol.iterator]();
      }
    },
    revocations: {
      isEmpty(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`isEmpty: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(5n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_0.toValue(0n),
                                                                                                                                 alignment: _descriptor_0.alignment() }).encode() } },
                                                                          'eq',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      size(...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`size: expected 0 arguments, received ${args_0.length}`);
        }
        return _descriptor_0.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(5n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          'size',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      member(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`member: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(key_0.buffer instanceof ArrayBuffer && key_0.BYTES_PER_ELEMENT === 1 && key_0.length === 32)) {
          __compactRuntime.typeError('member',
                                     'argument 1',
                                     'attestation.compact line 126 char 1',
                                     'Bytes<32>',
                                     key_0)
        }
        return _descriptor_4.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(5n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { push: { storage: false,
                                                                                    value: __compactRuntime.StateValue.newCell({ value: _descriptor_2.toValue(key_0),
                                                                                                                                 alignment: _descriptor_2.alignment() }).encode() } },
                                                                          'member',
                                                                          { popeq: { cached: true,
                                                                                     result: undefined } }]).value);
      },
      lookup(...args_0) {
        if (args_0.length !== 1) {
          throw new __compactRuntime.CompactError(`lookup: expected 1 argument, received ${args_0.length}`);
        }
        const key_0 = args_0[0];
        if (!(key_0.buffer instanceof ArrayBuffer && key_0.BYTES_PER_ELEMENT === 1 && key_0.length === 32)) {
          __compactRuntime.typeError('lookup',
                                     'argument 1',
                                     'attestation.compact line 126 char 1',
                                     'Bytes<32>',
                                     key_0)
        }
        return _descriptor_5.fromValue(__compactRuntime.queryLedgerState(context,
                                                                         partialProofData,
                                                                         [
                                                                          { dup: { n: 0 } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_22.toValue(5n),
                                                                                                     alignment: _descriptor_22.alignment() } }] } },
                                                                          { idx: { cached: false,
                                                                                   pushPath: false,
                                                                                   path: [
                                                                                          { tag: 'value',
                                                                                            value: { value: _descriptor_2.toValue(key_0),
                                                                                                     alignment: _descriptor_2.alignment() } }] } },
                                                                          { popeq: { cached: false,
                                                                                     result: undefined } }]).value);
      },
      [Symbol.iterator](...args_0) {
        if (args_0.length !== 0) {
          throw new __compactRuntime.CompactError(`iter: expected 0 arguments, received ${args_0.length}`);
        }
        const self_0 = state.asArray()[5];
        return self_0.asMap().keys().map(  (key) => {    const value = self_0.asMap().get(key).asCell();    return [      _descriptor_2.fromValue(key.value),      _descriptor_5.fromValue(value.value)    ];  })[Symbol.iterator]();
      }
    },
    get warden() {
      return _descriptor_15.fromValue(__compactRuntime.queryLedgerState(context,
                                                                        partialProofData,
                                                                        [
                                                                         { dup: { n: 0 } },
                                                                         { idx: { cached: false,
                                                                                  pushPath: false,
                                                                                  path: [
                                                                                         { tag: 'value',
                                                                                           value: { value: _descriptor_22.toValue(6n),
                                                                                                    alignment: _descriptor_22.alignment() } }] } },
                                                                         { popeq: { cached: false,
                                                                                    result: undefined } }]).value);
    }
  };
}
const _emptyContext = {
  callContext: { currentQueryContext: new __compactRuntime.QueryContext(new __compactRuntime.ContractState().data, __compactRuntime.dummyContractAddress()), currentGasCost: __compactRuntime.emptyRunningCost() }
};
const _dummyContract = new Contract({ });
export const pureCircuits = {};
export const expectedVk = {};

export const circuitSignatures = {
  'put': {pure: false, provable: true, argumentTypes: [{tag: 'Bytes', length: 32}, {tag: 'Struct', name: 'Attestation', elements: [{name: 'version', type: {tag: 'Uint', maxval: '4294967295'}}, {name: 'attestation', type: {tag: 'Bytes', length: 16384}}, {name: 'extra_pcrs', type: {tag: 'Bytes', length: 224}}, {name: 'maa_hash', type: {tag: 'Bytes', length: 32}}, {name: 'pcrs_hash', type: {tag: 'Bytes', length: 32}}, {name: 'application_root_hash', type: {tag: 'Bytes', length: 32}}, {name: 'issued_at', type: {tag: 'Uint', maxval: '18446744073709551615'}}, {name: 'app_details', type: {tag: 'Bytes', length: 1024}}, {name: 'app_hash', type: {tag: 'Bytes', length: 32}}]}], resultType: {tag: 'Tuple', types: []}},
  'put_os_release': {pure: false, provable: true, argumentTypes: [{tag: 'Bytes', length: 32}, {tag: 'Struct', name: 'OsRelease', elements: [{name: 'version', type: {tag: 'Uint', maxval: '4294967295'}}, {name: 'release_version', type: {tag: 'Bytes', length: 32}}, {name: 'raw_disk_sha256', type: {tag: 'Bytes', length: 32}}, {name: 'pcr4', type: {tag: 'Bytes', length: 32}}, {name: 'pcr4_bank', type: {tag: 'Enum', name: 'PcrBank', elements: ['sha256', 'reserved']}}, {name: 'pcr4_profile', type: {tag: 'Enum', name: 'PcrProfile', elements: ['azure_cvm', 'reserved']}}, {name: 'attestation_mode', type: {tag: 'Enum', name: 'OsAttestationMode', elements: ['maa', 'raw_sev_snp']}}, {name: 'acceptance', type: {tag: 'Enum', name: 'OsAcceptance', elements: ['dev_signature_verified', 'warden_reproduced']}}, {name: 'evidence_digest', type: {tag: 'Bytes', length: 32}}]}], resultType: {tag: 'Tuple', types: []}},
  'qualify_os_release': {pure: false, provable: true, argumentTypes: [{tag: 'Bytes', length: 32}, {tag: 'Bytes', length: 32}, {tag: 'Bytes', length: 32}], resultType: {tag: 'Tuple', types: []}},
  'put_dapp': {pure: false, provable: true, argumentTypes: [{tag: 'Bytes', length: 32}, {tag: 'Struct', name: 'Attestation', elements: [{name: 'version', type: {tag: 'Uint', maxval: '4294967295'}}, {name: 'attestation', type: {tag: 'Bytes', length: 16384}}, {name: 'extra_pcrs', type: {tag: 'Bytes', length: 224}}, {name: 'maa_hash', type: {tag: 'Bytes', length: 32}}, {name: 'pcrs_hash', type: {tag: 'Bytes', length: 32}}, {name: 'application_root_hash', type: {tag: 'Bytes', length: 32}}, {name: 'issued_at', type: {tag: 'Uint', maxval: '18446744073709551615'}}, {name: 'app_details', type: {tag: 'Bytes', length: 1024}}, {name: 'app_hash', type: {tag: 'Bytes', length: 32}}]}, {tag: 'Bytes', length: 32}], resultType: {tag: 'Tuple', types: []}},
  'put_anchor': {pure: false, provable: true, argumentTypes: [{tag: 'Uint', maxval: '18446744073709551615'}, {tag: 'Struct', name: 'Anchor', elements: [{name: 'version', type: {tag: 'Uint', maxval: '4294967295'}}, {name: 'root', type: {tag: 'Bytes', length: 32}}, {name: 'batch_start', type: {tag: 'Uint', maxval: '18446744073709551615'}}, {name: 'batch_end', type: {tag: 'Uint', maxval: '18446744073709551615'}}, {name: 'count', type: {tag: 'Uint', maxval: '18446744073709551615'}}]}], resultType: {tag: 'Tuple', types: []}},
  'put_revocation': {pure: false, provable: true, argumentTypes: [{tag: 'Struct', name: 'Revocation', elements: [{name: 'version', type: {tag: 'Uint', maxval: '4294967295'}}, {name: 'registration_id', type: {tag: 'Bytes', length: 32}}, {name: 'revoked_at', type: {tag: 'Uint', maxval: '18446744073709551615'}}]}], resultType: {tag: 'Tuple', types: []}},
};

export const declaredInterfaces = {};

//# sourceMappingURL=index.js.map
