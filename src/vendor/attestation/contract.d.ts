import type * as __compactRuntime from '@midnight-ntwrk/compact-runtime';

export type Attestation = { version: bigint;
                            attestation: Uint8Array;
                            extra_pcrs: Uint8Array;
                            maa_hash: Uint8Array;
                            pcrs_hash: Uint8Array;
                            application_root_hash: Uint8Array;
                            attestation_url: Uint8Array;
                            tls_mode: Uint8Array;
                            issued_at: bigint;
                            app_details: Uint8Array;
                            app_hash: Uint8Array
                          };

export type Verification = { version: bigint;
                             registration_id: Uint8Array;
                             attestation_hash: Uint8Array;
                             call_id: Uint8Array;
                             result_hash: Uint8Array;
                             verified_at: bigint
                           };

export type Revocation = { version: bigint;
                           registration_id: Uint8Array;
                           revoked_at: bigint
                         };

export type Witnesses<PS> = {
}

export type ImpureCircuits<PS> = {
  put(context: __compactRuntime.CircuitContext<PS>,
      id_0: Uint8Array,
      att_0: Attestation): __compactRuntime.CircuitResults<PS, []>;
  put_verification(context: __compactRuntime.CircuitContext<PS>,
                   id_0: Uint8Array,
                   v_0: Verification): __compactRuntime.CircuitResults<PS, []>;
  put_revocation(context: __compactRuntime.CircuitContext<PS>, r_0: Revocation): __compactRuntime.CircuitResults<PS, []>;
}

export type ProvableCircuits<PS> = {
  put(context: __compactRuntime.CircuitContext<PS>,
      id_0: Uint8Array,
      att_0: Attestation): __compactRuntime.CircuitResults<PS, []>;
  put_verification(context: __compactRuntime.CircuitContext<PS>,
                   id_0: Uint8Array,
                   v_0: Verification): __compactRuntime.CircuitResults<PS, []>;
  put_revocation(context: __compactRuntime.CircuitContext<PS>, r_0: Revocation): __compactRuntime.CircuitResults<PS, []>;
}

export type PureCircuits = {
}

export type Circuits<PS> = {
  put(context: __compactRuntime.CircuitContext<PS>,
      id_0: Uint8Array,
      att_0: Attestation): __compactRuntime.CircuitResults<PS, []>;
  put_verification(context: __compactRuntime.CircuitContext<PS>,
                   id_0: Uint8Array,
                   v_0: Verification): __compactRuntime.CircuitResults<PS, []>;
  put_revocation(context: __compactRuntime.CircuitContext<PS>, r_0: Revocation): __compactRuntime.CircuitResults<PS, []>;
}

export type Ledger = {
  attestations: {
    isEmpty(): boolean;
    size(): bigint;
    member(key_0: Uint8Array): boolean;
    lookup(key_0: Uint8Array): Attestation;
    [Symbol.iterator](): Iterator<[Uint8Array, Attestation]>
  };
  verifications: {
    isEmpty(): boolean;
    size(): bigint;
    member(key_0: Uint8Array): boolean;
    lookup(key_0: Uint8Array): Verification;
    [Symbol.iterator](): Iterator<[Uint8Array, Verification]>
  };
  revocations: {
    isEmpty(): boolean;
    size(): bigint;
    member(key_0: Uint8Array): boolean;
    lookup(key_0: Uint8Array): Revocation;
    [Symbol.iterator](): Iterator<[Uint8Array, Revocation]>
  };
  readonly warden: { bytes: Uint8Array };
}

export type ContractReferenceLocations = any;

export declare const contractReferenceLocations : ContractReferenceLocations;

export declare class Contract<PS = any, W extends Witnesses<PS> = Witnesses<PS>> {
  witnesses: W;
  circuits: Circuits<PS>;
  impureCircuits: ImpureCircuits<PS>;
  provableCircuits: ProvableCircuits<PS>;
  constructor(witnesses: W);
  initialState(context: __compactRuntime.ConstructorContext<PS>,
               initial_warden_0: { bytes: Uint8Array }): __compactRuntime.ConstructorResult<PS>;
}

export declare function ledger(state: __compactRuntime.StateValue | __compactRuntime.ChargedState): Ledger;
export declare const pureCircuits: PureCircuits;
