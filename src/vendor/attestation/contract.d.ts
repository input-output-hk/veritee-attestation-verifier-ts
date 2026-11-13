import type * as __compactRuntime from '@midnight-ntwrk/compact-runtime';

export type Attestation = { version: bigint;
                            attestation: Uint8Array;
                            extra_pcrs: Uint8Array;
                            maa_hash: Uint8Array;
                            pcrs_hash: Uint8Array;
                            application_root_hash: Uint8Array;
                            issued_at: bigint;
                            app_details: Uint8Array;
                            app_hash: Uint8Array
                          };

export type Anchor = { version: bigint;
                       root: Uint8Array;
                       batch_start: bigint;
                       batch_end: bigint;
                       count: bigint
                     };

export type Revocation = { version: bigint;
                           registration_id: Uint8Array;
                           revoked_at: bigint
                         };

export enum PcrBank { sha256 = 0, reserved = 1 }

export enum PcrProfile { azure_cvm = 0, reserved = 1 }

export enum OsAttestationMode { maa = 0, raw_sev_snp = 1 }

export enum OsAcceptance { dev_signature_verified = 0, warden_reproduced = 1 }

export type OsRelease = { version: bigint;
                          release_version: Uint8Array;
                          raw_disk_sha256: Uint8Array;
                          pcr4: Uint8Array;
                          pcr4_bank: PcrBank;
                          pcr4_profile: PcrProfile;
                          attestation_mode: OsAttestationMode;
                          acceptance: OsAcceptance;
                          evidence_digest: Uint8Array
                        };

export type Witnesses<PS> = {
}

export type ImpureCircuits<PS> = {
  put(context: __compactRuntime.CircuitContext<PS>,
      id_0: Uint8Array,
      att_0: Attestation): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_os_release(context: __compactRuntime.CircuitContext<PS>,
                 os_key_0: Uint8Array,
                 release_0: OsRelease): Promise<__compactRuntime.CircuitResults<PS, []>>;
  qualify_os_release(context: __compactRuntime.CircuitContext<PS>,
                     os_key_0: Uint8Array,
                     expected_0: Uint8Array,
                     evidence_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_dapp(context: __compactRuntime.CircuitContext<PS>,
           id_0: Uint8Array,
           att_0: Attestation,
           os_key_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_anchor(context: __compactRuntime.CircuitContext<PS>,
             window_0: bigint,
             a_0: Anchor): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_revocation(context: __compactRuntime.CircuitContext<PS>, r_0: Revocation): Promise<__compactRuntime.CircuitResults<PS, []>>;
}

export type ProvableCircuits<PS> = {
  put(context: __compactRuntime.CircuitContext<PS>,
      id_0: Uint8Array,
      att_0: Attestation): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_os_release(context: __compactRuntime.CircuitContext<PS>,
                 os_key_0: Uint8Array,
                 release_0: OsRelease): Promise<__compactRuntime.CircuitResults<PS, []>>;
  qualify_os_release(context: __compactRuntime.CircuitContext<PS>,
                     os_key_0: Uint8Array,
                     expected_0: Uint8Array,
                     evidence_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_dapp(context: __compactRuntime.CircuitContext<PS>,
           id_0: Uint8Array,
           att_0: Attestation,
           os_key_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_anchor(context: __compactRuntime.CircuitContext<PS>,
             window_0: bigint,
             a_0: Anchor): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_revocation(context: __compactRuntime.CircuitContext<PS>, r_0: Revocation): Promise<__compactRuntime.CircuitResults<PS, []>>;
}

export type PureCircuits = {
}

export type Circuits<PS> = {
  put(context: __compactRuntime.CircuitContext<PS>,
      id_0: Uint8Array,
      att_0: Attestation): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_os_release(context: __compactRuntime.CircuitContext<PS>,
                 os_key_0: Uint8Array,
                 release_0: OsRelease): Promise<__compactRuntime.CircuitResults<PS, []>>;
  qualify_os_release(context: __compactRuntime.CircuitContext<PS>,
                     os_key_0: Uint8Array,
                     expected_0: Uint8Array,
                     evidence_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_dapp(context: __compactRuntime.CircuitContext<PS>,
           id_0: Uint8Array,
           att_0: Attestation,
           os_key_0: Uint8Array): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_anchor(context: __compactRuntime.CircuitContext<PS>,
             window_0: bigint,
             a_0: Anchor): Promise<__compactRuntime.CircuitResults<PS, []>>;
  put_revocation(context: __compactRuntime.CircuitContext<PS>, r_0: Revocation): Promise<__compactRuntime.CircuitResults<PS, []>>;
}

export type Ledger = {
  readonly registry_schema: bigint;
  attestations: {
    isEmpty(): boolean;
    size(): bigint;
    member(key_0: Uint8Array): boolean;
    lookup(key_0: Uint8Array): Attestation;
    [Symbol.iterator](): Iterator<[Uint8Array, Attestation]>
  };
  os_releases: {
    isEmpty(): boolean;
    size(): bigint;
    member(key_0: Uint8Array): boolean;
    lookup(key_0: Uint8Array): OsRelease;
    [Symbol.iterator](): Iterator<[Uint8Array, OsRelease]>
  };
  dapp_os_release: {
    isEmpty(): boolean;
    size(): bigint;
    member(key_0: Uint8Array): boolean;
    lookup(key_0: Uint8Array): Uint8Array;
    [Symbol.iterator](): Iterator<[Uint8Array, Uint8Array]>
  };
  anchors: {
    isEmpty(): boolean;
    size(): bigint;
    member(key_0: bigint): boolean;
    lookup(key_0: bigint): Anchor;
    [Symbol.iterator](): Iterator<[bigint, Anchor]>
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

export declare class Contract<PS = any, W extends Witnesses<PS> = Witnesses<PS>> {
  witnesses: W;
  circuits: Circuits<PS>;
  impureCircuits: ImpureCircuits<PS>;
  provableCircuits: ProvableCircuits<PS>;
  constructor(witnesses: W);
  initialState(context: __compactRuntime.ConstructorContext<PS>,
               initial_warden_0: { bytes: Uint8Array }): Promise<__compactRuntime.ConstructorResult<PS>>;
}

export declare function ledger(state: __compactRuntime.StateValue | __compactRuntime.ChargedState): Ledger;
export declare const pureCircuits: PureCircuits;
export declare const expectedVk: Record<string, string>;
export declare const circuitSignatures: __compactRuntime.CircuitSignatures;
export declare const declaredInterfaces: __compactRuntime.DeclaredInterfaces;
