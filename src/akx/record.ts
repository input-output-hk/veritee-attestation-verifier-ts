// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

/**
 * Directional AEAD record layer (AES-256-GCM) with monotonic sequence numbers —
 * client-side mirror of `akx::record` (veritee-vm PR #16).
 */

/** Direction tag: client → server records. */
export const DIR_C2S = 0x01;
/** Direction tag: server → client records. */
export const DIR_S2C = 0x02;

/** A record failed AEAD authentication — the session streams are desynchronised. */
export class AkxRecordError extends Error {
  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'AkxRecordError';
  }
}

/**
 * One direction of an established channel. Holds the AEAD key and a strictly
 * monotonic sequence counter used to derive unique nonces and provide
 * ordering / anti-replay. The two peers keep mirror-image `RecordKey`s and
 * stay in lockstep as long as records are processed in order.
 */
export class RecordKey {
  readonly #key: CryptoKey;
  readonly #dir: number;
  #seq = 0n;

  private constructor(key: CryptoKey, direction: number) {
    this.#key = key;
    this.#dir = direction;
  }

  /** Imports a 32-byte AES-256-GCM key for the given direction. */
  static async create(key: Uint8Array, direction: number): Promise<RecordKey> {
    if (key.length !== 32) throw new Error(`record key must be 32 bytes, got ${key.length}`);
    if (direction !== DIR_C2S && direction !== DIR_S2C) {
      throw new Error(`unknown record direction: ${direction}`);
    }
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      key.slice().buffer,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt'],
    );
    return new RecordKey(cryptoKey, direction);
  }

  /** Deterministic 96-bit nonce = `dir(1) ‖ 0x000000 ‖ seq_be(8)`. */
  #nextNonce(): Uint8Array<ArrayBuffer> {
    const nonce = new Uint8Array(12);
    nonce[0] = this.#dir;
    new DataView(nonce.buffer).setBigUint64(4, this.#seq);
    this.#seq += 1n;
    return nonce;
  }

  /** Seals `plaintext` with the given associated data (16-byte GCM tag appended). */
  async seal(aad: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array> {
    const ciphertext = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: this.#nextNonce(), additionalData: aad.slice().buffer },
      this.#key,
      plaintext.slice().buffer,
    );
    return new Uint8Array(ciphertext);
  }

  /**
   * Opens a sealed record. Advances the sequence counter on EVERY call
   * (including AEAD failures) so a rejected/forged record cannot be retried
   * under a later sequence number (anti-probe). On {@link AkxRecordError} the
   * caller must drop the session — the streams are desynchronised.
   */
  async open(aad: Uint8Array, ciphertext: Uint8Array): Promise<Uint8Array> {
    const nonce = this.#nextNonce();
    try {
      const plaintext = await globalThis.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonce, additionalData: aad.slice().buffer },
        this.#key,
        ciphertext.slice().buffer,
      );
      return new Uint8Array(plaintext);
    } catch (cause) {
      throw new AkxRecordError('record authentication failed', { cause });
    }
  }

  /** Number of records processed in this direction (observability / tests). */
  get seq(): bigint {
    return this.#seq;
  }
}
