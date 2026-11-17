// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest';
import {
  AkxRecordError,
  DIR_C2S,
  DIR_S2C,
  EXPORT_C2S,
  EXPORT_S2C,
  RecordKey,
  generateX25519KeyPair,
  hpkeExport,
  importX25519KeyPair,
  reportDataFor,
  setupBaseS,
  transcriptHash,
  u64be,
  verifyEpochSig,
} from '../src/akx/index.js';
import { setupBaseR } from './helpers/akx.js';

const subtle = globalThis.crypto.subtle;
const ascii = (s: string) => new TextEncoder().encode(s);
const b64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// ---------------------------------------------------------------------------
// Cross-implementation vectors, captured from the Rust `akx` crate
// (`cargo run --example enclave_stub -- vectors`, veritee-vm PR #16). They are
// the same vectors the Python reference client is tested against, so all three
// implementations are pinned to identical byte layouts.
// ---------------------------------------------------------------------------

const VEC_SID = ascii('vec-sid');
const VEC_NONCE = ascii('vec-nonce');
const VEC_SESSION_PUB = ascii('vec-enclave-session-public-key!!'); // 32 bytes
const VEC_TRANSCRIPT = b64('wO9wanpkZolFsJlOcTGiXy5htcNs5ND02mU+9gEB5ig=');
const VEC_EPOCH = 42;
const VEC_EPOCH_PUB = new Uint8Array(32).fill(7);
const VEC_REPORT_DATA = b64(
  'DMhoVbav/EIG1PRdT2Ga9HHtO4UsBwvrN2+E4xdduysAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
);

describe('akx transcript + report_data (Rust vectors)', () => {
  it('transcriptHash matches the Rust vector', async () => {
    expect(VEC_SESSION_PUB.length).toBe(32);
    expect(await transcriptHash(VEC_SID, VEC_NONCE, VEC_SESSION_PUB)).toEqual(VEC_TRANSCRIPT);
  });

  it('reportDataFor matches the Rust vector (digest ‖ zero padding)', async () => {
    const got = await reportDataFor(VEC_EPOCH, VEC_EPOCH_PUB);
    expect(got).toEqual(VEC_REPORT_DATA);
    expect(got.length).toBe(64);
    expect(got.subarray(32).every((byte) => byte === 0)).toBe(true);
  });

  it('reportDataFor rejects a wrong-length epoch key', async () => {
    await expect(reportDataFor(1, new Uint8Array(31))).rejects.toThrow(/32 bytes/);
  });

  it('length-prefixed absorption is injective (shifting a boundary changes the hash)', async () => {
    const a = await transcriptHash(ascii('ab'), ascii('c'), VEC_SESSION_PUB);
    const shifted = await transcriptHash(ascii('a'), ascii('bc'), VEC_SESSION_PUB);
    expect(a).not.toEqual(shifted);
  });

  it('u64be encodes big-endian and rejects out-of-range values', () => {
    expect(u64be(42)).toEqual(new Uint8Array([0, 0, 0, 0, 0, 0, 0, 42]));
    expect(u64be(0x0102030405060708n)).toEqual(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
    expect(() => u64be(-1)).toThrow(/out of range/);
    expect(() => u64be(1n << 64n)).toThrow(/out of range/);
  });
});

describe('akx epoch signatures (Ed25519)', () => {
  const generate = async () => {
    const pair = (await subtle.generateKey({ name: 'Ed25519' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const publicBytes = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
    return { pair, publicBytes };
  };

  it('accepts a valid signature and rejects tampering', async () => {
    const { pair, publicBytes } = await generate();
    const message = ascii('transcript');
    const signature = new Uint8Array(await subtle.sign('Ed25519', pair.privateKey, message));

    expect(await verifyEpochSig(publicBytes, message, signature)).toBe(true);
    expect(await verifyEpochSig(publicBytes, ascii('other'), signature)).toBe(false);

    const tampered = signature.slice();
    tampered[0]! ^= 0x01;
    expect(await verifyEpochSig(publicBytes, message, tampered)).toBe(false);
  });

  it('rejects a signature from a different epoch key', async () => {
    const alice = await generate();
    const mallory = await generate();
    const message = ascii('transcript');
    const signature = new Uint8Array(await subtle.sign('Ed25519', mallory.pair.privateKey, message));
    expect(await verifyEpochSig(alice.publicBytes, message, signature)).toBe(false);
  });

  it('rejects malformed keys and signatures without throwing', async () => {
    expect(await verifyEpochSig(new Uint8Array(31), ascii('m'), new Uint8Array(64))).toBe(false);
    expect(await verifyEpochSig(new Uint8Array(32), ascii('m'), new Uint8Array(63))).toBe(false);
  });
});

describe('akx HPKE (SetupBaseS + export)', () => {
  it('is deterministic for a fixed ephemeral key, and contexts separate', async () => {
    const recipient = await generateX25519KeyPair();
    const pkR = new Uint8Array(await subtle.exportKey('raw', recipient.publicKey));
    const ephemeral = await generateX25519KeyPair();
    const info = ascii('info');

    const one = await setupBaseS(pkR, info, ephemeral);
    const two = await setupBaseS(pkR, info, ephemeral);
    expect(one.enc).toEqual(two.enc);
    expect(one.exporterSecret).toEqual(two.exporterSecret);

    const c2s = await hpkeExport(one.exporterSecret, EXPORT_C2S, 32);
    const s2c = await hpkeExport(one.exporterSecret, EXPORT_S2C, 32);
    expect(c2s).not.toEqual(s2c);
  });

  it('fresh ephemerals give distinct enc/secrets (forward secrecy)', async () => {
    const recipient = await generateX25519KeyPair();
    const pkR = new Uint8Array(await subtle.exportKey('raw', recipient.publicKey));
    const one = await setupBaseS(pkR, ascii('info'));
    const two = await setupBaseS(pkR, ascii('info'));
    expect(one.enc).not.toEqual(two.enc);
    expect(one.exporterSecret).not.toEqual(two.exporterSecret);
  });

  it('sender and recipient derive the same exporter secret (loopback)', async () => {
    const recipient = await generateX25519KeyPair();
    const pkR = new Uint8Array(await subtle.exportKey('raw', recipient.publicKey));
    const info = await transcriptHash(ascii('sid'), ascii('nonce'), pkR);

    const sender = await setupBaseS(pkR, info);
    const recipientExporter = await setupBaseR(recipient, sender.enc, info);
    expect(sender.exporterSecret).toEqual(recipientExporter);
  });

  it('different info (transcript) yields different secrets — anti-splicing', async () => {
    const recipient = await generateX25519KeyPair();
    const pkR = new Uint8Array(await subtle.exportKey('raw', recipient.publicKey));
    const ephemeral = await generateX25519KeyPair();
    const one = await setupBaseS(pkR, ascii('transcript-1'), ephemeral);
    const two = await setupBaseS(pkR, ascii('transcript-2'), ephemeral);
    expect(one.exporterSecret).not.toEqual(two.exporterSecret);
  });

  it('round-trips a raw keypair through importX25519KeyPair', async () => {
    const pair = await generateX25519KeyPair();
    const pub = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
    const jwk = await subtle.exportKey('jwk', pair.privateKey);
    const priv = b64url(jwk.d!);
    const imported = await importX25519KeyPair(priv, pub);
    expect(new Uint8Array(await subtle.exportKey('raw', imported.publicKey))).toEqual(pub);
  });
});

function b64url(s: string): Uint8Array {
  const normalized = s.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(normalized), (c) => c.charCodeAt(0));
}

describe('akx record layer (AES-256-GCM)', () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i);
  const aad = ascii('sid');

  it('round-trips records in order (including empty payloads)', async () => {
    const sender = await RecordKey.create(key, DIR_C2S);
    const receiver = await RecordKey.create(key, DIR_C2S);
    for (const message of ['hello', '', 'second message']) {
      const ct = await sender.seal(aad, ascii(message));
      expect(new TextDecoder().decode(await receiver.open(aad, ct))).toBe(message);
    }
    expect(sender.seq).toBe(3n);
    expect(receiver.seq).toBe(3n);
  });

  it('rejects a tampered record and a wrong AAD', async () => {
    const sender = await RecordKey.create(key, DIR_C2S);
    const tamperReceiver = await RecordKey.create(key, DIR_C2S);
    const aadReceiver = await RecordKey.create(key, DIR_C2S);

    const ct = await sender.seal(aad, ascii('payload'));
    const tampered = ct.slice();
    tampered[0]! ^= 0x01;
    await expect(tamperReceiver.open(aad, tampered)).rejects.toBeInstanceOf(AkxRecordError);
    await expect(aadReceiver.open(ascii('other-sid'), ct)).rejects.toBeInstanceOf(AkxRecordError);
  });

  it('separates directions: a c2s record does not open as s2c', async () => {
    const c2s = await RecordKey.create(key, DIR_C2S);
    const s2c = await RecordKey.create(key, DIR_S2C);
    const ct = await c2s.seal(aad, ascii('payload'));
    await expect(s2c.open(aad, ct)).rejects.toBeInstanceOf(AkxRecordError);
  });

  it('advances the sequence on failed opens (anti-probe), desynchronising the stream', async () => {
    const sender = await RecordKey.create(key, DIR_C2S);
    const receiver = await RecordKey.create(key, DIR_C2S);

    const first = await sender.seal(aad, ascii('first'));
    const forged = first.slice();
    forged[first.length - 1]! ^= 0xff;
    await expect(receiver.open(aad, forged)).rejects.toBeInstanceOf(AkxRecordError);
    expect(receiver.seq).toBe(1n);
    // The genuine record now fails too — seq 1 on the receiver vs 0 on the wire.
    await expect(receiver.open(aad, first)).rejects.toBeInstanceOf(AkxRecordError);
  });

  it('rejects replayed and reordered records', async () => {
    const sender = await RecordKey.create(key, DIR_C2S);
    const receiver = await RecordKey.create(key, DIR_C2S);
    const one = await sender.seal(aad, ascii('one'));
    const two = await sender.seal(aad, ascii('two'));

    await receiver.open(aad, one);
    // Replay of record one under seq 1 fails.
    await expect(receiver.open(aad, one)).rejects.toBeInstanceOf(AkxRecordError);

    const reordered = await RecordKey.create(key, DIR_C2S);
    await expect(reordered.open(aad, two)).rejects.toBeInstanceOf(AkxRecordError);
  });

  it('rejects a wrong-length key or unknown direction', async () => {
    await expect(RecordKey.create(new Uint8Array(16), DIR_C2S)).rejects.toThrow(/32 bytes/);
    await expect(RecordKey.create(key, 0x03)).rejects.toThrow(/direction/);
  });
});

describe('akx end-to-end handshake shape (client vs test enclave)', () => {
  it('derives identical directional record keys on both sides', async () => {
    // Enclave side: epoch key + fresh session key, signs the transcript.
    const epochPair = (await subtle.generateKey({ name: 'Ed25519' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const epochPublic = new Uint8Array(await subtle.exportKey('raw', epochPair.publicKey));
    const sessionPair = await generateX25519KeyPair();
    const sessionPublic = new Uint8Array(await subtle.exportKey('raw', sessionPair.publicKey));

    // Client hello.
    const sid = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const nonceC = globalThis.crypto.getRandomValues(new Uint8Array(32));

    // Server hello: signature over the transcript.
    const transcript = await transcriptHash(sid, nonceC, sessionPublic);
    const signature = new Uint8Array(
      await subtle.sign('Ed25519', epochPair.privateKey, transcript),
    );

    // Client: verify, encapsulate, derive.
    expect(await verifyEpochSig(epochPublic, transcript, signature)).toBe(true);
    const { enc, exporterSecret } = await setupBaseS(sessionPublic, transcript);
    const clientC2s = await RecordKey.create(await hpkeExport(exporterSecret, EXPORT_C2S, 32), DIR_C2S);
    const clientS2c = await RecordKey.create(await hpkeExport(exporterSecret, EXPORT_S2C, 32), DIR_S2C);

    // Enclave: decapsulate and derive the mirror keys.
    const enclaveExporter = await setupBaseR(sessionPair, enc, transcript);
    const enclaveC2s = await RecordKey.create(await hpkeExport(enclaveExporter, EXPORT_C2S, 32), DIR_C2S);
    const enclaveS2c = await RecordKey.create(await hpkeExport(enclaveExporter, EXPORT_S2C, 32), DIR_S2C);

    // Tunnel a request and a response.
    const request = ascii('prove this');
    const requestCt = await clientC2s.seal(sid, request);
    expect(await enclaveC2s.open(sid, requestCt)).toEqual(request);

    const response = ascii('proof bytes');
    const responseCt = await enclaveS2c.seal(sid, response);
    expect(await clientS2c.open(sid, responseCt)).toEqual(response);
  });
});
