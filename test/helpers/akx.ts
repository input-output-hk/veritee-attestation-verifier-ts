// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import {
  DIR_C2S,
  DIR_S2C,
  EXPORT_C2S,
  EXPORT_S2C,
  HPKE_SUITE_ID,
  KEM_SUITE_ID,
  RecordKey,
  concatBytes,
  generateX25519KeyPair,
  hpkeExport,
  labeledExtract,
  labeledExpand,
  transcriptHash,
} from '../../src/akx/index.js';
import { base64ToBytes, bytesToBase64 } from '../../src/pcr15.js';

const subtle = globalThis.crypto.subtle;

/**
 * Test-only recipient side of DHKEM/HPKE (the enclave's role in the AKX
 * handshake), built from the exported labeled-KDF primitives. Returns the
 * exporter secret; a successful round-trip against the client's `setupBaseS`
 * proves both sides derive identical record keys.
 */
export async function setupBaseR(
  recipient: CryptoKeyPair,
  enc: Uint8Array,
  info: Uint8Array,
): Promise<Uint8Array> {
  const pkRm = new Uint8Array(await subtle.exportKey('raw', recipient.publicKey));
  const encKey = await subtle.importKey('raw', enc.slice().buffer, { name: 'X25519' }, false, []);
  const dh = new Uint8Array(
    await subtle.deriveBits({ name: 'X25519', public: encKey }, recipient.privateKey, 256),
  );
  const kemContext = concatBytes(enc, pkRm);
  const empty = new Uint8Array(0);
  const eaePrk = await labeledExtract(empty, KEM_SUITE_ID, 'eae_prk', dh);
  const sharedSecret = await labeledExpand(eaePrk, KEM_SUITE_ID, 'shared_secret', kemContext, 32);
  const pskIdHash = await labeledExtract(empty, HPKE_SUITE_ID, 'psk_id_hash', empty);
  const infoHash = await labeledExtract(empty, HPKE_SUITE_ID, 'info_hash', info);
  const ksContext = concatBytes(new Uint8Array([0x00]), pskIdHash, infoHash);
  const secret = await labeledExtract(sharedSecret, HPKE_SUITE_ID, 'secret', empty);
  return labeledExpand(secret, HPKE_SUITE_ID, 'exp', ksContext, 32);
}

interface EnclaveSession {
  sessionPair: CryptoKeyPair;
  transcript: Uint8Array;
  c2s?: RecordKey;
  s2c?: RecordKey;
}

/** The DApp-upstream marker the Rust `enclave_stub` appends to echoed requests. */
export const UPSTREAM_MARKER = 0xaa;

/**
 * In-process fake of the AKX server routes (`/session`, `/session/complete`,
 * `/proxy`), exposed as a `fetch` implementation — the TS analogue of the
 * Rust `enclave_stub` the Python interop tests drive. The upstream DApp is an
 * echo that appends {@link UPSTREAM_MARKER}.
 */
export class FakeEnclave {
  epoch = 7;
  epochPair!: CryptoKeyPair;
  epochPublic!: Uint8Array;
  readonly sessions = new Map<string, EnclaveSession>();
  /** Flip a byte in the next /proxy response ciphertext (MITM/corruption). */
  tamperNextProxyResponse = false;
  /** Sign ServerHello transcripts with a different key (epoch rotation/MITM). */
  signWithWrongKey = false;
  /** Fail /session/complete with this HTTP status, if set. */
  failComplete?: number;
  /** Requests observed after authenticating and decrypting the record. */
  readonly tunnelRequests: unknown[] = [];
  upstreamStatus = 200;
  upstreamHeaders: Record<string, string> = { 'content-type': 'application/octet-stream' };
  /** Override the authenticated response plaintext to exercise envelope validation. */
  proxyResponsePlaintext?: Uint8Array;
  /** The deployment's proxy allowlist. Any other path is refused and drops the session. */
  allowedPaths = new Set(['/prove', '/check']);
  /**
   * Network delay in ms before each /proxy call reaches the enclave, consumed
   * in arrival order. Lets a test deliver two in-flight records swapped.
   */
  proxyArrivalDelaysMs: number[] = [];

  static async create(): Promise<FakeEnclave> {
    const enclave = new FakeEnclave();
    enclave.epochPair = (await subtle.generateKey({ name: 'Ed25519' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    enclave.epochPublic = new Uint8Array(await subtle.exportKey('raw', enclave.epochPair.publicKey));
    return enclave;
  }

  /** Drops all server-side sessions (simulates TTL eviction / restart). */
  dropSessions(): void {
    this.sessions.clear();
  }

  readonly fetch: typeof fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input.toString());
    const body = init?.body ? (JSON.parse(init.body as string) as Record<string, string>) : {};
    switch (url.pathname) {
      case '/session':
        return this.#session(body);
      case '/session/complete':
        return this.#complete(body);
      case '/proxy': {
        const delayMs = this.proxyArrivalDelaysMs.shift() ?? 0;
        if (delayMs > 0) await new Promise((resolve) => setTimeout(resolve, delayMs));
        return this.#proxy(body);
      }
      default:
        return new Response('not found', { status: 404 });
    }
  }) as typeof fetch;

  async #session(body: Record<string, string>): Promise<Response> {
    const sid = base64ToBytes(body['sid']!);
    const nonceC = base64ToBytes(body['nonceC']!);
    const sessionPair = await generateX25519KeyPair();
    const sessionPublic = new Uint8Array(await subtle.exportKey('raw', sessionPair.publicKey));
    const transcript = await transcriptHash(sid, nonceC, sessionPublic);
    const signer = this.signWithWrongKey
      ? ((await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])) as CryptoKeyPair)
      : this.epochPair;
    const signature = new Uint8Array(await subtle.sign('Ed25519', signer.privateKey, transcript));
    this.sessions.set(body['sid']!, { sessionPair, transcript });
    return json({
      enclaveSessionPub: bytesToBase64(sessionPublic),
      signature: bytesToBase64(signature),
    });
  }

  async #complete(body: Record<string, string>): Promise<Response> {
    if (this.failComplete) return new Response('injected failure', { status: this.failComplete });
    const session = this.sessions.get(body['sid']!);
    if (!session) return new Response('unknown session', { status: 404 });
    if (session.c2s) return new Response('already established', { status: 409 });
    const exporter = await setupBaseR(session.sessionPair, base64ToBytes(body['enc']!), session.transcript);
    session.c2s = await RecordKey.create(await hpkeExport(exporter, EXPORT_C2S, 32), DIR_C2S);
    session.s2c = await RecordKey.create(await hpkeExport(exporter, EXPORT_S2C, 32), DIR_S2C);
    return new Response(null, { status: 204 });
  }

  async #proxy(body: Record<string, string>): Promise<Response> {
    const sidKey = body['sid']!;
    const session = this.sessions.get(sidKey);
    if (!session) return new Response('unknown session', { status: 404 });
    if (!session.c2s || !session.s2c) return new Response('not established', { status: 409 });
    const sid = base64ToBytes(sidKey);
    let plaintext: Uint8Array;
    try {
      plaintext = await session.c2s.open(sid, base64ToBytes(body['ciphertext']!));
    } catch {
      // Mirror the server: a bad record drops the session, coarse 400.
      this.sessions.delete(sidKey);
      return new Response('record error', { status: 400 });
    }
    const envelope = JSON.parse(new TextDecoder().decode(plaintext));
    this.tunnelRequests.push(envelope);
    const methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
    if (envelope.version !== 1 || !methods.includes(envelope.request?.method)) {
      this.sessions.delete(sidKey);
      return new Response('malformed tunnel request', { status: 400 });
    }
    if (!this.allowedPaths.has(envelope.request?.path)) {
      // Mirror the server: a path outside the allowlist drops the session.
      this.sessions.delete(sidKey);
      return new Response('tunnel path is not allowed', { status: 403 });
    }
    const payload = base64ToBytes(envelope.request.body);
    const upstream = new Uint8Array([...payload, UPSTREAM_MARKER]);
    const responsePlaintext = this.proxyResponsePlaintext ?? new TextEncoder().encode(JSON.stringify({
      version: 1,
      response: { status: this.upstreamStatus, headers: this.upstreamHeaders, body: bytesToBase64(upstream) },
    }));
    let responseCt = await session.s2c.seal(sid, responsePlaintext);
    if (this.tamperNextProxyResponse) {
      this.tamperNextProxyResponse = false;
      responseCt = responseCt.slice();
      responseCt[0]! ^= 0x01;
    }
    return json({ ciphertext: bytesToBase64(responseCt) });
  }
}

function json(body: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}
