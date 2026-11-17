// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createInterface, type Interface } from 'node:readline';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AkxChannelBinder, bytesToBase64, base64ToBytes } from '../src/index.js';
import { reportDataFor, transcriptHash, verifyEpochSig } from '../src/akx/index.js';

/**
 * End-to-end interop against the REAL Rust `akx` crypto, via the crate's
 * `enclave_stub` example (veritee-vm, `server/akx/examples/enclave_stub.rs`) —
 * the same harness the Python reference client is tested against. This is the
 * authoritative HPKE interop check: prove() round-trips only if TS and Rust
 * derive identical record keys.
 *
 * Use the HTTP-envelope-aware stub from veritee-vm PR #53 (the legacy
 * raw-byte echo stub is incompatible). Build it and set AKX_ENCLAVE_STUB:
 *
 *   cd <veritee-vm>/server/akx && cargo build --example enclave_stub
 *   AKX_ENCLAVE_STUB=<veritee-vm>/server/akx/target/debug/examples/enclave_stub npm test
 *
 * Skipped (like the Python suite) when the binary is unavailable.
 */

const STUB = process.env['AKX_ENCLAVE_STUB'];
const stubAvailable = !!STUB && existsSync(STUB);

/** Fake-attester bundle prefix (`akx::attest::FAKE_ATTESTATION_PREFIX`). */
const FAKE_PREFIX = new TextEncoder().encode('FAKE');

/** Line-oriented JSON RPC over the stub's stdin/stdout. */
class EnclaveStub {
  readonly epoch: number;
  readonly epochPublic: Uint8Array;
  readonly attestation: Uint8Array;
  readonly #proc: ChildProcessWithoutNullStreams;
  readonly #lines: AsyncIterator<string>;

  private constructor(
    proc: ChildProcessWithoutNullStreams,
    rl: Interface,
    hello: { epoch: number; epochPublic: string; attestation: string },
  ) {
    this.#proc = proc;
    this.#lines = rl[Symbol.asyncIterator]();
    this.epoch = hello.epoch;
    this.epochPublic = base64ToBytes(hello.epochPublic);
    this.attestation = base64ToBytes(hello.attestation);
  }

  static async spawn(binary: string): Promise<EnclaveStub> {
    const proc = spawn(binary, [], { stdio: ['pipe', 'pipe', 'inherit'] });
    const rl = createInterface({ input: proc.stdout });
    const first = await rl[Symbol.asyncIterator]().next();
    if (first.done) throw new Error('enclave_stub exited before the hello line');
    return new EnclaveStub(proc, rl, JSON.parse(first.value));
  }

  /** Requests are strictly sequential (one response line per request line). */
  async rpc(request: Record<string, string>): Promise<Record<string, string>> {
    this.#proc.stdin.write(`${JSON.stringify(request)}\n`);
    const next = await this.#lines.next();
    if (next.done) throw new Error('enclave_stub closed its stdout');
    return JSON.parse(next.value) as Record<string, string>;
  }

  /** Adapts the stub RPC to the fetch calls AkxChannelBinder makes. */
  readonly fetch: typeof fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const path = new URL(input.toString()).pathname;
    const body = JSON.parse((init?.body as string) ?? '{}') as Record<string, string>;
    if (path === '/session') {
      const resp = await this.rpc({ cmd: 'session', sid: body['sid']!, nonceC: body['nonceC']! });
      return jsonResponse(resp);
    }
    if (path === '/session/complete') {
      const resp = await this.rpc({ cmd: 'complete', sid: body['sid']!, enc: body['enc']! });
      return 'error' in resp
        ? new Response(String(resp['error']), { status: 400 })
        : new Response(null, { status: 204 });
    }
    if (path === '/proxy') {
      const resp = await this.rpc({ cmd: 'proxy', sid: body['sid']!, ciphertext: body['ciphertext']! });
      return 'error' in resp ? new Response(String(resp['error']), { status: 400 }) : jsonResponse(resp);
    }
    return new Response('not found', { status: 404 });
  }) as typeof fetch;

  close(): void {
    this.#proc.stdin.end();
    this.#proc.kill();
  }
}

function jsonResponse(body: Record<string, string>): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  });
}

describe.skipIf(!stubAvailable)('TS ↔ Rust akx interop (enclave_stub)', () => {
  let stub: EnclaveStub;
  beforeAll(async () => {
    stub = await EnclaveStub.spawn(STUB!);
  });
  afterAll(() => stub?.close());

  const binder = () =>
    new AkxChannelBinder({ akxServerUrl: 'http://stub.local:8000', fetchImpl: stub.fetch, allowInsecureHttp: true });
  const material = () =>
    ({ kind: 'akx-epoch-key', epoch: stub.epoch, epochPublic: stub.epochPublic }) as const;
  const ascii = (s: string) => new TextEncoder().encode(s);

  it('Rust-computed vectors match the TS implementation at runtime', async () => {
    const vectors = await stub.rpc({ cmd: 'vectors' });
    const transcript = await transcriptHash(
      ascii('vec-sid'),
      ascii('vec-nonce'),
      ascii('vec-enclave-session-public-key!!'),
    );
    expect(bytesToBase64(transcript)).toBe(vectors['transcriptHash']);
    const reportData = await reportDataFor(42, new Uint8Array(32).fill(7));
    expect(bytesToBase64(reportData)).toBe(vectors['reportData']);
  });

  it('the fake attestation bundle binds the epoch key (Warden stand-in)', async () => {
    const expected = new Uint8Array([
      ...FAKE_PREFIX,
      ...(await reportDataFor(stub.epoch, stub.epochPublic)),
    ]);
    expect(stub.attestation).toEqual(expected);
  });

  it('the Rust epoch key verifies TS-side over a real handshake transcript', async () => {
    const sid = ascii('interop-sid');
    const nonceC = ascii('interop-nonce');
    const hello = await stub.rpc({ cmd: 'session', sid: bytesToBase64(sid), nonceC: bytesToBase64(nonceC) });
    const transcript = await transcriptHash(sid, nonceC, base64ToBytes(hello['enclaveSessionPub']!));
    expect(
      await verifyEpochSig(stub.epochPublic, transcript, base64ToBytes(hello['signature']!)),
    ).toBe(true);
  });

  it('AkxChannelBinder establishes a session and prove() round-trips (HPKE interop)', async () => {
    const channel = await binder().bind('https://unused.example', material());
    // The stub upstream echoes the request with a trailing 0xAA marker.
    for (const message of ['hello dapp', '', 'another request']) {
      const response = await channel.prove({ body: ascii(message) });
      expect(response.status).toBe(200);
      expect(response.body).toEqual(new Uint8Array([...ascii(message), 0xaa]));
    }
    const bytes = Uint8Array.from({ length: 64 }, (_, i) => i);
    expect((await channel.prove({ body: bytes })).body).toEqual(new Uint8Array([...bytes, 0xaa]));
  });

  it('multiple sessions are independent with consistent sequence counters', async () => {
    const one = await binder().bind('https://unused.example', material());
    const two = await binder().bind('https://unused.example', material());
    expect((await one.prove({ body: ascii('a') })).body).toEqual(new Uint8Array([...ascii('a'), 0xaa]));
    expect((await two.prove({ body: ascii('b') })).body).toEqual(new Uint8Array([...ascii('b'), 0xaa]));
    expect((await one.prove({ body: ascii('c') })).body).toEqual(new Uint8Array([...ascii('c'), 0xaa]));
    expect((await two.prove({ body: ascii('d') })).body).toEqual(new Uint8Array([...ascii('d'), 0xaa]));
  });

  it('rejects a handshake when trusting a different epoch key', async () => {
    await expect(
      binder().bind('https://unused.example', {
        kind: 'akx-epoch-key',
        epoch: stub.epoch,
        epochPublic: new Uint8Array(32).fill(9),
      }),
    ).rejects.toThrow(/epoch signature/);
  });
});
