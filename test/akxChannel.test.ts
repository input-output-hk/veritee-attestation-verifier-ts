// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest';
import { AkxChannelBinder, ChannelBindingError, bytesToBase64, type ChannelBindingMaterial } from '../src/index.js';
import { FakeEnclave, UPSTREAM_MARKER } from './helpers/akx.js';

const SERVER = 'https://enclave.mock';
const API_URL = 'https://api.unused.example';

async function setup() {
  const enclave = await FakeEnclave.create();
  const binder = new AkxChannelBinder({ akxServerUrl: SERVER, fetchImpl: enclave.fetch });
  const material: ChannelBindingMaterial = {
    kind: 'akx-epoch-key',
    epoch: enclave.epoch,
    epochPublic: enclave.epochPublic,
  };
  return { enclave, binder, material };
}

const ascii = (s: string) => new TextEncoder().encode(s);

describe('AkxChannelBinder', () => {
  it('establishes a session and tunnels prove() through /proxy', async () => {
    const { binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    expect(channel.binding.kind).toBe('akx-epoch-key');
    expect(await channel.isUsable()).toBe(true);

    const request = ascii('prove this');
    const response = await channel.prove({ body: request });
    expect(response.status).toBe(200);
    expect(response.body).toEqual(new Uint8Array([...request, UPSTREAM_MARKER]));
  });

  it('keeps sequence continuity across multiple prove() calls', async () => {
    const { binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    for (const message of ['one', '', 'three', 'four']) {
      const response = await channel.prove({ body: ascii(message) });
      expect(response.body).toEqual(new Uint8Array([...ascii(message), UPSTREAM_MARKER]));
    }
  });

  it('encodes the HTTP envelope inside the record and preserves binary bodies and upstream headers', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    const body = new Uint8Array([0, 255, 128, 1, 0]);
    const response = await channel.prove({ body });
    expect(enclave.tunnelRequests).toEqual([{
      version: 1,
      request: {
        method: 'POST', path: '/prove', query: [],
        headers: { 'content-type': 'application/octet-stream' },
        body: bytesToBase64(body),
      },
    }]);
    expect(response).toEqual({
      status: 200,
      headers: { 'content-type': 'application/octet-stream' },
      body: new Uint8Array([...body, UPSTREAM_MARKER]),
    });
  });

  it('normalizes Content-Type and omits headers outside the server allowlist', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    await channel.prove({ body: ascii('{}'), headers: {
      'Content-Type': 'application/json', authorization: 'not-forwarded', accept: 'not-forwarded',
    } });
    expect(enclave.tunnelRequests[0]).toMatchObject({
      request: { headers: { 'content-type': 'application/json' } },
    });
    expect((enclave.tunnelRequests[0] as { request: { headers: object } }).request.headers)
      .toEqual({ 'content-type': 'application/json' });
  });

  it('returns upstream application errors and keeps record counters usable for the next proof', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    enclave.upstreamStatus = 422;
    enclave.upstreamHeaders = { 'content-type': 'text/plain' };
    const response = await channel.prove({ body: ascii('invalid') });
    expect(response.status).toBe(422);
    expect(response.headers).toEqual({ 'content-type': 'text/plain' });
    expect(response.body).toEqual(new Uint8Array([...ascii('invalid'), UPSTREAM_MARKER]));
    expect(await channel.isUsable()).toBe(true);
    enclave.upstreamStatus = 200;
    expect((await channel.prove({ body: ascii('valid') })).status).toBe(200);
  });

  it('accepts an empty upstream response body', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    enclave.proxyResponsePlaintext = ascii(JSON.stringify({
      version: 1, response: { status: 204, headers: {}, body: '' },
    }));
    expect(await channel.prove({ body: new Uint8Array(0) })).toEqual({
      status: 204, headers: {}, body: new Uint8Array(0),
    });
    expect(await channel.isUsable()).toBe(true);
  });

  it.each([
    ['legacy raw response', 'raw proof bytes'],
    ['null envelope', 'null'],
    ['unsupported version', JSON.stringify({ version: 2, response: { status: 200, headers: {}, body: '' } })],
    ['missing response', JSON.stringify({ version: 1 })],
    ['invalid status', JSON.stringify({ version: 1, response: { status: 999, headers: {}, body: '' } })],
    ['fractional status', JSON.stringify({ version: 1, response: { status: 200.5, headers: {}, body: '' } })],
    ['string status', JSON.stringify({ version: 1, response: { status: '200', headers: {}, body: '' } })],
    ['invalid headers', JSON.stringify({ version: 1, response: { status: 200, headers: { 'content-type': 1 }, body: '' } })],
    ['array headers', JSON.stringify({ version: 1, response: { status: 200, headers: [], body: '' } })],
    ['missing body', JSON.stringify({ version: 1, response: { status: 200, headers: {} } })],
    ['invalid base64', JSON.stringify({ version: 1, response: { status: 200, headers: {}, body: '%%%' } })],
  ])('rejects %s in an authenticated response and invalidates the channel', async (_, plaintext) => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    enclave.proxyResponsePlaintext = ascii(plaintext);
    await expect(channel.prove({ body: ascii('request') })).rejects.toThrow(/HTTP tunnel response/);
    expect(await channel.isUsable()).toBe(false);
    await expect(channel.prove({ body: ascii('retry') })).rejects.toThrow(/no longer usable/);
  });

  it('runs independent concurrent sessions (distinct sids)', async () => {
    const { enclave, binder, material } = await setup();
    const one = await binder.bind(API_URL, material);
    const two = await binder.bind(API_URL, material);
    expect(enclave.sessions.size).toBe(2);
    expect((await one.prove({ body: ascii('a') })).body).toEqual(
      new Uint8Array([...ascii('a'), UPSTREAM_MARKER]),
    );
    expect((await two.prove({ body: ascii('b') })).body).toEqual(
      new Uint8Array([...ascii('b'), UPSTREAM_MARKER]),
    );
    // Interleaved use keeps each session's counters consistent.
    expect((await one.prove({ body: ascii('c') })).body).toEqual(
      new Uint8Array([...ascii('c'), UPSTREAM_MARKER]),
    );
  });

  it('tunnels request() to the method, path and query it names', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    const body = ascii('preimage');
    const response = await channel.request({ path: '/check', query: [['v', '1']], body });
    expect(response.status).toBe(200);
    expect(response.body).toEqual(new Uint8Array([...body, UPSTREAM_MARKER]));
    await channel.request({ method: 'GET', path: '/check' });
    expect(enclave.tunnelRequests).toEqual([
      {
        version: 1,
        request: {
          method: 'POST', path: '/check', query: [['v', '1']],
          headers: { 'content-type': 'application/octet-stream' },
          body: bytesToBase64(body),
        },
      },
      {
        version: 1,
        request: {
          method: 'GET', path: '/check', query: [],
          headers: { 'content-type': 'application/octet-stream' },
          body: '',
        },
      },
    ]);
  });

  it('carries /check and /prove on one session', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    expect((await channel.request({ path: '/check', body: ascii('w') })).status).toBe(200);
    expect((await channel.prove({ body: ascii('w') })).status).toBe(200);
    expect(enclave.sessions.size).toBe(1);
    expect(enclave.tunnelRequests.map((e) => (e as { request: { path: string } }).request.path))
      .toEqual(['/check', '/prove']);
  });

  it('sends concurrent requests one at a time, in call order', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    // If both records were in flight together, the first would arrive last and
    // fail authentication on its sequence number.
    enclave.proxyArrivalDelaysMs = [30, 0, 0];
    const responses = await Promise.all([
      channel.request({ path: '/check', body: ascii('one') }),
      channel.prove({ body: ascii('two') }),
      channel.prove({ body: ascii('three') }),
    ]);
    expect(responses.map((r) => r.status)).toEqual([200, 200, 200]);
    expect(responses.map((r) => r.body)).toEqual(
      ['one', 'two', 'three'].map((m) => new Uint8Array([...ascii(m), UPSTREAM_MARKER])),
    );
    expect(enclave.tunnelRequests.map((e) => (e as { request: { path: string } }).request.path))
      .toEqual(['/check', '/prove', '/prove']);
    expect(await channel.isUsable()).toBe(true);
  });

  it('fails the requests queued behind one that breaks the channel', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    enclave.tamperNextProxyResponse = true;
    const results = await Promise.allSettled([
      channel.prove({ body: ascii('one') }),
      channel.prove({ body: ascii('two') }),
    ]);
    expect(results.map((r) => r.status)).toEqual(['rejected', 'rejected']);
    expect((results[1] as PromiseRejectedResult).reason.message).toMatch(/no longer usable/);
    // The second request never left: nothing is sent on a channel known to be broken.
    expect(enclave.tunnelRequests).toHaveLength(1);
  });

  it('a path outside the deployment allowlist is refused and drops the session', async () => {
    const { binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    await expect(channel.request({ path: '/ready', method: 'GET' })).rejects.toThrow(/403.*allowlist/);
    expect(await channel.isUsable()).toBe(false);
  });

  it.each([
    ['relative path', { path: 'check' }],
    ['query in the path', { path: '/check?x=1' }],
    ['fragment in the path', { path: '/check#x' }],
    ['scheme-relative path', { path: '//evil.example/check' }],
    ['unsupported method', { path: '/check', method: 'TRACE' as never }],
    ['non-positive timeout', { path: '/check', timeoutMs: 0 }],
  ])('refuses a malformed request (%s) without sealing a record', async (_, request) => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    await expect(channel.request(request)).rejects.toBeInstanceOf(ChannelBindingError);
    expect(enclave.tunnelRequests).toHaveLength(0);
    // No sequence number was used, so the channel still works.
    expect(await channel.isUsable()).toBe(true);
    expect((await channel.prove({ body: ascii('ok') })).status).toBe(200);
  });

  it('applies a per-request timeout in place of the binder default', async () => {
    const enclave = await FakeEnclave.create();
    const timeouts: boolean[] = [];
    const fetchImpl: typeof fetch = async (input, init) => {
      if (!new URL(input.toString()).pathname.endsWith('/proxy')) return enclave.fetch(input, init);
      // A server that never answers: only the request's own signal ends the call.
      return new Promise<Response>((_, reject) => {
        init!.signal!.addEventListener('abort', () => {
          timeouts.push(true);
          reject(init!.signal!.reason);
        });
      });
    };
    const binder = new AkxChannelBinder({ akxServerUrl: SERVER, fetchImpl, requestTimeoutMs: 60_000 });
    const channel = await binder.bind(API_URL, {
      kind: 'akx-epoch-key', epoch: enclave.epoch, epochPublic: enclave.epochPublic,
    });
    await expect(channel.prove({ body: ascii('slow'), timeoutMs: 25 })).rejects.toBeInstanceOf(
      ChannelBindingError,
    );
    expect(timeouts).toEqual([true]);
    expect(await channel.isUsable()).toBe(false);
  });

  it('rejects SPKI material (wrong binder for it)', async () => {
    const { binder } = await setup();
    await expect(
      binder.bind(API_URL, { kind: 'spki-pin', spkiSha256: 'ab'.repeat(32) }),
    ).rejects.toBeInstanceOf(ChannelBindingError);
  });

  it('rejects a handshake signed by the wrong epoch key (MITM / rotation)', async () => {
    const { enclave, binder, material } = await setup();
    enclave.signWithWrongKey = true;
    await expect(binder.bind(API_URL, material)).rejects.toThrow(/epoch signature/);
    // The pending server-side session never gets our HPKE enc.
    for (const session of enclave.sessions.values()) {
      expect(session.c2s).toBeUndefined();
    }
  });

  it('rejects when the verified epoch key differs from the server’s (bad attestation path)', async () => {
    const { binder } = await setup();
    const other = await FakeEnclave.create();
    // Material claims a different epoch key than the one actually signing.
    await expect(
      binder.bind(API_URL, { kind: 'akx-epoch-key', epoch: 1, epochPublic: other.epochPublic }),
    ).rejects.toThrow(/epoch signature/);
  });

  it('fails bind() when /session/complete errors', async () => {
    const { enclave, binder, material } = await setup();
    enclave.failComplete = 503;
    await expect(binder.bind(API_URL, material)).rejects.toThrow(/503/);
  });

  it('a tampered proxy response fails authentication and drops the channel', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    enclave.tamperNextProxyResponse = true;
    await expect(channel.prove({ body: ascii('x') })).rejects.toThrow(/authentication/);
    expect(await channel.isUsable()).toBe(false);
    // Terminal: further proves refuse immediately (streams desynchronised).
    await expect(channel.prove({ body: ascii('y') })).rejects.toBeInstanceOf(ChannelBindingError);
  });

  it('a server-side session drop (404) marks the channel unusable — re-verify signal', async () => {
    const { enclave, binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    enclave.dropSessions();
    await expect(channel.prove({ body: ascii('x') })).rejects.toThrow(/404/);
    expect(await channel.isUsable()).toBe(false);
  });

  it('a closed channel is unusable and refuses to prove', async () => {
    const { binder, material } = await setup();
    const channel = await binder.bind(API_URL, material);
    await channel.close();
    expect(await channel.isUsable()).toBe(false);
    await expect(channel.prove({ body: new Uint8Array(0) })).rejects.toBeInstanceOf(
      ChannelBindingError,
    );
  });

  it('rejects a malformed epoch public key up front', async () => {
    const { binder } = await setup();
    await expect(
      binder.bind(API_URL, { kind: 'akx-epoch-key', epoch: 1, epochPublic: new Uint8Array(31) }),
    ).rejects.toThrow(/32/);
  });
});
