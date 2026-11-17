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
