import { readFileSync } from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { ChannelBindingError, NodeTlsChannelBinder } from '../src/index.js';

// SPKI SHA-256 of the two committed self-signed fixtures (from openssl).
const SPKI_A = '2ea146db58318503c8a06e2d5b07838e18b43e345aedd8d25696def357798f5e';
const SPKI_B = '14946d88ad225ef305fed0d44d865320cc77e914022e7bc312a2b99ad5e5b226';

const pin = (spkiSha256: string) => ({ kind: 'spki-pin', spkiSha256 }) as const;

const readFixture = (name: string) =>
  readFileSync(fileURLToPath(new URL(`./fixtures/tls/${name}`, import.meta.url)));

function startServer(certName: 'a' | 'b', port = 0): Promise<{ server: https.Server; port: number }> {
  const server = https.createServer(
    { cert: readFixture(`${certName}.crt`), key: readFixture(`${certName}.key`) },
    (req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        res.writeHead(200, { 'x-echo-bytes': String(Buffer.concat(chunks).length) });
        res.end('PROVE-OK');
      });
    },
  );
  return new Promise((resolve) =>
    server.listen(port, '127.0.0.1', () =>
      resolve({ server, port: (server.address() as AddressInfo).port }),
    ),
  );
}

const servers: https.Server[] = [];
const track = (s: { server: https.Server; port: number }) => (servers.push(s.server), s);
const close = (s: https.Server) => new Promise<void>((r) => s.close(() => r()));
afterEach(async () => {
  while (servers.length) await close(servers.pop()!);
});

const binder = () => new NodeTlsChannelBinder({ connectTimeoutMs: 4000 });

describe('NodeTlsChannelBinder', () => {
  it('binds when the presented SPKI matches the attested pin', async () => {
    const { port } = track(await startServer('a'));
    const channel = await binder().bind(`https://127.0.0.1:${port}`, pin(SPKI_A));
    expect(channel.pinnedSpkiSha256).toBe(SPKI_A);
    expect(await channel.isUsable()).toBe(true);
    await channel.close();
  });

  it('proves over the pinned connection', async () => {
    const { port } = track(await startServer('a'));
    const channel = await binder().bind(`https://127.0.0.1:${port}`, pin(SPKI_A));
    const res = await channel.prove({ body: new TextEncoder().encode('hello-proof') });
    expect(res.status).toBe(200);
    expect(new TextDecoder().decode(res.body)).toBe('PROVE-OK');
    expect(res.headers?.['x-echo-bytes']).toBe('11');
    await channel.close();
  });

  it('rejects (does not hang) when the server accepts but never responds', async () => {
    // Server that keeps the request open forever — prove() must time out.
    const server = https.createServer(
      { cert: readFixture('a.crt'), key: readFixture('a.key') },
      () => {
        /* never write a response */
      },
    );
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    servers.push(server);
    const port = (server.address() as AddressInfo).port;

    const channel = await new NodeTlsChannelBinder({ connectTimeoutMs: 300 }).bind(
      `https://127.0.0.1:${port}`,
      pin(SPKI_A),
    );
    await expect(channel.prove({ body: new Uint8Array(1) })).rejects.toBeInstanceOf(
      ChannelBindingError,
    );
    await channel.close();
  });

  it('rejects (does not crash) when the connection drops mid-response', async () => {
    // Server writes headers, then destroys the socket before finishing the body.
    const server = https.createServer(
      { cert: readFixture('a.crt'), key: readFixture('a.key') },
      (req, res) => {
        req.on('data', () => {});
        req.on('end', () => {
          res.writeHead(200, { 'content-length': '100' });
          res.write('partial');
          res.socket?.destroy();
        });
      },
    );
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    servers.push(server);
    const port = (server.address() as AddressInfo).port;

    const channel = await new NodeTlsChannelBinder({ connectTimeoutMs: 4000 }).bind(
      `https://127.0.0.1:${port}`,
      pin(SPKI_A),
    );
    await expect(channel.prove({ body: new Uint8Array(1) })).rejects.toBeInstanceOf(
      ChannelBindingError,
    );
    await channel.close();
  });

  it('rejects a certificate whose SPKI does not match the pin (MITM defense)', async () => {
    const { port } = track(await startServer('a'));
    // Publicly reachable, hands back cert A, but we expect pin B → reject.
    await expect(binder().bind(`https://127.0.0.1:${port}`, pin(SPKI_B))).rejects.toBeInstanceOf(
      ChannelBindingError,
    );
  });

  it('isUsable() flips to false after the cert rotates', async () => {
    const first = track(await startServer('a'));
    const channel = await binder().bind(`https://127.0.0.1:${first.port}`, pin(SPKI_A));
    expect(await channel.isUsable()).toBe(true);

    // Simulate a reboot: same port now serves a different cert (SPKI B).
    await close(servers.pop()!);
    track(await startServer('b', first.port));
    expect(await channel.isUsable()).toBe(false);
    await channel.close();
  });

  it('rejects an invalid proofServerApiUrl', async () => {
    await expect(binder().bind('not a url', pin(SPKI_A))).rejects.toBeInstanceOf(ChannelBindingError);
  });

  it('rejects a plain-http proofServerApiUrl before probing the peer', async () => {
    await expect(binder().bind('http://127.0.0.1:1', pin(SPKI_A))).rejects.toThrow(
      /invalid proofServerApiUrl: .*\(must be https:\)/,
    );
  });

  it('a closed channel is unusable and refuses to prove', async () => {
    const { port } = track(await startServer('a'));
    const channel = await binder().bind(`https://127.0.0.1:${port}`, pin(SPKI_A));
    await channel.close();
    expect(await channel.isUsable()).toBe(false);
    await expect(channel.prove({ body: new Uint8Array(0) })).rejects.toBeInstanceOf(ChannelBindingError);
  });
});
