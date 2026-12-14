// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from 'node:child_process';
import { createHash, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { ChannelBindingError, NodeTlsChannelBinder } from '../src/index.js';

// Two self-signed localhost certificates generated per run (openssl), so no
// private key lives in the repository. Each test pins the SPKI SHA-256 of
// the certificate it expects, exactly as Lace pins the PCR15-attested one.
interface TestCert { cert: Buffer; key: Buffer; spkiSha256: string }
const certs = {} as Record<'a' | 'b', TestCert>;
let certDir: string;

beforeAll(() => {
  certDir = mkdtempSync(join(tmpdir(), 'veritee-tls-'));
  for (const name of ['a', 'b'] as const) {
    const key = join(certDir, `${name}.key`);
    const cert = join(certDir, `${name}.crt`);
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', key, '-out', cert, '-subj', '/CN=localhost', '-days', '1',
    ], { stdio: 'ignore' });
    const certPem = readFileSync(cert);
    const spki = new X509Certificate(certPem).publicKey.export({ type: 'spki', format: 'der' });
    certs[name] = { cert: certPem, key: readFileSync(key), spkiSha256: createHash('sha256').update(spki).digest('hex') };
  }
});
afterAll(() => rmSync(certDir, { recursive: true, force: true }));

const pin = (spkiSha256: string) => ({ kind: 'spki-pin', spkiSha256 }) as const;

function startServer(certName: 'a' | 'b', port = 0): Promise<{ server: https.Server; port: number }> {
  const server = https.createServer(
    { cert: certs[certName].cert, key: certs[certName].key },
    (req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        res.writeHead(200, {
          'x-echo-bytes': String(Buffer.concat(chunks).length),
          'x-echo-request': `${req.method} ${req.url}`,
        });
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
    const channel = await binder().bind(`https://127.0.0.1:${port}`, pin(certs.a.spkiSha256));
    expect(channel.pinnedSpkiSha256).toBe(certs.a.spkiSha256);
    expect(await channel.isUsable()).toBe(true);
    await channel.close();
  });

  it('proves over the pinned connection', async () => {
    const { port } = track(await startServer('a'));
    const channel = await binder().bind(`https://127.0.0.1:${port}`, pin(certs.a.spkiSha256));
    const res = await channel.prove({ body: new TextEncoder().encode('hello-proof') });
    expect(res.status).toBe(200);
    expect(new TextDecoder().decode(res.body)).toBe('PROVE-OK');
    expect(res.headers?.['x-echo-bytes']).toBe('11');
    await channel.close();
  });

  it('sends request() to the method, path and query it names', async () => {
    const { port } = track(await startServer('a'));
    const channel = await binder().bind(`https://127.0.0.1:${port}`, pin(certs.a.spkiSha256));
    const check = await channel.request({ path: '/check', query: [['v', '1']], body: new Uint8Array(3) });
    expect(check.status).toBe(200);
    expect(check.headers?.['x-echo-request']).toBe('POST /check?v=1');
    expect(check.headers?.['x-echo-bytes']).toBe('3');
    const ready = await channel.request({ method: 'GET', path: '/ready' });
    expect(ready.headers?.['x-echo-request']).toBe('GET /ready');
    const prove = await channel.prove({ body: new Uint8Array(1) });
    expect(prove.headers?.['x-echo-request']).toBe('POST /prove');
    await expect(channel.request({ path: 'check' })).rejects.toBeInstanceOf(ChannelBindingError);
    await channel.close();
  });

  it('rejects (does not hang) when the server accepts but never responds', async () => {
    // Server that keeps the request open forever — prove() must time out.
    const server = https.createServer(
      { cert: certs.a.cert, key: certs.a.key },
      () => {
        /* never write a response */
      },
    );
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    servers.push(server);
    const port = (server.address() as AddressInfo).port;

    const channel = await new NodeTlsChannelBinder({ connectTimeoutMs: 300 }).bind(
      `https://127.0.0.1:${port}`,
      pin(certs.a.spkiSha256),
    );
    await expect(channel.prove({ body: new Uint8Array(1) })).rejects.toBeInstanceOf(
      ChannelBindingError,
    );
    await channel.close();
  });

  it('rejects (does not crash) when the connection drops mid-response', async () => {
    // Server writes headers, then destroys the socket before finishing the body.
    const server = https.createServer(
      { cert: certs.a.cert, key: certs.a.key },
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
      pin(certs.a.spkiSha256),
    );
    await expect(channel.prove({ body: new Uint8Array(1) })).rejects.toBeInstanceOf(
      ChannelBindingError,
    );
    await channel.close();
  });

  it('rejects a certificate whose SPKI does not match the pin (MITM defense)', async () => {
    const { port } = track(await startServer('a'));
    // Publicly reachable, hands back cert A, but we expect pin B → reject.
    await expect(binder().bind(`https://127.0.0.1:${port}`, pin(certs.b.spkiSha256))).rejects.toBeInstanceOf(
      ChannelBindingError,
    );
  });

  it('isUsable() flips to false after the cert rotates', async () => {
    const first = track(await startServer('a'));
    const channel = await binder().bind(`https://127.0.0.1:${first.port}`, pin(certs.a.spkiSha256));
    expect(await channel.isUsable()).toBe(true);

    // Simulate a reboot: same port now serves a different cert (SPKI B).
    await close(servers.pop()!);
    track(await startServer('b', first.port));
    expect(await channel.isUsable()).toBe(false);
    await channel.close();
  });

  it('rejects an invalid proofServerApiUrl', async () => {
    await expect(binder().bind('not a url', pin(certs.a.spkiSha256))).rejects.toBeInstanceOf(ChannelBindingError);
  });

  it('rejects a plain-http proofServerApiUrl before probing the peer', async () => {
    await expect(binder().bind('http://127.0.0.1:1', pin(certs.a.spkiSha256))).rejects.toThrow(
      /invalid proofServerApiUrl: .*\(must be https:\)/,
    );
  });

  it('a closed channel is unusable and refuses to prove', async () => {
    const { port } = track(await startServer('a'));
    const channel = await binder().bind(`https://127.0.0.1:${port}`, pin(certs.a.spkiSha256));
    await channel.close();
    expect(await channel.isUsable()).toBe(false);
    await expect(channel.prove({ body: new Uint8Array(0) })).rejects.toBeInstanceOf(ChannelBindingError);
  });
});
