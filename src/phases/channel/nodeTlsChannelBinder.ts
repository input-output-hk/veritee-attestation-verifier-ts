// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import * as pkijs from 'pkijs';
import { ChannelBindingError } from '../../errors.js';
import { requireHttpsUrl } from '../../url.js';
import type {
  BoundChannel,
  ChannelBindingMaterial,
  ChannelRequest,
  ChannelResponse,
  HexString,
  ProveRequest,
  ProveResponse,
} from '../../types.js';
import type { ChannelBinder } from '../channel.js';
import { normalizeChannelRequest } from './request.js';

/**
 * Phase 5 — real {@link ChannelBinder} for Node / Electron main.
 *
 * Binds the TLS channel to the proof-server API by pinning the presented
 * certificate's SPKI SHA-256 to the attested value (from `webserver_tls`,
 * PCR15-verified in phase 3). Trust is the pin, NOT the chain: we connect with
 * `rejectUnauthorized: false` and enforce the SPKI ourselves, so it works for
 * both publicly-valid (Let's Encrypt) and internal-CA (self-signed) endpoints.
 * A MITM — even one with a publicly valid certificate — fails because its SPKI
 * won't match.
 *
 * Node-only (needs the peer certificate, which browser/extension `fetch` can't
 * expose). The `node:` modules are imported dynamically with non-literal
 * specifiers so this file stays out of browser/extension bundles that import
 * the package barrel.
 */

// --- minimal shapes of the node: modules we use (no @types/node dependency) ---
interface PeerCertificate { raw: Uint8Array }
interface TlsSocket {
  getPeerCertificate(detailed?: boolean): PeerCertificate;
  on(event: string, cb: (arg?: unknown) => void): void;
  destroy(): void;
}
interface TlsModule {
  connect(opts: Record<string, unknown>, onSecure: () => void): TlsSocket;
}
interface Hash { update(data: Uint8Array): Hash; digest(encoding: 'hex'): string }
interface CryptoModule { createHash(algorithm: 'sha256'): Hash }
interface HttpsAgent { destroy(): void }
interface HttpsRequest {
  on(event: 'error', cb: (err: Error) => void): void;
  setTimeout(ms: number, cb: () => void): void;
  destroy(err?: Error): void;
  write(chunk: Uint8Array): void;
  end(): void;
}
interface HttpsResponse {
  statusCode?: number;
  headers: Record<string, string | string[] | undefined>;
  on(event: string, cb: (chunk?: unknown) => void): void;
}
type ConnectCb = (err: Error | null, sock?: TlsSocket) => void;
interface HttpsModule {
  Agent: new (opts?: Record<string, unknown>) => HttpsAgent;
  request(url: string, opts: Record<string, unknown>, cb: (res: HttpsResponse) => void): HttpsRequest;
}

async function loadNodeModules(): Promise<{ tls: TlsModule; https: HttpsModule; crypto: CryptoModule }> {
  // Non-literal specifiers so bundlers targeting the browser don't try to
  // resolve node: modules (they are never reached there).
  const tlsSpec = 'node:tls';
  const httpsSpec = 'node:https';
  const cryptoSpec = 'node:crypto';
  const [tls, https, crypto] = await Promise.all([
    import(tlsSpec) as Promise<{ default?: TlsModule } & TlsModule>,
    import(httpsSpec) as Promise<{ default?: HttpsModule } & HttpsModule>,
    import(cryptoSpec) as Promise<{ default?: CryptoModule } & CryptoModule>,
  ]);
  return {
    tls: (tls.default ?? tls) as TlsModule,
    https: (https.default ?? https) as HttpsModule,
    crypto: (crypto.default ?? crypto) as CryptoModule,
  };
}

const isIpLiteral = (host: string): boolean =>
  /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');

/**
 * Normalizes tls.connect options: pin to the SPKI (not the chain) via
 * rejectUnauthorized:false, and set SNI to the hostname — but never to an IP
 * literal (TLS forbids that, and `https` may have injected one).
 */
function pinnedConnectOpts(base: Record<string, unknown>, host: string, port: number): Record<string, unknown> {
  const opts: Record<string, unknown> = { ...base, host, port, rejectUnauthorized: false };
  if (isIpLiteral(host)) delete opts['servername'];
  else opts['servername'] = host;
  return opts;
}

/** SHA-256 of the certificate's SubjectPublicKeyInfo (DER), computed synchronously. */
function spkiSha256(certDer: Uint8Array, crypto: CryptoModule): HexString {
  const buf = certDer.slice().buffer as ArrayBuffer;
  const cert = pkijs.Certificate.fromBER(buf);
  const spkiDer = new Uint8Array(cert.subjectPublicKeyInfo.toSchema().toBER(false));
  return crypto.createHash('sha256').update(spkiDer).digest('hex');
}

export interface NodeTlsChannelBinderOptions {
  /** Connection timeout for the TLS handshake, ms. Default 10000. */
  connectTimeoutMs?: number;
}

export class NodeTlsChannelBinder implements ChannelBinder {
  readonly #timeoutMs: number;
  constructor(options: NodeTlsChannelBinderOptions = {}) {
    this.#timeoutMs = options.connectTimeoutMs ?? 10_000;
  }

  async bind(proofServerApiUrl: string, material: ChannelBindingMaterial): Promise<BoundChannel> {
    if (material.kind !== 'spki-pin') {
      throw new ChannelBindingError(
        `NodeTlsChannelBinder binds SPKI pins; got material kind '${material.kind}' (use AkxChannelBinder)`,
      );
    }
    // The pinned connection is TLS by definition: an `http:` proof-server URL
    // would pass the SPKI probe (which always speaks TLS to host:port) and then
    // hand back a channel whose /prove URL is plaintext. Refuse up front.
    let host: string;
    let port: number;
    try {
      const u = new URL(requireHttpsUrl(proofServerApiUrl, 'proofServerApiUrl', 'bind-channel'));
      host = u.hostname;
      port = u.port ? Number(u.port) : 443;
    } catch (cause) {
      throw new ChannelBindingError(
        `invalid proofServerApiUrl: ${proofServerApiUrl}` +
          (cause instanceof Error && /https/.test(cause.message) ? ' (must be https:)' : ''),
      );
    }
    const pin = material.spkiSha256.toLowerCase();
    const mods = await loadNodeModules();

    // Verify the pin up front, failing before we hand back a channel.
    const seen = await peerSpki(mods, host, port, this.#timeoutMs);
    if (seen !== pin) {
      throw new ChannelBindingError(`presented SPKI ${seen} does not match the attested pin ${pin}`);
    }

    return new NodeBoundChannel(mods, proofServerApiUrl, host, port, pin, this.#timeoutMs);
  }
}

/** Opens a TLS connection and returns the peer certificate's SPKI SHA-256. */
async function peerSpki(
  mods: { tls: TlsModule; crypto: CryptoModule },
  host: string,
  port: number,
  timeoutMs: number,
): Promise<HexString> {
  return new Promise<HexString>((resolve, reject) => {
    // Trust is the SPKI pin, not the chain → don't reject on chain/self-signed.
    const socket = mods.tls.connect(pinnedConnectOpts({}, host, port), () => {
      try {
        const der = socket.getPeerCertificate(true).raw;
        const spki = spkiSha256(der, mods.crypto).toLowerCase();
        socket.destroy();
        resolve(spki);
      } catch (e) {
        socket.destroy();
        reject(e as Error);
      }
    });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new ChannelBindingError(`TLS handshake to ${host}:${port} timed out`));
    }, timeoutMs);
    socket.on('error', (e) => {
      clearTimeout(timer);
      reject(e as Error);
    });
    socket.on('close', () => clearTimeout(timer));
  });
}

/**
 * A keep-alive `https.Agent` whose every connection is SPKI-pinned. Trust is
 * the pin, not the chain, so we connect with `rejectUnauthorized:false` and
 * enforce the pin once the handshake completes — a rotated or MITM certificate
 * aborts the connection before any request byte is written. The socket is
 * handed to Node only through the post-verification callback (never returned
 * synchronously, which would let Node use it before the pin check runs).
 *
 * Overriding the Agent's `createConnection` is the only form Node's
 * `https.request` honors — a request-level `createConnection` is ignored once
 * an https agent is in play.
 */
function makePinnedAgent(
  mods: { tls: TlsModule; https: HttpsModule; crypto: CryptoModule },
  host: string,
  port: number,
  pin: HexString,
  timeoutMs: number,
): HttpsAgent {
  class PinnedAgent extends mods.https.Agent {
    createConnection(opts: Record<string, unknown>, cb: ConnectCb): void {
      let settled = false;
      const done: ConnectCb = (err, sock) => {
        if (settled) return;
        settled = true;
        cb(err, sock);
      };
      const socket = mods.tls.connect(pinnedConnectOpts(opts, host, port), () => {
        clearTimeout(timer);
        try {
          const spki = spkiSha256(socket.getPeerCertificate(true).raw, mods.crypto).toLowerCase();
          if (spki !== pin) {
            socket.destroy();
            done(new ChannelBindingError(`presented SPKI ${spki} does not match the pinned ${pin}`));
          } else {
            done(null, socket);
          }
        } catch (e) {
          socket.destroy();
          done(e as Error);
        }
      });
      const timer = setTimeout(() => {
        socket.destroy();
        done(new ChannelBindingError(`TLS handshake to ${host}:${port} timed out`));
      }, timeoutMs);
      socket.on('error', (e) => {
        clearTimeout(timer);
        done(e as Error);
      });
    }
  }
  return new PinnedAgent({ keepAlive: true });
}

class NodeBoundChannel implements BoundChannel {
  readonly binding: ChannelBindingMaterial;
  readonly pinnedSpkiSha256: HexString;
  readonly #mods: { tls: TlsModule; https: HttpsModule; crypto: CryptoModule };
  readonly #apiUrl: string;
  readonly #host: string;
  readonly #port: number;
  readonly #timeoutMs: number;
  readonly #agent: HttpsAgent;
  #closed = false;

  constructor(
    mods: { tls: TlsModule; https: HttpsModule; crypto: CryptoModule },
    apiUrl: string,
    host: string,
    port: number,
    pin: HexString,
    timeoutMs: number,
  ) {
    this.#mods = mods;
    this.#apiUrl = apiUrl.replace(/\/+$/, '');
    this.#host = host;
    this.#port = port;
    this.#timeoutMs = timeoutMs;
    this.binding = { kind: 'spki-pin', spkiSha256: pin };
    this.pinnedSpkiSha256 = pin;
    this.#agent = makePinnedAgent(mods, host, port, pin, timeoutMs);
  }

  async isUsable(): Promise<boolean> {
    if (this.#closed) return false;
    try {
      const spki = await peerSpki(this.#mods, this.#host, this.#port, this.#timeoutMs);
      return spki === this.pinnedSpkiSha256;
    } catch {
      return false;
    }
  }

  /** `POST /prove` over the pinned connection, through {@link request}. */
  prove(request: ProveRequest): Promise<ProveResponse> {
    return this.request({ ...request, method: 'POST', path: '/prove' });
  }

  /** Sends the request to the proof-server API host over the pinned connection. */
  async request(request: ChannelRequest): Promise<ChannelResponse> {
    if (this.#closed) throw new ChannelBindingError('channel is closed');
    const { method, path, query, body, headers: extraHeaders, timeoutMs } = normalizeChannelRequest(request);
    const search = query.length > 0 ? `?${new URLSearchParams(query).toString()}` : '';
    const url = `${this.#apiUrl}${path}${search}`;
    const headers = { 'content-type': 'application/octet-stream', ...extraHeaders };
    const exchangeTimeoutMs = timeoutMs ?? this.#timeoutMs;
    return new Promise<ChannelResponse>((resolve, reject) => {
      let settled = false;
      const fail = (e: Error) => {
        if (settled) return;
        settled = true;
        req.destroy();
        reject(e instanceof ChannelBindingError ? e : new ChannelBindingError(`${path} failed: ${e.message}`));
      };
      const ok = (r: ChannelResponse) => {
        if (settled) return;
        settled = true;
        resolve(r);
      };
      const req = this.#mods.https.request(
        url,
        { method, agent: this.#agent, headers },
        (res: HttpsResponse) => {
          const chunks: Uint8Array[] = [];
          res.on('data', (c) => chunks.push(c as Uint8Array));
          res.on('error', (e) => fail(e as Error));
          res.on('end', () => {
            ok({
              status: res.statusCode ?? 0,
              body: concat(chunks),
              headers: flattenHeaders(res.headers),
            });
          });
        },
      );
      // Bound the whole exchange: a peer that accepts the connection but never
      // (fully) responds must not hang the request forever. Covers reused keep-alive
      // sockets too, where the handshake timer in createConnection never runs.
      req.setTimeout(exchangeTimeoutMs, () => fail(new ChannelBindingError(`${path} to ${this.#host}:${this.#port} timed out`)));
      req.on('error', (e) => fail(e as Error));
      if (body.length > 0) req.write(body);
      req.end();
    });
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    this.#agent.destroy();
  }
}

function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

function flattenHeaders(h: Record<string, string | string[] | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    if (v !== undefined) out[k] = Array.isArray(v) ? v.join(', ') : v;
  }
  return out;
}
