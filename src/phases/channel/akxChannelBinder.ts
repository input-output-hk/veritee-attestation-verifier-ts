import { ChannelBindingError } from '../../errors.js';
import { requireHttpsUrl } from '../../url.js';
import { base64ToBytes, bytesToBase64 } from '../../pcr15.js';
import {
  AkxRecordError,
  DIR_C2S,
  DIR_S2C,
  EPOCH_PUBLIC_LENGTH,
  EPOCH_SIGNATURE_LENGTH,
  EXPORT_C2S,
  EXPORT_S2C,
  RecordKey,
  hpkeExport,
  setupBaseS,
  transcriptHash,
  verifyEpochSig,
} from '../../akx/index.js';
import type {
  BoundChannel,
  ChannelBindingMaterial,
  ProveRequest,
  ProveResponse,
  VerifierConfig,
} from '../../types.js';
import type { ChannelBinder } from '../channel.js';

/**
 * Phase 5 — real {@link ChannelBinder} for the AKX attested channel
 * (temenos-vm PR #16, `docs/tls-channel-binding.md` §6.1).
 *
 * Runs the session tier of the two-tier key exchange against the attestation
 * server, authenticated by the epoch key that phases 1–4 verified (the
 * `epoch-key-binding` local check ties it to the AMD-signed report):
 *
 *   1. `POST /session` with a fresh `sid` + `nonce_c`;
 *   2. verify the epoch Ed25519 signature over the transcript recomputed from
 *      OUR OWN sid/nonce — a MITM cannot produce it without the enclave-held
 *      epoch secret, and a replayed handshake fails on the fresh `nonce_c`;
 *   3. HPKE-encapsulate to the enclave's fresh session key (transcript as
 *      `info`), export the two directional AES-256-GCM record keys, and
 *      complete with `POST /session/complete`.
 *
 * prove() then tunnels the request as an AEAD record through `POST /proxy`
 * (AAD = sid, monotonic per-direction sequence numbers): the enclave decrypts
 * in-VM and forwards the plaintext to the DApp. Confidentiality/integrity are
 * end-to-end to the enclave, so no TLS pinning is needed — and the transport
 * is plain `fetch`, so this binder ALSO runs in a browser/extension (unlike
 * the SPKI flow, which needs peer-certificate access).
 *
 * Any per-record failure desynchronises the streams: the channel marks itself
 * unusable and the next prove() triggers re-verification (phases 1–5) via the
 * standard Session logic.
 */

export interface AkxChannelBinderOptions {
  /**
   * Base URL of the AKX endpoints (`/session`, `/session/complete`, `/proxy`),
   * HTTPS only, e.g. "https://attestation.<domain>/tee_attestation" (the Caddy
   * route fronting the attestation server on temenos-vm `main`). `http:` is
   * rejected at construction.
   */
  akxServerUrl: string;
  /** Fetch implementation. Defaults to a bound `globalThis.fetch`. */
  fetchImpl?: typeof fetch;
  /** Per-request timeout in ms. Default 30000. */
  requestTimeoutMs?: number;
  /**
   * TEST ONLY: accept `http:` URLs (the Rust `enclave_stub` interop test).
   * Never derived from `VerifierConfig` — `fromConfig` cannot set it.
   */
  allowInsecureHttp?: boolean;
}

export class AkxChannelBinder implements ChannelBinder {
  readonly #baseUrl: string;
  readonly #fetch: typeof fetch;
  readonly #timeoutMs: number;

  constructor(options: AkxChannelBinderOptions) {
    if (!options.akxServerUrl) {
      throw new ChannelBindingError('AkxChannelBinder requires `akxServerUrl`');
    }
    this.#baseUrl = requireHttpsUrl(options.akxServerUrl, 'akxServerUrl', 'bind-channel', {
      allowInsecureHttp: options.allowInsecureHttp === true,
    });
    const defaultFetch = globalThis.fetch;
    this.#fetch =
      options.fetchImpl ?? (defaultFetch ? defaultFetch.bind(globalThis) : defaultFetch);
    this.#timeoutMs = options.requestTimeoutMs ?? 30_000;
  }

  /** Constructs a binder from the shared {@link VerifierConfig}. */
  static fromConfig(
    config: Pick<VerifierConfig, 'akxServerUrl'>,
    options: Omit<AkxChannelBinderOptions, 'akxServerUrl' | 'allowInsecureHttp'> = {},
  ): AkxChannelBinder {
    if (!config.akxServerUrl) {
      throw new ChannelBindingError('VerifierConfig.akxServerUrl is required for the AKX channel');
    }
    return new AkxChannelBinder({ akxServerUrl: config.akxServerUrl, ...options });
  }

  /**
   * @param _proofServerApiUrl unused — the AKX flow reaches the proof server
   *   through the enclave-side decrypt-and-forward proxy, never directly.
   */
  async bind(_proofServerApiUrl: string, material: ChannelBindingMaterial): Promise<BoundChannel> {
    if (material.kind !== 'akx-epoch-key') {
      throw new ChannelBindingError(
        `AkxChannelBinder binds AKX epoch keys; got material kind '${material.kind}' (use NodeTlsChannelBinder)`,
      );
    }
    if (material.epochPublic.length !== EPOCH_PUBLIC_LENGTH) {
      throw new ChannelBindingError(
        `epoch public key is ${material.epochPublic.length} bytes, expected ${EPOCH_PUBLIC_LENGTH}`,
      );
    }

    const sid = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const nonceC = globalThis.crypto.getRandomValues(new Uint8Array(32));

    const hello = await this.#postJson('/session', {
      sid: bytesToBase64(sid),
      nonceC: bytesToBase64(nonceC),
    });
    const enclaveSessionPub = decodeField(hello, 'enclaveSessionPub');
    const signature = decodeField(hello, 'signature');
    if (enclaveSessionPub.length !== 32 || signature.length !== EPOCH_SIGNATURE_LENGTH) {
      throw new ChannelBindingError(
        `malformed ServerHello (enclaveSessionPub ${enclaveSessionPub.length}B, signature ${signature.length}B)`,
      );
    }

    // Authenticate the enclave's session key: the transcript is recomputed
    // from OUR sid/nonce, so a valid signature proves the attested epoch key
    // signed exactly this handshake (freshness + anti-splicing).
    const transcript = await transcriptHash(sid, nonceC, enclaveSessionPub);
    if (!(await verifyEpochSig(material.epochPublic, transcript, signature))) {
      throw new ChannelBindingError(
        'epoch signature over the handshake transcript failed verification ' +
          '(wrong or rotated epoch key, or a tampered handshake)',
      );
    }

    const { enc, exporterSecret } = await setupBaseS(enclaveSessionPub, transcript);
    const c2s = await RecordKey.create(await hpkeExport(exporterSecret, EXPORT_C2S, 32), DIR_C2S);
    const s2c = await RecordKey.create(await hpkeExport(exporterSecret, EXPORT_S2C, 32), DIR_S2C);

    await this.#postJson('/session/complete', { sid: bytesToBase64(sid), enc: bytesToBase64(enc) });

    return new AkxBoundChannel(material, this, sid, c2s, s2c);
  }

  /** @internal shared JSON POST with timeout + AKX status mapping. */
  async #postJson(path: string, body: Record<string, string>): Promise<Record<string, unknown>> {
    const url = `${this.#baseUrl}${path}`;
    let response: Response;
    try {
      response = await this.#fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
    } catch (cause) {
      throw new ChannelBindingError(`failed to reach ${url}: ${(cause as Error).message}`);
    }
    if (!response.ok) {
      throw new ChannelBindingError(`${url} returned HTTP ${response.status} (${describeAkxStatus(response.status)})`);
    }
    if (response.status === 204) return {};
    try {
      return (await response.json()) as Record<string, unknown>;
    } catch (cause) {
      throw new ChannelBindingError(`failed to parse JSON from ${url}: ${(cause as Error).message}`);
    }
  }

  /** @internal used by AkxBoundChannel.prove(). */
  _postProxy(body: Record<string, string>): Promise<Record<string, unknown>> {
    return this.#postJson('/proxy', body);
  }
}

/** Human-readable meaning of the AKX route error statuses (`SessionRouteError`/`ProxyError`). */
function describeAkxStatus(status: number): string {
  switch (status) {
    case 400:
      return 'protocol error — bad enc or record; session dropped';
    case 404:
      return 'unknown or expired session';
    case 409:
      return 'session in the wrong state';
    case 502:
      return 'DApp upstream error';
    case 503:
      return 'session store full';
    default:
      return 'unexpected status';
  }
}

function decodeField(body: Record<string, unknown>, field: string): Uint8Array {
  const value = body[field];
  if (typeof value !== 'string' || value.length === 0) {
    throw new ChannelBindingError(`ServerHello is missing field '${field}'`);
  }
  try {
    return base64ToBytes(value);
  } catch {
    throw new ChannelBindingError(`ServerHello field '${field}' is not valid base64`);
  }
}

class AkxBoundChannel implements BoundChannel {
  readonly binding: ChannelBindingMaterial;
  readonly #binder: AkxChannelBinder;
  readonly #sid: Uint8Array;
  readonly #c2s: RecordKey;
  readonly #s2c: RecordKey;
  #usable = true;
  #closed = false;

  constructor(
    binding: ChannelBindingMaterial,
    binder: AkxChannelBinder,
    sid: Uint8Array,
    c2s: RecordKey,
    s2c: RecordKey,
  ) {
    this.binding = binding;
    this.#binder = binder;
    this.#sid = sid;
    this.#c2s = c2s;
    this.#s2c = s2c;
  }

  /**
   * Usable until a prove() fails or the channel is closed. Any failure —
   * transport, HTTP status, or AEAD — is terminal for the session because the
   * per-direction sequence counters may be desynchronised after it.
   */
  async isUsable(): Promise<boolean> {
    return this.#usable && !this.#closed;
  }

  /**
   * Tunnels `request.body` through the decrypt-and-forward proxy. The tunnel
   * is opaque bytes (temenos-vm PR #16 defers richer HTTP tunnelling), so
   * `request.headers` are not transmitted, and the returned `status` is the
   * proxy's (200) — the DApp response is the decrypted `body`.
   */
  async prove(request: ProveRequest): Promise<ProveResponse> {
    if (this.#closed) throw new ChannelBindingError('channel is closed');
    if (!this.#usable) throw new ChannelBindingError('AKX session is no longer usable');
    try {
      const ciphertext = await this.#c2s.seal(this.#sid, request.body);
      const response = await this.#binder._postProxy({
        sid: bytesToBase64(this.#sid),
        ciphertext: bytesToBase64(ciphertext),
      });
      const responseCt = decodeField(response, 'ciphertext');
      const plaintext = await this.#s2c.open(this.#sid, responseCt);
      return { status: 200, body: plaintext };
    } catch (cause) {
      // Session state is desynchronised (or dropped server-side) — force
      // re-establishment via the standard re-verify path.
      this.#usable = false;
      if (cause instanceof ChannelBindingError) throw cause;
      if (cause instanceof AkxRecordError) {
        throw new ChannelBindingError(`proxy response failed authentication: ${cause.message}`);
      }
      throw new ChannelBindingError(`/proxy failed: ${(cause as Error).message}`);
    }
  }

  /**
   * Drops the channel locally. An authenticated close record is deferred in
   * the protocol; the server evicts the session via its TTL.
   */
  async close(): Promise<void> {
    this.#closed = true;
  }
}
