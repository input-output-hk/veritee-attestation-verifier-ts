// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { AttestationVerificationError } from './errors.js';
import type { VerificationPhase } from './types.js';

/**
 * Every endpoint this library talks to is reached over HTTPS. The AKX layer
 * authenticates the enclave on its own, but the transport underneath still
 * carries evidence, epoch keys and the decrypt-and-forward `/proxy` hop; the
 * Veritee VM no longer exposes the attestation server on plaintext `:8000`
 * (veritee-vm: Caddy on 443 is the only public ingress), the Warden serves
 * HTTPS only, and the indexer is a plain-TLS third party. So `http:` is
 * rejected at construction rather than discovered as a timeout in the field.
 *
 * Returns the URL with any trailing slashes removed.
 */
export function requireHttpsUrl(
  value: string,
  field: string,
  phase: VerificationPhase,
  options: { allowInsecureHttp?: boolean } = {},
): string {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new AttestationVerificationError(phase, `${field} is not a valid URL`);
  }
  const insecureOk = options.allowInsecureHttp === true && parsed.protocol === 'http:';
  if (parsed.protocol !== 'https:' && !insecureOk) {
    throw new AttestationVerificationError(
      phase,
      `${field} must be an https: URL (got ${parsed.protocol.replace(/:$/, '')})`,
    );
  }
  return value.replace(/\/+$/, '');
}

/**
 * A bare host for URL interpolation (`https://<host>/…`): hostname with an
 * optional `:port`, nothing else — no scheme, userinfo, path, query or
 * fragment, so a mis-set config value cannot redirect a derived endpoint.
 * Returns the host lower-cased.
 */
export function requireHostname(value: string, field: string, phase: VerificationPhase): string {
  const trimmed = value.trim();
  let parsed: URL;
  try {
    parsed = new URL(`https://${trimmed}`);
  } catch {
    throw new AttestationVerificationError(phase, `${field} is not a valid host`);
  }
  const expected = parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
  if (
    trimmed === '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.pathname !== '/' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    trimmed.toLowerCase() !== expected ||
    /[/?#@:]/.test(parsed.hostname)
  ) {
    throw new AttestationVerificationError(
      phase,
      `${field} must be a bare hostname (optionally :port), not a URL or path`,
    );
  }
  return expected;
}
