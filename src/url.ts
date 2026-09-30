import { AttestationVerificationError } from './errors.js';
import type { VerificationPhase } from './types.js';

/**
 * Every endpoint this library talks to is reached over HTTPS. The AKX layer
 * authenticates the enclave on its own, but the transport underneath still
 * carries evidence, epoch keys and the decrypt-and-forward `/proxy` hop; the
 * Temenos VM no longer exposes the attestation server on plaintext `:8000`
 * (temenos-vm: Caddy on 443 is the only public ingress), the Warden serves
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
