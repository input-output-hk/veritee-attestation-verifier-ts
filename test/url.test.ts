import { describe, expect, it } from 'vitest';
import { AttestationVerificationError, requireHttpsUrl } from '../src/index.js';

describe('requireHttpsUrl', () => {
  it('accepts https and strips trailing slashes', () => {
    expect(requireHttpsUrl('https://a.example/', 'f', 'obtain-evidence')).toBe('https://a.example');
    expect(requireHttpsUrl('https://a.example/tee_attestation//', 'f', 'obtain-evidence')).toBe(
      'https://a.example/tee_attestation',
    );
  });

  it('rejects http, other schemes and garbage, naming the field and phase', () => {
    for (const bad of ['http://a.example', 'ws://a.example', 'ftp://a.example', 'a.example', '']) {
      try {
        requireHttpsUrl(bad, 'akxServerUrl', 'bind-channel');
        expect.unreachable(bad);
      } catch (e) {
        expect(e).toBeInstanceOf(AttestationVerificationError);
        expect((e as AttestationVerificationError).phase).toBe('bind-channel');
        expect((e as Error).message).toMatch(/^akxServerUrl /);
      }
    }
  });

  it('allowInsecureHttp admits http but nothing else', () => {
    const opt = { allowInsecureHttp: true };
    expect(requireHttpsUrl('http://127.0.0.1:8000', 'f', 'bind-channel', opt)).toBe('http://127.0.0.1:8000');
    expect(() => requireHttpsUrl('ws://127.0.0.1:8000', 'f', 'bind-channel', opt)).toThrow(/https/);
  });
});
