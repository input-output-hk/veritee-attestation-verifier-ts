// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from 'vitest';
import { AttestationVerificationError, requireHostname, requireHttpsUrl } from '../src/index.js';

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

describe('requireHostname', () => {
  it('accepts bare hosts, with an optional port, lower-cased', () => {
    expect(requireHostname('attestation.proofserver.wastedp.io', 'h', 'obtain-evidence')).toBe(
      'attestation.proofserver.wastedp.io',
    );
    expect(requireHostname('Attestation.Example:8443', 'h', 'obtain-evidence')).toBe('attestation.example:8443');
    expect(requireHostname(' host.example ', 'h', 'obtain-evidence')).toBe('host.example');
  });

  it('rejects anything that would change the derived URL', () => {
    for (const bad of [
      '',
      'https://host.example',
      'host.example/attestation.json',
      'host.example/',
      'host.example?x=1',
      'host.example#f',
      'user@host.example',
      'evil.example/x?',
      'host.example:notaport',
    ]) {
      try {
        requireHostname(bad, 'attestationHost', 'obtain-evidence');
        expect.unreachable(bad);
      } catch (e) {
        expect(e).toBeInstanceOf(AttestationVerificationError);
        expect((e as Error).message).toMatch(/^attestationHost /);
      }
    }
  });
});
