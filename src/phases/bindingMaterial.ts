// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { ChannelBindingError } from '../errors.js';
import type {
  AttestationEvidence,
  ChannelBindingMaterial,
  HexString,
  WebserverTls,
} from '../types.js';

/**
 * Resolves what phase 5 binds to. The epoch key (AKX flow) is only present
 * on evidence that phase 3 verified — its attestation binding is the
 * `epoch-key-binding` local check — so handing it to the channel binder
 * extends the same chain of trust, not a new one.
 */
export function resolveChannelBindingMaterial(
  evidence: AttestationEvidence,
  proofServerApiUrl: string,
): ChannelBindingMaterial {
  if (evidence.enclaveKey) {
    return {
      kind: 'akx-epoch-key',
      epoch: evidence.enclaveKey.epoch,
      epochPublic: evidence.enclaveKey.epochPublic,
    };
  }
  return {
    kind: 'spki-pin',
    spkiSha256: resolveApiSpkiPin(evidence.attestationJson.webserverTls, proofServerApiUrl),
  };
}

/**
 * Picks the SPKI pin for the endpoint we actually connect to: the one whose
 * host equals the proof-server API host. Selecting by host (not a hardcoded
 * role name) keeps the pin and the connection target from silently diverging.
 */
function resolveApiSpkiPin(tls: WebserverTls, proofServerApiUrl: string): HexString {
  let apiHost: string;
  try {
    apiHost = new URL(proofServerApiUrl).hostname;
  } catch {
    throw new ChannelBindingError(`invalid proofServerApiUrl: ${proofServerApiUrl}`);
  }
  const match = Object.values(tls.endpoints).find((e) => e.host === apiHost);
  if (match) return match.spkiSha256;
  const available = Object.values(tls.endpoints)
    .map((e) => e.host)
    .join(', ');
  throw new ChannelBindingError(
    `attestation.json webserver_tls has no endpoint matching proof-server host '${apiHost}'` +
      ` (available: ${available || '<none>'})`,
  );
}
