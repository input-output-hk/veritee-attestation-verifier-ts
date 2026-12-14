// Copyright 2026 Input Output Global, Inc.
// SPDX-License-Identifier: Apache-2.0

import { ChannelBindingError } from '../../errors.js';
import { CHANNEL_METHODS, type ChannelMethod, type ChannelRequest } from '../../types.js';

/** A {@link ChannelRequest} with defaults applied and its shape checked. */
export interface NormalizedChannelRequest {
  method: ChannelMethod;
  path: string;
  query: [string, string][];
  body: Uint8Array;
  headers: Record<string, string>;
  timeoutMs: number | undefined;
}

const hasControlChar = (value: string): boolean => /[\u0000-\u001f\u007f]/.test(value);

/**
 * Applies defaults and rejects a request the enclave-side proxy would refuse
 * as malformed. The proxy drops the session on such a request, so it is
 * refused here, before a record is sealed. Whether the path is allowed is the
 * deployment's measured policy and is decided by the enclave.
 */
export function normalizeChannelRequest(request: ChannelRequest): NormalizedChannelRequest {
  const method = request.method ?? 'POST';
  if (!CHANNEL_METHODS.includes(method)) {
    throw new ChannelBindingError(`unsupported request method '${String(method)}'`);
  }
  const path = request.path;
  if (
    typeof path !== 'string' ||
    !path.startsWith('/') ||
    path.startsWith('//') ||
    /[?#\\]/.test(path) ||
    path.includes('://') ||
    hasControlChar(path)
  ) {
    throw new ChannelBindingError(
      'request path must be an absolute path without a query string or fragment, e.g. "/check"',
    );
  }
  const query: [string, string][] = [];
  for (const pair of request.query ?? []) {
    const [name, value] = pair;
    if (typeof name !== 'string' || typeof value !== 'string' || hasControlChar(name) || hasControlChar(value)) {
      throw new ChannelBindingError('request query must be [name, value] string pairs');
    }
    query.push([name, value]);
  }
  const timeoutMs = request.timeoutMs;
  if (timeoutMs !== undefined && !(Number.isFinite(timeoutMs) && timeoutMs > 0)) {
    throw new ChannelBindingError('request timeoutMs must be a positive number');
  }
  return {
    method,
    path,
    query,
    body: request.body ?? new Uint8Array(0),
    headers: request.headers ?? {},
    timeoutMs,
  };
}
