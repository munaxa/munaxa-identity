import { describe, expect, it } from 'vitest';

import type { IdentityEnvironment } from '../../config/src/index.js';
import {
  PRODUCT_CREDENTIAL_HEADER,
  gateOf,
} from '../../../apps/api/src/organisation/organisation-roles.controller.js';

/**
 * What the organisation role routes refuse before reading a token (Work security review M-4, I-1):
 * the API switched off, anything a browser sends, and a caller without the product's credential.
 */

const CREDENTIAL = 'p'.repeat(40);
const environment = (
  overrides: Partial<
    Pick<IdentityEnvironment, 'IDENTITY_ORGANISATION_API' | 'IDENTITY_PRODUCT_CREDENTIAL_WORK'>
  > = {},
): IdentityEnvironment =>
  ({
    IDENTITY_ORGANISATION_API: 'enabled',
    IDENTITY_PRODUCT_CREDENTIAL_WORK: '',
    ...overrides,
  }) as IdentityEnvironment;
type GatedRequest = Parameters<typeof gateOf>[0];
const request = (headers: Record<string, string>): GatedRequest =>
  ({ headers }) as unknown as GatedRequest;

describe('the organisation API gate', () => {
  it('answers 404 for every product while the API is disabled', () => {
    expect(
      gateOf(request({}), 'work', environment({ IDENTITY_ORGANISATION_API: 'disabled' })),
    ).toEqual([404, 'ORGANISATION_API_DISABLED']);
  });

  it.each([
    [{ cookie: 'a=1; __Host-mx_session=abc' }],
    [{ origin: 'https://evil.example' }],
    [{ 'sec-fetch-site': 'cross-site' }],
    [{ 'sec-fetch-site': 'same-origin' }],
  ])('refuses a request a browser sent: %j', (headers) => {
    expect(gateOf(request(headers), 'work', environment())).toEqual([
      403,
      'BROWSER_REQUEST_REFUSED',
    ]);
  });

  it('lets a server-side call through when no credential is configured', () => {
    expect(gateOf(request({ cookie: 'unrelated=1' }), 'work', environment())).toBeUndefined();
  });

  it('requires the configured product credential, exactly', () => {
    const bound = environment({ IDENTITY_PRODUCT_CREDENTIAL_WORK: CREDENTIAL });
    expect(gateOf(request({}), 'work', bound)).toEqual([401, 'PRODUCT_CREDENTIAL_REQUIRED']);
    expect(
      gateOf(request({ [PRODUCT_CREDENTIAL_HEADER]: `${CREDENTIAL}x` }), 'work', bound),
    ).toEqual([401, 'PRODUCT_CREDENTIAL_REQUIRED']);
    expect(
      gateOf(request({ [PRODUCT_CREDENTIAL_HEADER]: CREDENTIAL }), 'work', bound),
    ).toBeUndefined();
  });
});
