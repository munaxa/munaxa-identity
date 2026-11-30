import { oneOf, string } from '@munaxa/config';

/**
 * The organisation role API (`/api/auth/organisation/*`, ADR-0009), and how a product proves it is
 * the caller (security review M-4).
 *
 * The routes take the administrator's own bearer token. A token alone is something every service
 * the person used has seen: the product API that received it, a portal that read the cookie, a log
 * line that captured a header. So a deployment names, per product, a credential the product's
 * backend sends as `x-munaxa-product-credential` beside the token, and a call without it is
 * refused (`PRODUCT_CREDENTIAL_REQUIRED`).
 *
 *     IDENTITY_ORGANISATION_API          enabled | disabled (404 ORGANISATION_API_DISABLED)
 *     IDENTITY_PRODUCT_CREDENTIAL_WORK        at least 32 random characters; Work's
 *                                             IDENTITY_PRODUCT_CREDENTIAL holds the same value
 *     IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT   optional: the next value, accepted beside the
 *                                             current one while a rotation is in progress
 *
 * **Rotation without an outage** (Work security review N-1): set `…_NEXT` to the new value and roll
 * Identity; give Work the new value and roll Work; move the new value into
 * `IDENTITY_PRODUCT_CREDENTIAL_WORK`, clear `…_NEXT` and roll Identity again. Both values are
 * compared in constant time, and the log says which one matched (`current` or `next`), never the
 * value, so the third step is taken only once no call presents the old one.
 *
 * Off by default on a laptop (no credential is required when none is configured), and refused at
 * startup in production: there the API is either disabled or bound to its product. The credential
 * is a mounted secret (`IDENTITY_PRODUCT_CREDENTIAL_WORK_FILE` or an ECS secret reference),
 * compared in constant time, and never logged.
 */
export const ORGANISATION_API_FIELDS = {
  IDENTITY_ORGANISATION_API: oneOf(['enabled', 'disabled'] as const, { default: 'enabled' }),
  IDENTITY_PRODUCT_CREDENTIAL_WORK: string({ secret: true, default: '', minLength: 0 }),
  IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT: string({ secret: true, default: '', minLength: 0 }),
};

/** Shortest credential accepted: 32 characters, as for an OIDC client secret. */
export const PRODUCT_CREDENTIAL_MIN_LENGTH = 32;

export const organisationApiIssues = (resolved: {
  readonly MUNAXA_ENV: string;
  readonly IDENTITY_ORGANISATION_API: 'enabled' | 'disabled';
  readonly IDENTITY_PRODUCT_CREDENTIAL_WORK: string;
  readonly IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT?: string;
}): { key: string; problem: string }[] => {
  const credential = resolved.IDENTITY_PRODUCT_CREDENTIAL_WORK.trim();
  const next = (resolved.IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT ?? '').trim();
  for (const [key, value] of [
    ['IDENTITY_PRODUCT_CREDENTIAL_WORK', credential],
    ['IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT', next],
  ] as const) {
    if (value !== '' && value.length < PRODUCT_CREDENTIAL_MIN_LENGTH) {
      return [{ key, problem: `must be at least ${PRODUCT_CREDENTIAL_MIN_LENGTH} characters.` }];
    }
  }
  if (next !== '' && credential === '') {
    return [
      {
        key: 'IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT',
        problem:
          'is set while IDENTITY_PRODUCT_CREDENTIAL_WORK is empty: a rotation needs a current value, or no credential would be required at all.',
      },
    ];
  }
  if (next !== '' && next === credential) {
    return [
      {
        key: 'IDENTITY_PRODUCT_CREDENTIAL_WORK_NEXT',
        problem: 'equals the current credential; a rotation needs a new value.',
      },
    ];
  }
  if (
    resolved.MUNAXA_ENV === 'production' &&
    resolved.IDENTITY_ORGANISATION_API === 'enabled' &&
    credential === ''
  ) {
    return [
      {
        key: 'IDENTITY_PRODUCT_CREDENTIAL_WORK',
        problem:
          'is required in production while IDENTITY_ORGANISATION_API=enabled: without it any holder of an administrator token can change roles. Set it, or set IDENTITY_ORGANISATION_API=disabled.',
      },
    ];
  }
  return [];
};
