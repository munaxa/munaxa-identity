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
 *     IDENTITY_PRODUCT_CREDENTIAL_WORK   at least 32 random characters; Work's
 *                                        IDENTITY_PRODUCT_CREDENTIAL holds the same value
 *
 * Off by default on a laptop (no credential is required when none is configured), and refused at
 * startup in production: there the API is either disabled or bound to its product. The credential
 * is a mounted secret (`IDENTITY_PRODUCT_CREDENTIAL_WORK_FILE` or an ECS secret reference),
 * compared in constant time, and never logged.
 */
export const ORGANISATION_API_FIELDS = {
  IDENTITY_ORGANISATION_API: oneOf(['enabled', 'disabled'] as const, { default: 'enabled' }),
  IDENTITY_PRODUCT_CREDENTIAL_WORK: string({ secret: true, default: '', minLength: 0 }),
};

/** Shortest credential accepted: 32 characters, as for an OIDC client secret. */
export const PRODUCT_CREDENTIAL_MIN_LENGTH = 32;

export const organisationApiIssues = (resolved: {
  readonly MUNAXA_ENV: string;
  readonly IDENTITY_ORGANISATION_API: 'enabled' | 'disabled';
  readonly IDENTITY_PRODUCT_CREDENTIAL_WORK: string;
}): { key: string; problem: string }[] => {
  const credential = resolved.IDENTITY_PRODUCT_CREDENTIAL_WORK.trim();
  if (credential !== '' && credential.length < PRODUCT_CREDENTIAL_MIN_LENGTH) {
    return [
      {
        key: 'IDENTITY_PRODUCT_CREDENTIAL_WORK',
        problem: `must be at least ${PRODUCT_CREDENTIAL_MIN_LENGTH} characters.`,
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
