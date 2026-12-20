import { createPublicKey, verify, type KeyObject } from 'node:crypto';

/**
 * Munaxa Control's approval for a product to serve an organisation that already exists (ADR-0011).
 *
 * One customer is one organisation, whichever products it uses. A School deployment serves many
 * schools with one server credential, so Identity lets it create new organisations on its own
 * (walkthrough H-1) but never take one that exists: a fault in School would otherwise reach every
 * customer's Docs and Work people. When an operator adds School to an existing customer in Control,
 * Control signs an approval naming that organisation, School passes it along, and Identity checks it
 * here with Control's public key. School cannot forge one, and an approval names one organisation,
 * one product, and expires.
 *
 * The approval is a compact JWS (ES256 or RS256) signed with Control's licence key:
 *
 *     { "typ": "munaxa-organisation-approval", "iss": "munaxa-control", "aud": "munaxa-identity",
 *       "org": "<key>", "product": "school", "jti": "<id>", "iat": n, "exp": n }
 *
 * At most 30 days between `iat` and `exp` (Control issues 7), 5 minutes of clock skew.
 */

/**
 * `munaxa-organisation-deletion`: Control's word that the 90 days after a cancelled subscription ran
 * out and this product may remove the organisation it made (`organisations/close`). Its `jti` is
 * Control's deletion id; Control issues it for an hour.
 */
export type ApprovalType = 'munaxa-organisation-approval' | 'munaxa-organisation-deletion';

export interface ControlApproval {
  readonly organisation: string;
  readonly product: string;
  readonly id: string;
  readonly expiresAt: number;
}

export type ApprovalCheck =
  | { readonly ok: true; readonly approval: ControlApproval }
  | { readonly ok: false; readonly reason: string };

const SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const SKEW_SECONDS = 300;
const LONGEST_SECONDS = 30 * 24 * 60 * 60;

export class ControlApprovals {
  readonly #key: KeyObject | undefined;

  public constructor(pem: string) {
    const text = pem.trim().replaceAll('\\n', '\n');
    this.#key = text === '' ? undefined : createPublicKey(text);
  }

  /** Whether approvals can be checked at all (Control's key is configured). */
  public get configured(): boolean {
    return this.#key !== undefined;
  }

  public check(
    token: unknown,
    expected: {
      readonly organisation: string;
      readonly product: string;
      /** What the approval is for: serving an organisation (the default), or deleting one. */
      readonly typ?: ApprovalType;
    },
    now: number = Date.now(),
  ): ApprovalCheck {
    const key = this.#key;
    if (key === undefined) return { ok: false, reason: 'not-configured' };
    if (typeof token !== 'string' || token.length > 4_096 || !SHAPE.test(token)) {
      return { ok: false, reason: 'malformed' };
    }
    const [head = '', body = '', signature = ''] = token.split('.');
    const header = parse(head);
    const claims = parse(body);
    if (header === undefined || claims === undefined) return { ok: false, reason: 'malformed' };

    const algorithm = header['alg'];
    if (algorithm !== 'ES256' && algorithm !== 'RS256') {
      return { ok: false, reason: 'algorithm' };
    }
    // The algorithm is pinned to the key: ES256 only with a P-256 key, RS256 only with a plain RSA
    // (PKCS#1 v1.5) key, never RSA-PSS or another curve.
    const keyType = key.asymmetricKeyType;
    const curve = key.asymmetricKeyDetails?.namedCurve;
    const fits =
      algorithm === 'ES256' ? keyType === 'ec' && curve === 'prime256v1' : keyType === 'rsa';
    if (!fits) return { ok: false, reason: 'algorithm' };
    const signed = verify(
      'sha256',
      Buffer.from(`${head}.${body}`),
      algorithm === 'ES256' ? { key, dsaEncoding: 'ieee-p1363' } : key,
      Buffer.from(signature, 'base64url'),
    );
    if (!signed) return { ok: false, reason: 'signature' };

    const seconds = Math.floor(now / 1_000);
    const iat = claims['iat'];
    const exp = claims['exp'];
    if (
      claims['typ'] !== (expected.typ ?? 'munaxa-organisation-approval') ||
      claims['iss'] !== 'munaxa-control' ||
      claims['aud'] !== 'munaxa-identity' ||
      typeof claims['jti'] !== 'string' ||
      claims['jti'].length < 8 ||
      claims['jti'].length > 128 ||
      typeof iat !== 'number' ||
      typeof exp !== 'number'
    ) {
      return { ok: false, reason: 'claims' };
    }
    if (
      iat > seconds + SKEW_SECONDS ||
      exp <= seconds - SKEW_SECONDS ||
      exp - iat > LONGEST_SECONDS
    ) {
      return { ok: false, reason: 'expired' };
    }
    if (claims['org'] !== expected.organisation || claims['product'] !== expected.product) {
      return { ok: false, reason: 'other-organisation' };
    }
    return {
      ok: true,
      approval: {
        organisation: expected.organisation,
        product: expected.product,
        id: claims['jti'],
        expiresAt: exp * 1_000,
      },
    };
  }
}

const parse = (part: string): Record<string, unknown> | undefined => {
  try {
    const value: unknown = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    return typeof value === 'object' && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
};
