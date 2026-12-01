/**
 * Which Munaxa product sent the person to these pages, so they are drawn in that product's colours
 * and lockup (owner, 1 Dec 2026: "redirect to another login with different colours"). The jump to
 * Identity stays; it should look like the app the person came from.
 *
 * Cosmetic only. Nothing here decides who may sign in, where they go afterwards, or which
 * organisation is used: a product named in a link only changes the colours, the logo and the
 * product's name in the title, and each is chosen from the fixed list below, never from the
 * request's text.
 */

export type Product = 'work' | 'school' | 'docs';

/** A product named in a query or form field (`product=school`), or none. */
export const productOf = (value: unknown): Product | undefined =>
  value === 'work' || value === 'school' || value === 'docs' ? value : undefined;

/**
 * The product a configured OIDC client belongs to, by its id's first word (`school-nonprod`,
 * `docs-munaxa-group`), as `oidc-organisations.service.ts` reads it for Control's approvals.
 */
export const productOfClient = (clientId: string | undefined): Product | undefined =>
  productOf((clientId ?? '').split('-')[0]);

/**
 * The product behind a page's `returnTo`, when it is an OIDC authorization request on this
 * service (`/api/auth/oidc/authorize?client_id=school-…`). Every page between a product's sign-in
 * link and its return (sign-in, two-step verification, choosing an organisation) carries that
 * request as its `returnTo`, so this colours all of them without another parameter to carry.
 */
export const productOfReturnTo = (returnTo: string | undefined): Product | undefined => {
  if (returnTo === undefined || !returnTo.startsWith('/api/auth/oidc/authorize?')) return undefined;
  try {
    return productOfClient(
      new URL(returnTo, 'https://identity.invalid').searchParams.get('client_id') ?? undefined,
    );
  } catch {
    return undefined;
  }
};

/** A page's product: the one it was given, else the one its `returnTo` is for. */
export const pageProduct = (
  product: Product | undefined,
  returnTo: string | undefined,
): Product | undefined => product ?? productOfReturnTo(returnTo);

/** The product's name, in Latin letters in every language (owner rule, 1 Dec 2026). */
export const PRODUCT_NAMES: Readonly<Record<Product, string>> = {
  work: 'Munaxa Work',
  school: 'Munaxa School',
  docs: 'Munaxa Docs',
};
