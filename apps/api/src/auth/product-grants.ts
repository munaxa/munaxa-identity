import { PermissionResolver } from '@munaxa/rbac';
import type { RoleAssignmentPort, RoleRepositoryPort } from '@munaxa/interfaces';
import type { TenantId, UserId } from '@munaxa/types';

/**
 * A product's grants, answered by Identity on each session check instead of carried in the token
 * (ADR-0009, Munaxa Work MW-012).
 *
 * **Why.** The access token travels in one browser cookie, and a browser refuses a cookie over
 * 4,096 bytes without telling anybody: the person is simply signed out. Munaxa Work declares 285
 * grants, and a real HR administrator needs well over the ~95 that fit. So Work's grants leave the
 * token and Work asks for them, on the introspection call it already makes for every session
 * (ADR-0080 there), where size does not matter.
 *
 * **Which products.** A closed table, below: the audience a product verifies tokens with, and the
 * grant namespace that is its own. Only Work today. Control keeps its grants in the token; it holds
 * few, and its own check reads them there.
 *
 * **Who may ask.** The bearer of a live token whose `aud` names that product, about that token's
 * own session and nothing else. No product credential exists yet; what it learns is what the
 * token used to carry inside itself (its holder's own grants, in its own organisation), so nothing
 * is disclosed that the previous design did not already hand to the same bearer.
 *
 * **Freshness.** Every answer is resolved from the database, with no cache of its own and no
 * in-process role graph: `PermissionResolver` keeps one per tenant for the token path, which is why
 * a role edited by the seed script used to need a restart. A fresh, cacheless resolver per answer
 * is the same algorithm as the token path, without the staleness. Work caches the answer for its
 * own session-check window (5 s by default), so a role change reaches Work within that window.
 */
export interface IntrospectedProduct {
  /** The `aud` value the product verifies with, and names when it asks for grants. */
  readonly audience: string;
  /** The grant namespace that is the product's own (`work:`). Nothing outside it is answered. */
  readonly namespace: string;
}

export const INTROSPECTED_PRODUCTS: readonly IntrospectedProduct[] = [
  { audience: 'munaxa-work', namespace: 'work:' },
];

/** The product a `?grants=` value names, if it is one whose grants are answered here. */
export const introspectedProduct = (audience: unknown): IntrospectedProduct | undefined =>
  typeof audience === 'string'
    ? INTROSPECTED_PRODUCTS.find((product) => product.audience === audience)
    : undefined;

/** Whether a grant belongs to a product that resolves grants by introspection. */
export const isIntrospectedGrant = (grant: string): boolean =>
  INTROSPECTED_PRODUCTS.some((product) => grant.startsWith(product.namespace));

/**
 * The grants the access token carries. In `omit` mode, every introspected product's grants are
 * left out; in `embed` mode, all of them travel as before.
 */
export const tokenGrants = (
  permissions: readonly string[],
  mode: 'omit' | 'embed',
): readonly string[] =>
  mode === 'embed' ? permissions : permissions.filter((grant) => !isIntrospectedGrant(grant));

export class ProductGrants {
  public constructor(
    private readonly roles: RoleRepositoryPort,
    private readonly assignments: RoleAssignmentPort,
  ) {}

  /**
   * Everything the account holds in its organisation now, resolved without any cache.
   *
   * A scoped assignment yields `grant:scope`, exactly as the token path does; a product that does
   * not declare such a name drops it, which is a denial and never an escalation.
   */
  public async current(tenantId: TenantId, userId: UserId): Promise<readonly string[]> {
    const resolver = new PermissionResolver({ roles: this.roles, assignments: this.assignments });
    return (await resolver.resolve(tenantId, userId)).permissions;
  }

  /** The account's current grants in one product's namespace, sorted. */
  public async forProduct(
    tenantId: TenantId,
    userId: UserId,
    product: IntrospectedProduct,
  ): Promise<readonly string[]> {
    return (await this.current(tenantId, userId))
      .filter((grant) => grant.startsWith(product.namespace))
      .sort();
  }
}
