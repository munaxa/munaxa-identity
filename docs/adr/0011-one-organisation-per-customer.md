# ADR-0011 — One organisation per customer, whichever products it uses

**Status** Accepted by implementation (owner decision of 30 Nov 2026) · **Date** 2026-11-30

Owner decision (30 Nov 2026): School uses the customer's one organisation, like Docs and Work. A
customer that uses Docs, Work and School is one Identity organisation, with one set of people, each
holding a role per product. Relates to ADR-0008 (Identity as OIDC provider) and ADR-0010 (one
account, many organisations).

## Context

A School deployment serves many schools with one server credential: an OIDC client with
organisation `*`, listed in `IDENTITY_OIDC_ORGANISATION_CLIENTS`, that creates a new school's
organisation itself (walkthrough H-1). It was allowed only **new** organisations. An existing key was
refused (`organisation_taken`), because a fault in School holding a credential that could claim any
organisation would reach every customer's Docs and Work people.

So a customer that already used Docs or Work and then added School got a second organisation, and
its people a second membership.

## Decision

1. Identity still never hands an existing organisation to a client on its own say-so.
2. Munaxa Control, where an operator adds School to an existing customer, signs an **approval**: a
   compact JWS (ES256 or RS256) with its licence signing key, naming one organisation, one product,
   an id, and an expiry (Control issues 1 day, Identity accepts at most 30, 5 minutes of skew):

       { "typ": "munaxa-organisation-approval", "iss": "munaxa-control", "aud": "munaxa-identity",
         "org": "<key>", "product": "school", "jti": "<id>", "iat": n, "exp": n }

3. School passes it as `approval` to `POST /api/auth/oidc/organisations`. Identity verifies it with
   `IDENTITY_CONTROL_APPROVAL_KEY` (Control's public key), checks `org` is the requested key and
   `product` is the first word of the client id (`school-nonprod` is `school`), then grants the
   client the existing organisation through `identity_use_organisation` (SECURITY DEFINER, only adds
   a grant). Audit `config.changed`, `organisation.granted`.
4. Each approval grants once: its `jti` is recorded with the grant
   (`identity_organisation_approval`) and named in the audit, so a leaked or replayed approval
   cannot grant again. ES256 needs a P-256 key and RS256 a plain RSA key.
5. Control approves only for a customer that already has a Docs or Work tenant, and only an
   organisation no other customer's request named; its approvals last 1 day.
6. Unchanged: Munaxa's own keys stay reserved; one multi-organisation client per organisation (a
   second one gets `409 organisation_taken` even with an approval); the per-client hourly bound;
   nothing is granted to people. What a person may do in School stays in School.

## Consequences

- School cannot forge an approval, and one approval reaches one organisation for one product, so a
  fault in School reaches only the customers Control approved School for.
- A replayed approval does not grant again. Residual risk (security review finding 1): Control
  cannot prove an organisation key belongs to the customer, so an operator who types another
  customer's Docs or Work key on a customer that has Docs or Work could approve School for it. To
  take a grant back, delete its row from `identity_oidc_client_organisation` as the database owner;
  the used approval cannot grant it again.
- The runtime role can call `identity_use_organisation`; the signature is checked in the
  application, so the database alone no longer guarantees that an existing organisation is never
  granted. Each grant still needs an unused approval id and is audited with it.
- Testing and Production must set `IDENTITY_CONTROL_APPROVAL_KEY` to Control's public licence key.
  Empty, every approval is refused and behaviour is as before.
- Docs created an account on first sign-in (JIT) by default, so a person School invited could have
  signed in to Docs. munaxa-docs#194 turns JIT off unless a Docs administrator turns it on: a Docs
  administrator adds people, and their first Munaxa sign-in links that account.
