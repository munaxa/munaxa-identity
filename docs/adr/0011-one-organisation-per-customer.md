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
6. Unchanged: Munaxa's own keys stay reserved; the per-client hourly bound; nothing is granted to
   people. What a person may do in School stays in School.
7. Amended 23 Dec 2026 (Docs and Work both set up from Control): a customer's second
   multi-organisation product joins too. The rule "one multi-organisation client per organisation"
   (a second one got `409 organisation_taken` even with an approval) turned away whichever of Docs
   and Work came second. Now another product's client is granted with its own unused approval, as
   School is; without one it still gets `organisation_taken`. Closing an organisation that another
   product's client still serves only removes the closing client's grant (`left`), never erases it.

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

## Addendum, 20 Dec 2026: removing an organisation after its data is deleted

Owner decision (20 Dec 2026): 90 days after a cloud subscription is cancelled, the customer's data is
deleted. Munaxa Control counts the days and hands the deletion to the product; the product deletes
its own copy, then calls `POST /api/auth/oidc/organisations/close` (`organisation`, `deletion`) with
the same client that created the organisation (or `organisationId`, for a product that keeps the id, as Work does). `identity_close_organisation` does the work in one
transaction:

- **Left** when this product was only let into the organisation (a Control approval was used for its
  grant) or a configured client still names it: only the product's grant is removed. The
  organisation is the customer's, and its people stay.
- **Erased** when the organisation was this product's alone: accounts, second factors, passkeys,
  sessions, tokens, roles, sign-in rule, company sign-in, the audit trail and the organisation row.
- **Closed** when somebody's password (their ADR-0010 home) lives there and they still belong to
  another organisation: their home account stays, with no role, session or employee number, so they
  are not locked out elsewhere. The organisation row stays with status `closed`, its key and name
  replaced, so nobody signs in to it and its key is free.

The client secret alone never closes anything (security review 20 Dec 2026, M-1). The product also
passes `approval`: a JWS Control signs with the same key as its approvals above, with `typ`
`munaxa-organisation-deletion`, `org` the organisation's key, `product` the client's product, `jti`
the deletion id (which must equal `deletion`) and an hour to live. Control signs it only for a
deletion that is due. Each close that changes something writes one row to
`identity_organisation_closure` (organisation id and key, client, deletion, result, accounts removed,
homes kept, time), which outlives the organisation and its audit trail; only the close function
writes or reads it.

- **Gone** when there is no such organisation (a repeat call); **not-served** (403) for any other
  client; Munaxa's own keys are never closed.
