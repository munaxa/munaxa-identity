# ADR-0010 — One account per person, a member of several organisations

**Status** Accepted by implementation (owner decision of 30 Nov 2026) · **Date** 2026-11-30

Owner decision (30 Nov 2026): Identity accounts follow the Microsoft, Google and Slack model. One
account per person, with one email address, one password and one two-step setup, can belong to
several organisations and hold its own role in each. An organisation's administrator decides who
joins it. At sign-in the person picks the organisation, and can switch later. One address
(for example an operator's) must work across Control, Docs, Work and School.

Fixes Testing finding B-4 (an invitation to an address already in use showed "this reset link is
invalid, already used or expired"). Replaces the identity#39 rule that refused to start when an
inviting client shared its organisation with another client (review M-1 of the onboarding change).
Relates to ADR-0005 (TOTP), ADR-0006 (operator commands), ADR-0008 (Identity as OIDC provider) and
ADR-0009 (Work grants by introspection).

## Context

Every Identity account belonged to exactly one organisation (`identity_account.tenant_id`), with
row-level security keyed on that organisation. An address could therefore sign in to one
organisation only: the account invitation rules (`reservesAddress`, `identity_identifier_elsewhere`)
refused a second organisation's invitation once the address was in use elsewhere, and the OIDC
provider refused a sign-in whose session was in another organisation.

Customers who use several Munaxa products are one organisation already (a school that also uses
Docs). What was missing is a person who works for, or administers, more than one organisation.

## Decision

### 1. Home and linked memberships

A person's credential (password, second factor, recovery codes, checked address) stays in the
account it is in today: their **home**. Every other organisation they join holds a **linked
membership**: an ordinary `identity_account` row of that organisation, with its own id (`sub`),
roles, status and sessions, and **no credential** (`linked_person_id` set; a check constraint
forbids a password, a factor or a company sign-in on such a row).

`identity_person` records one row per person with more than one organisation: their normalised
address and their home. A trigger lets a linked row name only the person with **its own address**,
in **another** organisation than the home. The table has forced row-level security, no privilege
for the runtime role, and is read only through `SECURITY DEFINER` functions.

`sub` stays per organisation, exactly as in Slack and Entra ID guest accounts. Products keep keying
people by `(tid, sub)`; none needs a schema change.

### 2. Credential rules act on the home, access rules on the membership

| Concern                                                | Acts on    |
| ------------------------------------------------------ | ---------- |
| Password check, lockout counter, password change/reset | home       |
| Second factor: enrol, verify, remove, failure counters | home       |
| Status, roles, sessions, tokens, organisation policy   | membership |

- A linked membership's **effective token version** is its own plus its home's, so any change to
  the home credential (password, factor, operator lock) ends every membership's sessions.
- Its **effective status** is its own when not active, otherwise the home's: a membership disabled
  by its organisation stops there only; a home disabled by an operator stops the person everywhere.
- A second factor is owed when the home has one, when the password check asks for one, or when the
  **target** organisation's policy requires one for the roles held there. Enrolment required by any
  organisation's policy is offered at the home.

### 3. Signing in

- **Naming an organisation** (the field on the sign-in page, a product's link, or the OIDC client):
  the account found there is a home (unchanged) or a linked membership (its home's password is
  checked with Platform's `LoginService`, so lockout, timing and breach rules are unchanged, and
  the session is created in the named organisation).
- **Naming none** (no `IDENTITY_DEFAULT_ORGANISATION` either): `identity_sign_in_home` finds where
  the address's credential lives. With one active organisation the person goes straight in. With
  several, a **choice ticket** (256-bit random token in an `httpOnly` `__Host-` cookie, stored hashed
  in the shared cache, bound to the user agent, 5 minutes, single use, exactly like an MFA challenge)
  leads to "Choose an organisation". The choice must be one of the person's active memberships at
  the moment it is made, and the home's token version must not have moved since the password.
- The organisation field on the sign-in page is now optional.

### 4. Switching

`GET /api/auth/organisations` shows the person's organisations; `POST /api/auth/organisations/switch`
moves the session. The new session copies the old one's proven factors, `createdAt` and absolute
expiry (switching never extends a session), then the old session is revoked. If the target
organisation owes a factor the session did not prove, the person is sent to sign in there.

When a client asks for an organisation the session's person belongs to, the OIDC provider shows
the switcher and comes back to the request once the person clicks that organisation (a person
signed in to Munaxa Group who opens the School app is asked once, then arrives in the school). A
link alone never moves a session (review R-5); under `prompt=none` it answers `login_required`.

### 5. Joining (invitation and consent)

An organisation's administrator invites an address exactly as before. If the address already has
a Munaxa account, the invitation email says "join with your existing account", and the link page
offers **Join <organisation>** instead of a password form. Choosing a password through such a link
answers `409 AUTH_JOIN_REQUIRED` (the B-4 fix: never "invalid link"). `POST /api/auth/password/join`
spends the link and runs `identity_join_organisation` in one unit of work: the invitation row
becomes a linked membership of the person's home (found from the row's own address only), its
random password and any factor rows are removed, and every reset link for it is revoked.

Consent is the same proof as before: control of the inbox the invitation was sent to. Joining
changes nothing about the home account, its organisation, roles or sessions; the inviting
organisation learns nothing it did not already know (it chose the address).

Refused joins: no account in use elsewhere (the link sets a password, as for a new person), more
than one unmerged account for the address (`ambiguous`, see §7), a disabled home, or a home that
signs in through a company directory (federated homes cannot be joined yet).

### 6. What was removed

- The identity#39 startup refusal and its runtime twin (`organisation_shared`): an organisation is
  the customer, whichever products it uses.
- The `ACCOUNT_UNAVAILABLE` refusal for an address in use in another organisation, in Work's
  account API, the OIDC invitation endpoint and `work-customer-create`. Foreign company domains and
  disabled accounts are still refused with the same neutral answer. The day's allowance is still
  spent for every new address, so the allowance still bounds how often "in use elsewhere" is asked.

### 7. Accounts made before this change

People who already have accounts in several organisations keep them, each with its own password.
An operator merges them, with the person, on a ticket:

```
operator-cli person-duplicates                       # addresses in more than one organisation
operator-cli person-merge --organisation <home> --account-id <id> \
  --link-organisation <other> --link-account-id <id> --reference <ticket> [--apply]
```

`person-merge` runs as the operator database role only (`identity_operator`): the linked account
loses its password and factor, its sessions end, and from then on it signs in with the home's
credential. Nothing else needs migrating: every existing account is a home with no memberships.

## Security properties (what the tests prove)

- Row-level security is unchanged for every existing table; the runtime role still cannot read an
  account of another organisation. The only cross-organisation reads are four functions about
  **one person**, asked only for the account that has just proved its credential or holds a live
  session (`identity_credential_home`, `identity_person_memberships`, `identity_sign_in_home`) or
  for an invitation whose link was just presented (`identity_join_organisation`).
- A linked membership cannot hold a password or factor (constraint), cannot name another address's
  person, and a home cannot be linked to itself (trigger, `SECURITY DEFINER`).
- Roles never cross organisations: each membership has its own, assigned by that organisation.
- A choice ticket, a switch and the OIDC switch offer all re-check membership and status at the
  moment of use. A switch never lengthens a session or satisfies a factor it did not prove.
- Credential changes revoke every membership's sessions (token version sum, plus explicit
  revocation on password change and factor enrol/remove).

## Independent security review (30 Nov 2026)

An independent review of the change (organisation isolation, join consent, session and token
scoping, cross-organisation roles) found no critical or high issue. Its findings and what was done:

| ID  | Severity   | Finding                                                                                                  | Outcome                                                                                                                                                                                             |
| --- | ---------- | -------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| R-1 | Medium     | A sign-in naming no organisation locked out only addresses that exist anywhere: an oracle.               | Fixed: these sign-ins answer lockout from one counter per address, the same for every address (`address-lockout.ts`); the home's own lock answers as a wrong password after the same hash work.     |
| R-2 | Medium     | Once a home was locked, every organisation the person joined answered 429 and the others 401.            | Fixed: a linked membership's sign-in answers lockout from the named organisation's counter, exactly as an address with no account there.                                                            |
| R-3 | Medium     | An operator's unused invitation (a new customer's owner) could become a person's home, locking them out. | Fixed: an unused invitation of any kind is never a home, and "in use elsewhere" (`identity_identifier_elsewhere`, `reservesAddress`) agrees with that.                                              |
| R-4 | Low-Medium | With Docs just-in-time accounts on, an inviter of a shared organisation can give people Docs access.     | Accepted for now (residual 2 below); Docs onboarding must keep just-in-time off unless the customer wants every member in Docs. A Docs role check before provisioning is the follow-up.             |
| R-5 | Low        | Opening a client's sign-in link switched the session's organisation with no click.                       | Fixed: the provider shows the switcher and the person clicks (an origin-checked POST).                                                                                                              |
| R-6 | Low        | Converting a home to company sign-in would hand its memberships to that directory.                       | Fixed: `sso-account-convert` refuses a home that other organisations rely on.                                                                                                                       |
| R-7 | Low        | The home is not required to have a checked address.                                                      | Accepted: no path makes a local account with a known password without the inbox; requiring it would block existing operator accounts. Revisit if seeded accounts appear.                            |
| R-8 | Low        | The per-person functions take any account; a SQL injection in the runtime could list memberships.        | Accepted and recorded: every call site passes values from authenticated state; the runtime role still has no access to the person table or the merge.                                               |
| R-9 | Info       | A switch whose old-session revoke failed left two sessions; joins audit under the reset event.           | Fixed: the switch fails if the old session cannot be ended. Joins stay audited as `auth.password.reset.completed` with `kind: invitation-join` (no new event name in Platform's closed vocabulary). |

## Residual risks and limits (accepted)

1. **An operator disabling a home disables the person everywhere.** Intended (it is a credential
   action); an organisation that wants to remove someone disables its own membership.
2. **A shared organisation's products see the same people.** A school that also uses Docs with
   just-in-time accounts on lets every School member into Docs. That is now the customer's choice,
   set per organisation in Docs, not something Identity refuses at startup (former M-1).
3. **The picker lists every active organisation**, not only those using the product the person came
   from. Sign-in from a product with an organisation (OIDC clients, the school code) never shows it.
4. **No self-service "leave organisation" yet.** An organisation's administrator removes a member.
5. **Federated homes cannot join** another organisation (refused as `unavailable`).
6. **Timing:** a sign-in naming an organisation now looks the account up before Platform's
   password check, plus one more for addresses that exist there. Both are indexed lookups; the
   password hash (tens of milliseconds) dominates the response time either way.

## Consequences

- Products: Control and Work show a "Switch organisation" link to `/api/auth/organisations`; Docs
  and School need no change (their OIDC clients already name the organisation, and the provider
  now offers the switch).
- Runbooks: `organisation-roles.md` (joining, merging), `native-sign-in.md` (picker, switcher).
- Testing needs a new Identity image built from this change; no configuration change is required.
