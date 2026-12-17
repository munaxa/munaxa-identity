# A new Munaxa Work customer

**In the cloud, Munaxa Control does all of this by itself (17 Dec 2026).** An operator chooses
"New customer" in Control, ticks Work "in the cloud" and types the owner's address. Work's
deployment collects the request from Control, asks Identity for the organisation
(`POST /api/auth/oidc/organisations`), gives the owner the Work roles, `work-org-admin` and the
invitation (`POST /api/auth/oidc/work-owner`, `OidcWorkOwnerService`, the same steps as below),
binds its own tenant, and tells Control. Its client must be a `work-` client serving `*`, named in
`IDENTITY_OIDC_ORGANISATION_CLIENTS`. The steps below are the manual way, for an environment where
that is not switched on, or to finish a request by hand.

One guarded command makes the customer's Identity side; one printed Work command binds its Work
tenant; Munaxa Control records the commercial side. Nobody chooses the owner's password: the owner
is emailed a link and chooses their own, which also marks their address checked (Work walkthrough
H-1). Code: `apps/api/src/ops/customer-operator.ts`; tests:
`packages/testing/src/work-customer-create.integration.test.ts`.

## Before you start

- A ticket naming the customer, its owner's work email address and the owner's language (`en` or
  `ar`).
- The organisation key: 3 to 64 characters of `a-z`, `0-9` and `-`, for example `nour-logistics`.
  It is what people type (or have remembered) on the sign-in page, so make it the customer's name.
- Password recovery must be able to deliver on this environment (`IDENTITY_PASSWORD_RESET=enabled`
  and an email transport): the dry run says if it cannot.
- No restart is needed anywhere. Roles are provisioned at runtime and take effect at once.

## 1. Identity: organisation, roles, owner, invitation

Run in the Identity service task (it has the runtime role, the email transport and the
environment; `docs/runbooks/aws.md` "operator commands"). Opening the organisation needs one more
connection: `IDENTITY_OPERATOR_DATABASE_URL`, a login role that is a member of `identity_operator`
(or the migration owner). Only that role may execute `identity_create_customer_organisation`; the
runtime role `identity_app` may not, so a compromised API cannot open organisations (review 02,
S2-11). Without it the command stops before changing anything and says so. Give the URL to this one
task run only (a task override from Secrets Manager), never to the service. Dry run first; it
changes nothing:

```
operator-cli work-customer-create \
  --organisation nour-logistics --confirm-organisation nour-logistics \
  --organisation-name "Nour Logistics" \
  --owner-email lina@nour.example --owner-name "Lina Haddad" --locale ar
```

Then the same with `--apply --reference <ticket>`. In order, each step skipped when already done:

1. the organisation (`identity_create_customer_organisation`);
2. the production Munaxa Work roles (`artifacts/work-roles.json`, the same definitions
   `seed-work-roles.mjs` provisions, kept equal by `check:catalogue-drift`);
3. the owner's account, with a random password nobody knows (it cannot sign in until the owner
   uses the link);
4. `work-org-admin` for the owner, measured against the browser cookie like every assignment;
5. the invitation email, in the owner's language, naming Munaxa Work.

It prints the organisation id, the owner's account id (`sub`), the invitation state, and the
exact Work command for step 2. It prints ids, never the address. The address is in the task
override (and so in CloudTrail), as for `sso-account-create`: an account that does not exist yet has
no id to name it by (ADR-0006). Every change is audited with the
reference.

**What it refuses**, changing nothing:

- a `--confirm-organisation` that does not repeat `--organisation`, a reserved key, no
  `--reference` with `--apply`;
- an organisation key that already exists, unless you add `--existing-organisation` because a
  previous run of this command made it (a rerun after a failure finishes the job);
- an existing organisation where anybody other than this owner already administers Munaxa Work: it
  can never hand a live customer's administration to an address an operator typed.

An owner address that already signs in to another organisation is not refused: the invitation
asks the owner to join with that account (ADR-0010), and they sign in with the password they have.

**Reruns.** A rerun with `--existing-organisation` changes nothing that is right. Within ten
minutes of the last email it sends none (`already-sent`); once the owner has chosen a password it
sends none (`not-needed`). If the owner lost the email after that window, rerun: the old link stops
working and a new one is sent.

## 2. Munaxa Work: bind the tenant

As the Work database owner (the `work-migrate` task's URL; Work `deploy/aws/README.md`), run what
step 1 printed, dry run first:

```
pnpm db:bootstrap --platform-user-id <owner sub> --platform-tenant-id <organisation id> \
  --confirm-organisation <organisation id> --issuer <Identity issuer> --dry-run
```

then without `--dry-run` (and with `--allow-production` in production). This writes the Work tenant
bound to this Identity organisation (Work ADR-0080) and admits the owner as its first member.

## 3. Munaxa Control (manual today)

- The customer record.
- The link from the customer to its Work tenant id and Identity organisation id.
- The subscription.

## 4. What the owner does

1. Opens the email, chooses a password (the link lives `IDENTITY_OIDC_INVITE_TTL`, 72 hours).
2. Signs in to Munaxa Work. Because `work-org-admin` is privileged, the first sign-in sets up
   two-step verification.
3. Adds the company's people: "Add employee login" in Work's administration (Work
   `docs/ADMINISTRATION.md`), which invites each person the same way, with no operator involved.

## Undoing it

Before the owner has signed in: `operator-cli account-disable --organisation <key> --account-id
<owner sub> --reference <ticket> --apply`, and leave the organisation; it holds nothing else.
Organisations are never deleted by a command.
