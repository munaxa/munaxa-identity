-- ADR-0015: staff sign in with their organisation, their employee number and their password.
--
-- 1. `identity_account.employee_number`: the number the person's employer knows them by (Munaxa
--    Work sends the employment number, `EMP-2026-000123`), as the product sent it, and its
--    normalised form, the only one ever matched. At most one account per number per organisation;
--    the same number in two organisations is two different people. Null on every account that does
--    not sign in this way. Row-level security is the table's own: a number is found only inside
--    the organisation the sign-in names.
--
-- 2. An account with no email address. Not every workplace gives its staff email (owner, 2 Dec
--    2026), so a product may add a login with an employee number and no address. Such an account's
--    `identifier` is `employee:<account id>`: never address-shaped (no `@`), so nothing ever emails
--    it, no address sign-in can reach it, and it is unique everywhere. It always has an employee
--    number (the constraint below), which is the only way to sign in to it.

ALTER TABLE "identity_account" ADD COLUMN "employee_number" VARCHAR(64);
ALTER TABLE "identity_account" ADD COLUMN "employee_number_normalized" VARCHAR(64);

ALTER TABLE "identity_account" ADD CONSTRAINT "ck_identity_account_employee_number" CHECK (
    (employee_number IS NULL AND employee_number_normalized IS NULL)
    OR (
        employee_number IS NOT NULL
        AND employee_number_normalized = lower(btrim(employee_number))
        AND employee_number_normalized ~ '^[a-z0-9][a-z0-9._/-]{0,63}$'
    )
);

-- A login with no address is a login by employee number, or it is no login at all.
ALTER TABLE "identity_account" ADD CONSTRAINT "ck_identity_account_without_email" CHECK (
    identifier_normalized NOT LIKE 'employee:%'
    OR (
        identifier_normalized = 'employee:' || lower(id)
        AND employee_number_normalized IS NOT NULL
        AND linked_person_id IS NULL
        AND identity_source = 'local'
    )
);

CREATE UNIQUE INDEX "uq_identity_account_employee_number"
    ON "identity_account"("tenant_id", "employee_number_normalized")
    WHERE "employee_number_normalized" IS NOT NULL;
