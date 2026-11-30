#!/usr/bin/env node
/**
 * Fail the build when a seeded Work role names a permission Munaxa Work no longer declares.
 *
 * Without this the failure is silent and remote: Work drops the unknown grant with a reason nobody
 * reads, the operator sees a 403, and the cause is a file in another repository that moved three
 * weeks ago. The drop is the *safe* behaviour — it is a denial, never an escalation — but a safe
 * failure that takes an afternoon to diagnose is still worth turning into a red build.
 *
 * It also refuses the two grant shapes Work will not accept, so a role that cannot work is caught
 * before it is provisioned rather than after somebody signs in with it.
 *
 * And it checks `artifacts/work-mfa-sensitive-permissions.json` (Work's MFA-sensitive grants) names
 * only declared grants, so the list `WORK_PRIVILEGED_ROLES` is checked against cannot go stale
 * against the catalogue it came with.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const here = dirname(fileURLToPath(import.meta.url));
const catalogue = JSON.parse(
  readFileSync(resolve(here, '../../../artifacts/work-permissions.json'), 'utf8'),
);
const sensitive = JSON.parse(
  readFileSync(resolve(here, '../../../artifacts/work-mfa-sensitive-permissions.json'), 'utf8'),
);
const sources = ['seed-work-roles.mjs', 'work-roles.mjs'].map((file) => [
  file,
  readFileSync(resolve(here, file), 'utf8'),
]);

const declared = new Set(catalogue);
const problems = [];

if (catalogue.length === 0) problems.push('The Work permission catalogue is empty.');

for (const grant of catalogue) {
  if (typeof grant !== 'string' || !grant.startsWith('work:')) {
    problems.push(`Catalogue entry ${JSON.stringify(grant)} is not a work: grant.`);
  } else if (grant.includes('*')) {
    problems.push(`Catalogue entry ${grant} contains a wildcard. Munaxa Work refuses these.`);
  } else if (!/^work:[a-z0-9][a-z0-9_-]*(?::[a-z0-9][a-z0-9_-]*)*$/.test(grant)) {
    problems.push(`Catalogue entry ${grant} is not in Platform's resource:action grammar.`);
  }
}

if (!Array.isArray(sensitive) || sensitive.length === 0)
  problems.push('The Work MFA-sensitive list is empty or not a list.');
for (const grant of Array.isArray(sensitive) ? sensitive : []) {
  if (!declared.has(grant))
    problems.push(
      `The MFA-sensitive list names ${JSON.stringify(grant)}, which Work does not declare.`,
    );
}

// Every literal `work:…` string written in the role definitions must be a declared grant. Roles are
// composed mostly from module filters, and the few literals (the decisions, and the reads a
// persona needs beside its own module) are exactly where drift becomes possible.
for (const [file, source] of sources) {
  for (const [, literal] of source.matchAll(/'(work:[^']+)'/g)) {
    if (!declared.has(literal))
      problems.push(`${file} names ${literal}, which Work does not declare.`);
  }
}

// `artifacts/work-roles.json` is what the operator's `work-customer-create` provisions (it runs the
// compiled service, which cannot import a script). It must be exactly what `work-roles.mjs` builds
// from the current catalogue, or a new customer would get different roles from the seed script.
const { workRoles } = await import('./work-roles.mjs');
const committedRoles = JSON.parse(
  readFileSync(resolve(here, '../../../artifacts/work-roles.json'), 'utf8'),
);
if (JSON.stringify(committedRoles) !== JSON.stringify(workRoles(catalogue).production)) {
  problems.push(
    'artifacts/work-roles.json is not what work-roles.mjs builds. Regenerate it:\n' +
      '      node apps/api/scripts/work-roles.mjs --production > artifacts/work-roles.json',
  );
}

if (problems.length > 0) {
  process.stderr.write(
    `Work permission catalogue drift:\n  - ${problems.join('\n  - ')}\n\n` +
      'Refresh artifacts/work-permissions.json from munaxa-work:\n' +
      '  pnpm catalogue:refresh --from <a munaxa-work checkout>\n',
  );
  process.exit(1);
}

process.stdout.write(
  `Work permission catalogue: ${catalogue.length} grants (${sensitive.length} MFA-sensitive), no drift.\n`,
);
