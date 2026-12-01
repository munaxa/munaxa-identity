import { describe, expect, it } from 'vitest';

import { donePage, joinedPage } from '../../../apps/api/src/ui/password-recovery.page.js';
import { SIGNED_IN_PATH, signedInPage } from '../../../apps/api/src/ui/signed-in.page.js';

/**
 * Testing B-1: after setting a password or joining an organisation, the "Sign in" link led to a
 * sign-in that no product asked for, which landed on Identity's `/` ("Cannot GET /"). It now carries
 * a return target Identity serves itself.
 */
describe('sign-in with no product waiting (Testing B-1)', () => {
  const target = `returnTo=${encodeURIComponent(SIGNED_IN_PATH)}`;

  it('the password-set page sends the sign-in to the signed-in page, keeping the organisation', () => {
    const html = donePage('en', { organisation: 'munaxa-test-school' });
    expect(html).toContain(
      `/api/auth/login?lang=en&amp;${target}&amp;organisation=munaxa-test-school`,
    );
  });

  it('the joined page sends the sign-in to the signed-in page, keeping the organisation', () => {
    const html = joinedPage({
      language: 'en',
      organisation: 'munaxa-test-school',
      organisationName: 'Munaxa Test School',
    });
    expect(html).toContain(
      `/api/auth/login?lang=en&amp;${target}&amp;organisation=munaxa-test-school`,
    );
  });

  it('the signed-in page is a page of its own, in both languages, on this origin only', () => {
    expect(SIGNED_IN_PATH.startsWith('/api/auth/')).toBe(true);
    const en = signedInPage('en');
    expect(en).toContain('You are signed in');
    expect(en).not.toContain('<script');
    expect(signedInPage('ar')).toContain('dir="rtl"');
  });

  it('says "signed in" only to a live session, and offers sign-in otherwise (review L-4)', () => {
    const out = signedInPage('en', false);
    expect(out).toContain('You are not signed in');
    expect(out).not.toContain('You are signed in');
    expect(out).toContain(`/api/auth/login?lang=en&amp;${target}`);
    expect(signedInPage('ar', false)).not.toMatch(/منكسا|مُناخة/);
  });
});
