import { describe, expect, it } from 'vitest';

import { mfaPage } from '../../../apps/api/src/ui/mfa.page.js';

/**
 * Owner, 1 Dec 2026: signing in to Work, the two-step page was in Identity's own colours. Work signs
 * in with Identity's session, so its `returnTo` is a Work page, not an OIDC request the product
 * could be read from; the product has to be carried on the page itself.
 */
describe('the two-step page keeps the product it was sent from', () => {
  const base = { language: 'en', returnTo: '/dashboard', state: { kind: 'verify' } } as const;

  it('is drawn in Work colours when Work sent the person', () => {
    const page = mfaPage({ ...base, product: 'work' });
    expect(page).toContain('<html lang="en" dir="ltr" data-product="work">');
    expect(page).toContain('<input type="hidden" name="product" value="work">');
    expect(page).not.toContain('&amp;product=work&amp;returnTo'); // no sign-in link while asking
  });

  it('keeps it on the way back to sign-in after a locked attempt', () => {
    const page = mfaPage({ ...base, product: 'work', error: 'locked' });
    expect(page).toContain('/api/auth/login?lang=en&amp;product=work&amp;returnTo=%2Fdashboard');
  });

  it('keeps it through enrolment', () => {
    const page = mfaPage({ ...base, product: 'docs', state: { kind: 'enroll-start' } });
    expect(page).toContain('data-product="docs"');
    expect(page).toContain('<input type="hidden" name="product" value="docs">');
  });

  it('still reads the product from an OIDC request when none is named', () => {
    const returnTo = '/api/auth/oidc/authorize?client_id=school-nonprod&response_type=code';
    expect(mfaPage({ ...base, returnTo })).toContain('data-product="school"');
  });

  it('names no product when nothing sent one', () => {
    const page = mfaPage(base);
    expect(page).not.toMatch(/<html[^>]*data-product/);
    expect(page).not.toContain('name="product"');
  });
});
