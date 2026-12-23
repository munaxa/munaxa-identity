import { describe, expect, it } from 'vitest';

import { CODE_PAGE_CSP, CODE_SCRIPT } from '../../../apps/api/src/ui/code-field.js';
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

/** Owner, 1 Dec 2026: the Munaxa symbol in a shield, and the code as six digit boxes. */
describe('the two-step page design', () => {
  const base = { language: 'en', returnTo: '/x', state: { kind: 'verify' } } as const;

  it('shows the shield emblem on the code and setup pages only', () => {
    expect(mfaPage(base)).toContain('<div class="shield" aria-hidden="true">');
    expect(mfaPage({ ...base, state: { kind: 'enroll-start' } })).toContain('class="shield"');
    const codes = mfaPage({ ...base, state: { kind: 'recovery-codes', codes: ['a'], next: '/x' } });
    expect(codes).not.toContain('class="shield"');
  });

  it('asks for exactly six digits in one labelled, autofillable field', () => {
    const page = mfaPage(base);
    expect(page).toContain('<label for="code">');
    expect(page).toMatch(
      /<input id="code" name="code" dir="ltr" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="\[0-9\]\{6\}"/,
    );
    expect(
      page.match(
        /<div class="cells" aria-hidden="true">(<span><\/span>){3}<i class="dash"><\/i>(<span><\/span>){3}<\/div>/,
      ),
    ).not.toBeNull();
  });

  it('draws three boxes, a dash, three boxes, with only its own hashed script (16 Dec 2026)', () => {
    const page = mfaPage(base);
    expect(page.match(/<script/g)).toHaveLength(1);
    expect(page).toContain(`<script>${CODE_SCRIPT}</script>`);
    // Its hash and the eye button's (23 Dec 2026), in one script-src.
    expect(CODE_PAGE_CSP).toMatch(
      /; script-src 'sha256-[A-Za-z0-9+/]+=*' 'sha256-[A-Za-z0-9+/]+=*'$/,
    );
    expect(CODE_PAGE_CSP).not.toContain('unsafe-inline');
  });

  it('keeps the recovery code, one click away', () => {
    const page = mfaPage(base);
    expect(page).toContain('<details class="alt">');
    expect(page).toContain('<input id="recoveryCode" name="recoveryCode"');
  });

  it('keeps the digits left to right on Arabic pages', () => {
    expect(mfaPage({ ...base, language: 'ar' })).toContain(
      '<input id="code" name="code" dir="ltr"',
    );
  });
});
