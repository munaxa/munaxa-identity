import { describe, expect, it } from 'vitest';

import { rememberedOrganisation } from '../../../apps/api/src/auth/cookies.js';
import { signInPage, signInProductOf } from '../../../apps/api/src/ui/sign-in.page.js';

/**
 * The sign-in page as a product sends people to it (Work walkthrough M-7): titled for Munaxa Work
 * when Work sent them, and the organisation this browser last signed in to filled in, visible and
 * editable. Neither is trusted for anything: the title is one of a fixed list, and the organisation
 * is only a value in a form field the sign-in checks like any typed one.
 */

const base = { language: 'en', returnTo: '/', organisationRequired: true } as const;

describe('the product a sign-in is for', () => {
  it('titles the page for Munaxa Work, in both languages, and carries it', () => {
    const en = signInPage({ ...base, product: 'work' });
    expect(en).toContain('<h1>Sign in to Munaxa Work</h1>');
    expect(en).toContain('<input type="hidden" name="product" value="work">');
    expect(en).toContain('&amp;product=work');
    expect(signInPage({ ...base, language: 'ar', product: 'work' })).toContain(
      'تسجيل الدخول إلى Munaxa Work',
    );
    expect(signInPage(base)).toContain('<h1>Sign in to Munaxa</h1>');
  });

  it('knows only its fixed products', () => {
    expect(signInProductOf('work')).toBe('work');
    expect(signInProductOf('school')).toBe('school');
    expect(signInProductOf('docs')).toBe('docs');
    for (const value of ['Work', 'control', '<script>', undefined, ['work']]) {
      expect(signInProductOf(value)).toBeUndefined();
    }
  });

  it("is drawn in the product's colours and lockup, and the company's otherwise", () => {
    const school = signInPage({ ...base, product: 'school' });
    expect(school).toContain('<html lang="en" dir="ltr" data-product="school">');
    expect(school).toContain('<h1>Sign in to Munaxa School</h1>');
    expect(school).toContain('<div class="lockup" role="img" aria-label="Munaxa School">');
    expect(school).not.toContain('<div class="brand"');
    const group = signInPage(base);
    expect(group).toContain('<html lang="en" dir="ltr">');
    expect(group).toContain('<div class="brand" role="img" aria-label="Munaxa">');
  });

  it('takes the product from the OIDC request it returns to, by the client id', () => {
    const request = (client: string): string =>
      `/api/auth/oidc/authorize?response_type=code&client_id=${client}&state=s`;
    expect(signInPage({ ...base, returnTo: request('school-nonprod') })).toContain(
      '<html lang="en" dir="ltr" data-product="school">',
    );
    expect(signInPage({ ...base, returnTo: request('docs-munaxa-group') })).toContain(
      '<html lang="en" dir="ltr" data-product="docs">',
    );
    for (const returnTo of [
      request('control-x'),
      request('schoolx'),
      '/school?client_id=school-a',
    ]) {
      expect(signInPage({ ...base, returnTo })).not.toMatch(/<html[^>]*data-product/);
    }
  });

  it('asks for no organisation when a product sent the person without one', () => {
    const returnTo = '/api/auth/oidc/authorize?client_id=school-nonprod&state=s';
    const page = signInPage({ ...base, returnTo, rememberedOrganisation: 'nour-logistics' });
    expect(page).not.toContain('name="organisation"');
    // A product that named one still carries it, hidden.
    expect(signInPage({ ...base, returnTo, organisation: 'school-a' })).toContain(
      '<input type="hidden" name="organisation" value="school-a">',
    );
  });

  it('writes Munaxa in Latin letters in Arabic too (owner rule, 1 Dec 2026)', () => {
    for (const product of [undefined, 'work', 'school', 'docs'] as const) {
      const page = signInPage({ ...base, language: 'ar', product });
      expect(page).toContain('Munaxa');
      expect(page).not.toMatch(/مُناخة|مناخة|منكسا|مناكسا/);
    }
  });
});

describe('the remembered organisation', () => {
  it('fills in a visible, editable field', () => {
    const page = signInPage({ ...base, rememberedOrganisation: 'nour-logistics' });
    expect(page).toMatch(
      /<input id="organisation" name="organisation"[^>]* value="nour-logistics">/,
    );
    expect(page).not.toContain('type="hidden" name="organisation"');
  });

  it('gives way to the organisation a product named, which stays hidden', () => {
    const page = signInPage({
      ...base,
      organisation: 'school-a',
      rememberedOrganisation: 'nour-logistics',
    });
    expect(page).toContain('<input type="hidden" name="organisation" value="school-a">');
    expect(page).toContain('<input type="hidden" name="organisation_fixed" value="1">');
    expect(page).not.toContain('nour-logistics');
  });

  it('marks only a product-named organisation as fixed, never a typed one', () => {
    const page = signInPage({ ...base, rememberedOrganisation: 'nour-logistics' });
    expect(page).not.toContain('organisation_fixed');
  });

  it('is read only when it has the shape of a key', () => {
    expect(rememberedOrganisation('nour-logistics')).toBe('nour-logistics');
    for (const value of ['"><script>', '', ' nour', 'a'.repeat(200), undefined, 7]) {
      expect(rememberedOrganisation(value)).toBeUndefined();
    }
  });
});
