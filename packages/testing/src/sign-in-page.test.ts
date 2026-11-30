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
      'تسجيل الدخول إلى مُناخة للعمل',
    );
    expect(signInPage(base)).toContain('<h1>Sign in to Munaxa</h1>');
  });

  it('knows only its fixed products', () => {
    expect(signInProductOf('work')).toBe('work');
    for (const value of ['Work', 'docs', '<script>', undefined, ['work']]) {
      expect(signInProductOf(value)).toBeUndefined();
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
