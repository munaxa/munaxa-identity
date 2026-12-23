import { describe, expect, it } from 'vitest';

import { rememberedOrganisation } from '../../../apps/api/src/auth/cookies.js';
import { PAGE_CSP, REVEAL_SCRIPT } from '../../../apps/api/src/ui/layout.js';
import { signInPage, signInProductOf } from '../../../apps/api/src/ui/sign-in.page.js';

/**
 * The sign-in page as a product sends people to it (Work walkthrough M-7): titled for Munaxa Work
 * when Work sent them, and no organisation box (owner, 1 Dec 2026). The title is one of a fixed list
 * and trusted for nothing.
 */

const base = { language: 'en', returnTo: '/', organisationRequired: true } as const;

describe('the product a sign-in is for', () => {
  it('titles the page for Munaxa Work, in both languages, and carries it', () => {
    const en = signInPage({ ...base, product: 'work' });
    expect(en).toContain('<title>Sign in to Munaxa Work</title>');
    expect(en).toContain('<h1>Welcome back</h1>');
    expect(en).toContain('Your people, pay and time in one place.');
    expect(en).toContain('<input type="hidden" name="product" value="work">');
    expect(en).toContain('&amp;product=work');
    expect(signInPage({ ...base, language: 'ar', product: 'work' })).toContain(
      'تسجيل الدخول إلى Munaxa Work',
    );
    expect(signInPage(base)).toContain('<title>Sign in to Munaxa</title>');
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
    expect(school).toContain('<title>Sign in to Munaxa School</title>');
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
    const page = signInPage({ ...base, returnTo });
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

describe('no organisation box (owner, 1 Dec 2026)', () => {
  it('never shows one: the address finds the account, several organisations are picked after', () => {
    for (const options of [
      base,
      { ...base, product: 'work' as const },
      { ...base, language: 'ar' as const, product: 'docs' as const },
      { ...base, organisationRequired: false },
    ]) {
      const page = signInPage(options);
      expect(page).not.toContain('name="organisation"');
      expect(page).not.toContain('id="organisation"');
      expect(page).not.toMatch(/Organisation \(optional\)|المؤسسة/);
    }
  });

  it('carries the organisation a product named, hidden and fixed', () => {
    const page = signInPage({ ...base, organisation: 'school-a' });
    expect(page).toContain('<input type="hidden" name="organisation" value="school-a">');
    expect(page).toContain('<input type="hidden" name="organisation_fixed" value="1">');
    expect(page).not.toContain('id="organisation"');
  });

  it('carries it where Identity has a default organisation too (Testing, 23 Dec 2026)', () => {
    const page = signInPage({
      ...base,
      organisationRequired: false,
      organisation: 'test-customer',
    });
    expect(page).toContain('<input type="hidden" name="organisation" value="test-customer">');
    expect(page).toContain('<input type="hidden" name="organisation_fixed" value="1">');
    expect(page).not.toContain('id="organisation"');
  });

  it('reads a remembered organisation cookie only when it has the shape of a key', () => {
    expect(rememberedOrganisation('nour-logistics')).toBe('nour-logistics');
    for (const value of ['"><script>', '', ' nour', 'a'.repeat(200), undefined, 7]) {
      expect(rememberedOrganisation(value)).toBeUndefined();
    }
  });
});

describe('the Daylight split frame (owner, 14 Dec 2026)', () => {
  it('puts the brand, a line about the product and the faint mark on the brand side', () => {
    const page = signInPage({ ...base, product: 'school', language: 'ar' });
    expect(page).toContain('<aside class="side">');
    expect(page).toContain('<span class="mark" aria-hidden="true"></span>');
    expect(page).toContain('يومك المدرسي، من الجرس الأول حتى الأخير.');
    expect(page).toContain('<h1>أهلًا بعودتك</h1>');
  });

  it('keeps the faint mark on the right in Arabic too', () => {
    // A physical side, not inline-end, which would move it left in Arabic (owner, 14 Dec 2026).
    expect(signInPage({ ...base, language: 'ar' })).toMatch(
      /\.side \.mark \{ position: absolute; right: /,
    );
  });
});

describe('the eye button beside the password (owner, 23 Dec 2026)', () => {
  it('shows what was typed, in both languages, and is hidden until its script runs', () => {
    const en = signInPage(base);
    expect(en).toContain('<div class="pw"><input id="password" name="password"');
    expect(en).toContain('type="password"><button type="button" class="reveal" hidden');
    expect(en).toContain('aria-label="Show password" data-hide="Hide password"');
    expect(en).toContain(`<script>${REVEAL_SCRIPT}</script>`);
    const ar = signInPage({ ...base, language: 'ar' });
    expect(ar).toContain('aria-label="إظهار كلمة المرور"');
  });

  it("is the one script every page policy allows, beside a page's own", () => {
    expect(PAGE_CSP.match(/script-src/g)).toHaveLength(1);
    expect(PAGE_CSP).toMatch(/; script-src 'sha256-[A-Za-z0-9+/]+=*'$/);
    expect(PAGE_CSP).not.toContain('unsafe-inline');
  });
});
