import { describe, expect, it } from 'vitest';

import { donePage, joinedPage } from '../../../apps/api/src/ui/password-recovery.page.js';
import { SIGNED_IN_PATH, signedInPage } from '../../../apps/api/src/ui/signed-in.page.js';
import { productHomeFor } from '../../../apps/api/src/account/account-invitations.js';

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

describe('after setting a password, straight on to the app it was for (owner, 23 Dec 2026)', () => {
  const clients = [
    {
      clientId: 'docs-munaxa-group',
      organisation: 'munaxa-group',
      redirectUris: ['https://docs.example.test/auth/federation/callback'],
    },
    {
      clientId: 'docs-cloud',
      organisation: '*',
      redirectUris: ['https://docs.example.test/auth/federation/callback'],
    },
    {
      clientId: 'work-cloud',
      organisation: '*',
      redirectUris: ['https://work.example.test/oidc/not-used'],
    },
    {
      clientId: 'school-plain',
      organisation: 'school-a',
      redirectUris: ['http://school.example.test/cb'],
    },
  ];

  it('finds the product address from the configured clients only', () => {
    expect(productHomeFor(clients, 'docs', 'test-customer')).toBe(
      'https://docs.example.test/login/company',
    );
    expect(productHomeFor(clients, 'work', 'test-customer')).toBe('https://work.example.test/');
    // Not https: no address.
    expect(productHomeFor(clients, 'school', 'school-a')).toBeUndefined();
    expect(productHomeFor(clients, undefined, 'x')).toBeUndefined();
  });

  it('the password-set page opens the app, escaped, with no Munaxa sign-in in between', () => {
    const html = donePage('en', {
      organisation: 'test-customer',
      product: 'docs',
      home: 'https://docs.example.test/login/company',
    });
    expect(html).toContain('href="https://docs.example.test/login/company"');
    expect(html).toContain('Open Munaxa Docs');
    expect(html).not.toContain('/api/auth/login');
    expect(donePage('ar', { product: 'work', home: 'https://work.example.test/' })).toContain(
      'فتح Munaxa Work',
    );
  });

  it('the joined page opens the app too', () => {
    const html = joinedPage({
      language: 'en',
      organisation: 'test-customer',
      organisationName: 'Test Customer',
      product: 'work',
      home: 'https://work.example.test/',
    });
    expect(html).toContain('href="https://work.example.test/"');
    expect(html).toContain('Open Munaxa Work');
  });

  it('without an address keeps the Munaxa sign-in', () => {
    expect(donePage('en', { organisation: 'test-customer', product: 'docs' })).toContain(
      '/api/auth/login',
    );
  });
});
