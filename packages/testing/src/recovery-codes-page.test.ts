import { describe, expect, it } from 'vitest';

import { CODE_SCRIPT } from '../../../apps/api/src/ui/code-field.js';
import { twoStepResetEmail } from '../../../apps/api/src/delivery/messages.js';
import { REVEAL_SCRIPT } from '../../../apps/api/src/ui/layout.js';
import { recoveryCodesPage } from '../../../apps/api/src/ui/recovery-codes.page.js';
import { signedInPage } from '../../../apps/api/src/ui/signed-in.page.js';

/**
 * Lost two-step devices (owner request, 1 Dec 2026): the "Recovery codes" page and the email a
 * person gets when their administrator resets their two-step sign-in.
 */

const enrolled = (remaining: number, hasPassword = true, recent = false, required = false) =>
  ({ kind: 'enrolled', remaining, hasPassword, recent, required }) as const;

describe('the "Recovery codes" page', () => {
  it('counts the codes left and asks for the password and a code, in the product colours', () => {
    const html = recoveryCodesPage({
      language: 'en',
      returnTo: '/',
      product: 'work',
      state: enrolled(3),
    });
    expect(html).toContain('data-product="work"');
    expect(html).toContain('You have 3 of 10 recovery codes left.');
    expect(html).toContain('action="/api/auth/mfa/recovery-codes/new"');
    expect(html).toContain('name="password"');
    expect(html).toContain('autocomplete="one-time-code"');
    expect(html).toContain('name="recoveryCode"');
    expect(html).toContain('<input type="hidden" name="product" value="work">');
    // The only scripts are the code boxes' own (owner, 16 Dec 2026) and the password box's eye
    // button (23 Dec 2026), each allowed by its hash.
    expect(html.match(/<script/g)).toHaveLength(2);
    expect(html).toContain(`<script>${CODE_SCRIPT}</script>`);
    expect(html).toContain(`<script>${REVEAL_SCRIPT}</script>`);
    expect(html).toContain('class="reveal" hidden');
  });

  it('warns when none are left', () => {
    expect(recoveryCodesPage({ language: 'en', returnTo: '/', state: enrolled(0) })).toContain(
      'You have no recovery codes left.',
    );
  });

  it('is in Arabic, right to left, with "Munaxa" in Latin letters', () => {
    const html = recoveryCodesPage({ language: 'ar', returnTo: '/', state: enrolled(2) });
    expect(html).toContain('dir="rtl"');
    expect(html).toContain('رموز الاسترداد');
    expect(html).toContain('بقي لديك رمزا استرداد من 10.');
    expect(html).not.toMatch(/منكسا|مُناخة|موناكسا/);
  });

  it('asks a company sign-in account to sign in again, and offers the button only when it just did', () => {
    const stale = recoveryCodesPage({
      language: 'en',
      returnTo: '/',
      product: 'docs',
      state: enrolled(5, false, false),
    });
    expect(stale).toContain('Sign in again');
    expect(stale).not.toContain('recovery-codes/new');
    expect(stale).toContain(
      '/api/auth/login?lang=en&amp;product=docs&amp;returnTo=%2Fapi%2Fauth%2Fmfa%2Frecovery-codes',
    );
    const fresh = recoveryCodesPage({
      language: 'en',
      returnTo: '/',
      state: enrolled(5, false, true),
    });
    expect(fresh).toContain('action="/api/auth/mfa/recovery-codes/new"');
    expect(fresh).not.toContain('name="password"');
  });

  it('offers to turn two-step on when it is off, with the password; or says it is not available', () => {
    const off = recoveryCodesPage({
      language: 'en',
      returnTo: '/',
      state: { kind: 'not-enrolled', hasPassword: true, recent: false },
    });
    expect(off).toContain('Two-step sign-in is off.');
    expect(off).toContain('action="/api/auth/mfa/recovery-codes/turn-on"');
    expect(off).toContain('name="password"');
    expect(off).toContain('Turn on two-step sign-in');
    const justOff = recoveryCodesPage({
      language: 'en',
      returnTo: '/',
      state: { kind: 'not-enrolled', hasPassword: true, recent: false, turnedOff: true },
    });
    expect(justOff).toContain('Two-step sign-in is now off.');
    const company = recoveryCodesPage({
      language: 'en',
      returnTo: '/',
      state: { kind: 'not-enrolled', hasPassword: false, recent: false },
    });
    expect(company).toContain('Sign in again');
    expect(company).not.toContain('turn-on');
    expect(
      recoveryCodesPage({ language: 'en', returnTo: '/', state: { kind: 'unavailable' } }),
    ).toContain('temporarily unavailable');
  });

  it('offers to turn two-step off with the password and a code, unless the organisation requires it', () => {
    const optional = recoveryCodesPage({ language: 'en', returnTo: '/', state: enrolled(5) });
    expect(optional).toContain('Two-step sign-in is on');
    expect(optional).toContain('action="/api/auth/mfa/recovery-codes/turn-off"');
    expect(optional).toContain('Turn off two-step sign-in');
    const required = recoveryCodesPage({
      language: 'en',
      returnTo: '/',
      state: enrolled(5, true, false, true),
    });
    expect(required).not.toContain('turn-off');
    expect(required).toContain('Your organisation requires two-step sign-in');
    const arabic = recoveryCodesPage({ language: 'ar', returnTo: '/', state: enrolled(5) });
    expect(arabic).toContain('إيقاف التحقق بخطوتين');
    expect(arabic).not.toMatch(/منكسا|مُناخة|موناكسا/);
  });

  it('shows a refusal, and escapes the destination', () => {
    const html = recoveryCodesPage({
      language: 'en',
      returnTo: '/x"><b>',
      state: enrolled(4),
      error: 'invalid',
    });
    expect(html).toContain('That password or code was not accepted.');
    expect(html).not.toContain('"><b>');
  });

  it('is linked from the signed-in page', () => {
    expect(signedInPage('en')).toContain('/api/auth/mfa/recovery-codes?lang=en');
    expect(signedInPage('ar')).toContain('/api/auth/mfa/recovery-codes?lang=ar');
  });
});

describe('the two-step reset email', () => {
  const forgotUrl = 'https://identity.example.test/api/auth/password/forgot?lang=en';

  it('says what happened and when, and how to take the account back, in English', () => {
    const mail = twoStepResetEmail({
      locale: 'en',
      when: new Date('2026-12-01T12:00:00Z'),
      forgotUrl,
    });
    expect(mail.subject).toBe('Two-step sign-in was reset on your Munaxa account');
    expect(mail.text).toContain('2026-12-01 12:00:00 UTC');
    expect(mail.text).toContain(forgotUrl);
    expect(mail.html.match(/<a /g)).toHaveLength(1);
  });

  it('tells the person when one administrator asked, before anything changed', () => {
    const mail = twoStepResetEmail({
      locale: 'en',
      when: new Date(),
      forgotUrl,
      stage: 'requested',
    });
    expect(mail.subject).toBe('Reset of two-step sign-in requested on your Munaxa account');
    expect(mail.text).toContain('second administrator');
    expect(mail.text).toContain(forgotUrl);
    const ar = twoStepResetEmail({ locale: 'ar', when: new Date(), forgotUrl, stage: 'requested' });
    expect(ar.subject).toContain('Munaxa');
  });

  it('is written in Arabic, right to left, with "Munaxa" in Latin letters', () => {
    const mail = twoStepResetEmail({ locale: 'ar', when: new Date(), forgotUrl });
    expect(mail.html).toContain('<html lang="ar" dir="rtl">');
    expect(mail.subject).toContain('Munaxa');
    expect(mail.text).not.toMatch(/منكسا|مُناخة|موناكسا/);
  });
});
