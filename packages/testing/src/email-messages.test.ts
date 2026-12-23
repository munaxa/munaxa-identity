import { describe, expect, it } from 'vitest';

import {
  invitationEmail,
  passwordChangedEmail,
  passwordResetEmail,
  productAccessEmail,
} from '../../../apps/api/src/delivery/messages.js';

/**
 * The emails Identity sends (Work walkthrough L-4): fixed wording in Arabic and English, an HTML
 * part built from escaped values with the link as its only anchor, and a text part always.
 */

const LINK = 'https://identity.example.test/api/auth/password/reset?org=acme&token=abc&lang=en';

describe('the invitation', () => {
  it('names the inviting product, in English, left to right, with an Arabic line', () => {
    const mail = invitationEmail({ locale: 'en', link: LINK, days: 3, product: 'work' });
    expect(mail.subject).toBe('You have been invited to Munaxa Work');
    expect(mail.text).toContain('within 3 days');
    expect(mail.text).toContain(`Choose your password: ${LINK}`);
    expect(mail.text).toContain('أنشأت مؤسستك حسابًا لك في Munaxa Work');
    expect(mail.html).toContain('<html lang="en" dir="ltr">');
    expect(mail.html).toContain('lang="ar" dir="rtl"');
    expect(mail.html.match(/<a /g)).toHaveLength(1);
    expect(mail.html).toContain(`href="${LINK.replace(/&/g, '&amp;')}"`);
  });

  it('is written in Arabic, right to left, with the counted noun in its Arabic form', () => {
    expect(invitationEmail({ locale: 'ar', link: LINK, days: 1, product: 'work' }).text).toContain(
      'خلال يوم واحد',
    );
    expect(invitationEmail({ locale: 'ar', link: LINK, days: 2 }).text).toContain('خلال يومين');
    expect(invitationEmail({ locale: 'ar', link: LINK, days: 7 }).text).toContain('خلال 7 أيام');
    expect(invitationEmail({ locale: 'ar', link: LINK, days: 14 }).text).toContain('خلال 14 يومًا');
    const mail = invitationEmail({ locale: 'ar', link: LINK, days: 3, product: 'school' });
    expect(mail.subject).toBe('دعوة للانضمام إلى Munaxa School');
    expect(mail.html).toContain('<html lang="ar" dir="rtl">');
    expect(mail.text).toContain('Munaxa School');
  });

  it('escapes the link, so a value can never become markup', () => {
    const hostile = 'https://x.example.test/?a="><script>alert(1)</script>';
    const mail = invitationEmail({ locale: 'en', link: hostile, days: 3 });
    expect(mail.html).not.toContain('<script>');
    expect(mail.html).toContain('&lt;script&gt;');
    expect(mail.subject).toBe('You have been invited to Munaxa');
  });
  it('S2-1: names the inviting organisation, escaped, and falls back when the name is unusable', () => {
    const named = invitationEmail({
      locale: 'en',
      link: LINK,
      days: 3,
      product: 'work',
      organisationName: 'Nour <b>Logistics</b>',
    });
    expect(named.text).toContain('Nour <b>Logistics</b> has made a Munaxa Work account for you.');
    expect(named.html).toContain('Nour &lt;b&gt;Logistics&lt;/b&gt;');
    expect(named.html).not.toContain('<b>');
    const ar = invitationEmail({ locale: 'ar', link: LINK, days: 3, organisationName: 'نور' });
    expect(ar.text).toContain('أنشأت «نور» حسابًا لك');
    const control = invitationEmail({
      locale: 'en',
      link: LINK,
      days: 3,
      organisationName: 'evil\u0000name',
    });
    expect(control.text).toContain('Your organisation has made');
    const long = invitationEmail({
      locale: 'en',
      link: LINK,
      days: 3,
      organisationName: 'x'.repeat(121),
    });
    expect(long.text).toContain('Your organisation has made');
    // A1-5: bidi overrides, isolates and zero-width marks are removed, never rendered.
    const bidi = invitationEmail({
      locale: 'en',
      link: LINK,
      days: 3,
      organisationName: 'Nour\u202E sciti\u2066gol\u2069\u200B\u200F',
    });
    expect(bidi.text).toContain('Nour scitigol has made');
    expect(bidi.html).not.toMatch(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/u);
    const onlyFormat = invitationEmail({
      locale: 'en',
      link: LINK,
      days: 3,
      organisationName: '\u202E\u2066',
    });
    expect(onlyFormat.text).toContain('Your organisation has made');
  });
});

describe('the reset and password-changed notices', () => {
  it('give the lifetime in minutes, in both languages', () => {
    expect(passwordResetEmail({ locale: 'en', link: LINK, minutes: 30 }).text).toContain(
      'within 30 minutes',
    );
    expect(passwordResetEmail({ locale: 'en', link: LINK, minutes: 1 }).text).toContain(
      'within 1 minute ',
    );
    const ar = passwordResetEmail({ locale: 'ar', link: LINK, minutes: 30 });
    expect(ar.subject).toBe('إعادة تعيين كلمة مرور Munaxa');
    expect(ar.text).toContain('خلال 30 دقيقة');
  });

  it('say when, in UTC, and link to a new reset', () => {
    const when = new Date('2026-11-30T08:15:42.123Z');
    const en = passwordChangedEmail({ locale: 'en', when, forgotUrl: LINK });
    expect(en.text).toContain('2026-11-30 08:15:42 UTC');
    expect(en.text).toContain(`This was not me: get a new link: ${LINK}`);
    const ar = passwordChangedEmail({ locale: 'ar', when, forgotUrl: LINK });
    expect(ar.subject).toBe('تم تغيير كلمة مرور Munaxa');
    expect(ar.html).toContain('dir="rtl"');
    expect(en.text).not.toContain('passkeys');
  });

  it('says when an emailed reset removed the passkeys too (owner, 14 Dec 2026)', () => {
    const when = new Date('2026-12-14T10:00:00Z');
    const en = passwordChangedEmail({ locale: 'en', when, forgotUrl: LINK, passkeysRemoved: 2 });
    expect(en.text).toContain('All your passkeys were removed too.');
    const ar = passwordChangedEmail({ locale: 'ar', when, forgotUrl: LINK, passkeysRemoved: 1 });
    expect(ar.text).toContain('أُزيلت أيضًا جميع مفاتيح المرور');
  });
});

describe('the notice that a product was added', () => {
  const HOME = 'https://work.example.test/';

  it('names the product and the organisation, links only to the product, and carries no token', () => {
    const mail = productAccessEmail({
      locale: 'en',
      link: HOME,
      product: 'work',
      organisationName: 'Test <Customer>',
    });
    expect(mail.subject).toBe('You now have Munaxa Work');
    expect(mail.text).toContain('Test <Customer> has added Munaxa Work to your Munaxa account.');
    expect(mail.text).toContain(`Open Munaxa Work: ${HOME}`);
    expect(mail.text).toContain('If you have not chosen your password yet');
    expect(mail.text).not.toMatch(/token=/);
    expect(mail.html).toContain('Test &lt;Customer&gt;');
    expect(mail.html.match(/<a /g)).toHaveLength(1);
    expect(mail.html).toContain(`href="${HOME}"`);
  });

  it('is written in Arabic, right to left, keeping Munaxa in Latin letters', () => {
    const mail = productAccessEmail({ locale: 'ar', link: HOME, product: 'docs' });
    expect(mail.subject).toBe('أصبح لديك Munaxa Docs');
    expect(mail.html).toContain('<html lang="ar" dir="rtl">');
    expect(mail.text).toContain('أضافت مؤسستك Munaxa Docs إلى حسابك في Munaxa.');
    expect(mail.text).toContain('Your organisation has added Munaxa Docs');
  });
});
