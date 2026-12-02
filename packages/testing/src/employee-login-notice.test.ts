import { describe, expect, it } from 'vitest';

import { employeeLoginNoticeEmail } from '../../../apps/api/src/delivery/messages.js';
import { loginLabel } from '../../../apps/api/src/organisation/administrator-notice.js';

/**
 * ADR-0016, owner decisions of 2 Dec 2026: the email an organisation's administrators get when an
 * HR officer gives a login or a setup code. Who, to whom, for which job; never a code or a link.
 */

const when = new Date('2026-12-02T12:00:00Z');

describe('the notice of a login or setup code given by HR', () => {
  it('names who gave a login, to which address, and for which job, in English', () => {
    const mail = employeeLoginNoticeEmail({
      locale: 'en',
      when,
      action: 'login',
      by: loginLabel('hr@example.test', 'Huda HR'),
      login: loginLabel('omar@example.test', 'Omar Nour'),
      job: 'E-0042',
    });
    expect(mail.subject).toBe('A new Munaxa login was given');
    expect(mail.text).toContain('2026-12-02 12:00:00 UTC');
    expect(mail.text).toContain('Huda HR <hr@example.test>');
    expect(mail.text).toContain('Omar Nour <omar@example.test>');
    expect(mail.text).toContain('employment number E-0042');
    expect(mail.html).not.toContain('<a ');
  });

  it('names a setup code without the code, and escapes what it was given', () => {
    const mail = employeeLoginNoticeEmail({
      locale: 'en',
      when,
      action: 'setup-code',
      by: 'hr@example.test',
      login: loginLabel('EMP-7', '<b>Omar</b>'),
    });
    expect(mail.subject).toBe('A setup code was given for a Munaxa login');
    expect(mail.text).toContain('setup code for the login <b>Omar</b> <EMP-7>');
    expect(mail.html).not.toContain('<b>Omar</b>');
    expect(mail.text).not.toContain('employment number');
  });

  it('is written in Arabic, right to left, with "Munaxa" in Latin letters', () => {
    for (const action of ['login', 'setup-code'] as const) {
      const mail = employeeLoginNoticeEmail({
        locale: 'ar',
        when,
        action,
        by: 'hr@example.test',
        login: 'EMP-7',
        job: 'E-0042',
      });
      expect(mail.html).toContain('<html lang="ar" dir="rtl">');
      expect(mail.subject).toContain('Munaxa');
      expect(mail.text).toContain('E-0042');
    }
  });

  it('labels a login by its name when it has one', () => {
    expect(loginLabel('EMP-7', null)).toBe('EMP-7');
    expect(loginLabel('EMP-7', '')).toBe('EMP-7');
    expect(loginLabel('a@example.test', 'A')).toBe('A <a@example.test>');
  });
});
