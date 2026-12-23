/**
 * The emails Identity sends, in Arabic and English, as plain text and HTML (Work walkthrough L-4).
 *
 * Every message is fixed wording: nothing an inviting person or product typed reaches it, so an
 * invitation cannot be turned into a phishing letter with Munaxa's name on it. The only values are
 * the link (built from configuration, never from a request), a lifetime and a timestamp. The HTML
 * is built from escaped parts only, with the link as the single anchor, and the text version is
 * always present for clients that show no HTML.
 *
 * The language is the account's own (`identity_account.locale`), else the language the request was
 * made in (the forgot-password page's), else English. An Arabic message is `dir="rtl"`, and each
 * message ends with one line in the other language so a person who cannot read the first knows
 * what it is.
 */

export type EmailLocale = 'en' | 'ar';

/** The product an invitation is for; it changes only the name the message uses. */
export type InvitingProduct = 'work' | 'school' | 'docs';

export interface RenderedEmail {
  readonly subject: string;
  readonly text: string;
  readonly html: string;
}

const PRODUCT_NAMES: Readonly<Record<InvitingProduct | 'munaxa', Record<EmailLocale, string>>> = {
  munaxa: { en: 'Munaxa', ar: 'Munaxa' },
  work: { en: 'Munaxa Work', ar: 'Munaxa Work' },
  school: { en: 'Munaxa School', ar: 'Munaxa School' },
  docs: { en: 'Munaxa Docs', ar: 'Munaxa Docs' },
};

export const productName = (product: InvitingProduct | undefined, locale: EmailLocale): string =>
  PRODUCT_NAMES[product ?? 'munaxa'][locale];

const escape = (value: string): string =>
  value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

const plural = (count: number, one: string, many: string): string => (count === 1 ? one : many);

/** Arabic counted nouns: 1, 2, 3-10, 11+ take different forms. */
const arabicCount = (
  count: number,
  forms: { one: string; two: string; few: string; many: string },
): string => {
  if (count === 1) return forms.one;
  if (count === 2) return forms.two;
  if (count >= 3 && count <= 10) return `${String(count)} ${forms.few}`;
  return `${String(count)} ${forms.many}`;
};

const minutesIn = (locale: EmailLocale, minutes: number): string =>
  locale === 'en'
    ? `${String(minutes)} ${plural(minutes, 'minute', 'minutes')}`
    : arabicCount(minutes, { one: 'دقيقة', two: 'دقيقتين', few: 'دقائق', many: 'دقيقة' });

const daysIn = (locale: EmailLocale, days: number): string =>
  locale === 'en'
    ? `${String(days)} ${plural(days, 'day', 'days')}`
    : arabicCount(days, { one: 'يوم واحد', two: 'يومين', few: 'أيام', many: 'يومًا' });

interface Parts {
  readonly locale: EmailLocale;
  readonly subject: string;
  readonly paragraphs: readonly string[];
  readonly link?: { readonly href: string; readonly label: string };
  readonly after?: readonly string[];
  /** One line in the other language. */
  readonly other: string;
}

const render = (parts: Parts): RenderedEmail => {
  const text = [
    ...parts.paragraphs,
    ...(parts.link === undefined ? [] : [`${parts.link.label}: ${parts.link.href}`]),
    ...(parts.after ?? []),
    '',
    parts.other,
  ].join('\n\n');
  const dir = parts.locale === 'ar' ? 'rtl' : 'ltr';
  const otherDir = parts.locale === 'ar' ? 'ltr' : 'rtl';
  const otherLang = parts.locale === 'ar' ? 'en' : 'ar';
  const paragraph = (value: string): string =>
    `<p style="margin:0 0 16px;line-height:1.6">${escape(value)}</p>`;
  const button =
    parts.link === undefined
      ? ''
      : `<p style="margin:24px 0"><a href="${escape(parts.link.href)}" style="background:#0f4c5c;color:#ffffff;padding:12px 20px;border-radius:6px;text-decoration:none;display:inline-block">${escape(parts.link.label)}</a></p>` +
        `<p style="margin:0 0 16px;font-size:13px;color:#555;word-break:break-all">${escape(parts.link.href)}</p>`;
  const html =
    `<!doctype html><html lang="${parts.locale}" dir="${dir}"><head><meta charset="utf-8">` +
    `<meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(parts.subject)}</title></head>` +
    `<body style="margin:0;padding:24px;background:#f5f5f2;font-family:Arial,'Segoe UI',Tahoma,sans-serif;color:#1d1d1b">` +
    `<div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:8px;padding:24px">` +
    parts.paragraphs.map(paragraph).join('') +
    button +
    (parts.after ?? []).map(paragraph).join('') +
    `<p lang="${otherLang}" dir="${otherDir}" style="margin:24px 0 0;font-size:13px;color:#555">${escape(parts.other)}</p>` +
    `</div></body></html>`;
  return { subject: parts.subject, text, html };
};

export const passwordResetEmail = (input: {
  readonly locale: EmailLocale;
  readonly link: string;
  readonly minutes: number;
}): RenderedEmail => {
  const name = productName(undefined, input.locale);
  return input.locale === 'ar'
    ? render({
        locale: 'ar',
        subject: `إعادة تعيين كلمة مرور ${name}`,
        paragraphs: [
          `استخدم هذا الرابط خلال ${minutesIn('ar', input.minutes)} لاختيار كلمة مرور جديدة.`,
        ],
        link: { href: input.link, label: 'اختيار كلمة مرور جديدة' },
        after: ['إذا لم تطلب ذلك، يمكنك تجاهل هذه الرسالة، فكلمة مرورك لم تتغيّر.'],
        other:
          'This message lets you choose a new Munaxa password. If you did not ask for it, ignore it.',
      })
    : render({
        locale: 'en',
        subject: `Reset your ${name} password`,
        paragraphs: [
          `Use this link within ${minutesIn('en', input.minutes)} to choose a new password.`,
        ],
        link: { href: input.link, label: 'Choose a new password' },
        after: [
          'If you did not ask for this, you can ignore this message: your password has not changed.',
        ],
        other: 'تتيح لك هذه الرسالة اختيار كلمة مرور جديدة لـ Munaxa. إذا لم تطلبها فتجاهلها.',
      });
};

/**
 * A reset code for Munaxa's own app (owner request, 1 Dec 2026): the person types it on the app's
 * screen, so there is no link to open. The code is spaced in two groups of four for reading.
 */
export const passwordResetCodeEmail = (input: {
  readonly locale: EmailLocale;
  readonly code: string;
  readonly minutes: number;
}): RenderedEmail => {
  const name = productName(undefined, input.locale);
  const shown = `${input.code.slice(0, 4)} ${input.code.slice(4)}`;
  return input.locale === 'ar'
    ? render({
        locale: 'ar',
        subject: `رمز إعادة تعيين كلمة مرور ${name}`,
        paragraphs: [
          `رمز إعادة تعيين كلمة المرور: ${shown}`,
          `اكتب هذا الرمز في التطبيق خلال ${minutesIn('ar', input.minutes)} لاختيار كلمة مرور جديدة.`,
        ],
        after: [
          'لن يطلب منك أحد من Munaxa هذا الرمز أبدًا. إذا لم تطلبه، يمكنك تجاهل هذه الرسالة، فكلمة مرورك لم تتغيّر.',
        ],
        other: `Your Munaxa password reset code is ${shown}. Type it in the app. If you did not ask for it, ignore it.`,
      })
    : render({
        locale: 'en',
        subject: `Your ${name} password reset code`,
        paragraphs: [
          `Your password reset code is ${shown}`,
          `Type this code in the app within ${minutesIn('en', input.minutes)} to choose a new password.`,
        ],
        after: [
          'Nobody from Munaxa will ever ask you for this code. If you did not ask for it, you can ignore this message: your password has not changed.',
        ],
        other: `رمز إعادة تعيين كلمة مرور Munaxa هو ${shown}. اكتبه في التطبيق. إذا لم تطلبه فتجاهله.`,
      });
};

/**
 * An organisation name fit for a sentence: printable, one line, at most 120 characters. Format
 * characters (Unicode `Cf`: bidi overrides and isolates, zero-width marks) are removed, so a name
 * cannot reorder the sentence it sits in (review 02 Addendum 1, A1-5).
 */
const organisationNameOf = (raw: string | null | undefined): string | undefined => {
  const name = (raw ?? '')
    .replace(/\p{Cf}/gu, '')
    .replace(/\s+/g, ' ')
    .trim();
  return name === '' || name.length > 120 || /[\u0000-\u001f\u007f-\u009f]/.test(name)
    ? undefined
    : name;
};

export const invitationEmail = (input: {
  readonly locale: EmailLocale;
  readonly link: string;
  readonly days: number;
  readonly product?: InvitingProduct | undefined;
  /** The inviting organisation's recorded name; escaped like every part. */
  readonly organisationName?: string | null | undefined;
}): RenderedEmail => {
  const name = productName(input.product, input.locale);
  const organisation = organisationNameOf(input.organisationName);
  const whoAr = organisation === undefined ? 'مؤسستك' : `«${organisation}»`;
  const whoEn = organisation ?? 'Your organisation';
  return input.locale === 'ar'
    ? render({
        locale: 'ar',
        subject: `دعوة للانضمام إلى ${name}`,
        paragraphs: [
          `أنشأت ${whoAr} حسابًا لك في ${name}.`,
          `استخدم هذا الرابط خلال ${daysIn('ar', input.days)} لاختيار كلمة المرور الخاصة بك، ثم سجّل الدخول بهذا البريد الإلكتروني وكلمة المرور تلك.`,
        ],
        link: { href: input.link, label: 'اختيار كلمة المرور' },
        after: [
          'لن يطلب منك أحد من Munaxa كلمة مرورك أبدًا. إذا لم تكن تتوقع هذه الرسالة، يمكنك تجاهلها.',
        ],
        other: `${whoEn} has made a ${productName(input.product, 'en')} account for you. Use the link above to choose your password.`,
      })
    : render({
        locale: 'en',
        subject: `You have been invited to ${name}`,
        paragraphs: [
          `${whoEn} has made a ${name} account for you.`,
          `Use this link within ${daysIn('en', input.days)} to choose your password, then sign in with this email address and that password.`,
        ],
        link: { href: input.link, label: 'Choose your password' },
        after: [
          'Nobody at Munaxa will ever ask you for your password. If you were not expecting this, you can ignore this message.',
        ],
        other: `أنشأت ${whoAr} حسابًا لك في ${productName(input.product, 'ar')}. استخدم الرابط أعلاه لاختيار كلمة المرور.`,
      });
};

/**
 * An invitation for an address that already has a Munaxa account (ADR-0010): join the inviting
 * organisation with it. No password is chosen; using the link is the person's yes. Fixed wording,
 * like every invitation: nothing the inviting administrator typed reaches the message.
 */
export const joinInvitationEmail = (input: {
  readonly locale: EmailLocale;
  readonly link: string;
  readonly days: number;
  readonly product?: InvitingProduct | undefined;
  readonly organisationName?: string | null | undefined;
}): RenderedEmail => {
  const name = productName(input.product, input.locale);
  const organisation = organisationNameOf(input.organisationName);
  const whoAr = organisation === undefined ? 'مؤسسة' : `«${organisation}»`;
  const whoEn = organisation ?? 'An organisation';
  return input.locale === 'ar'
    ? render({
        locale: 'ar',
        subject: `دعوة للانضمام إلى ${whoAr} في ${name}`,
        paragraphs: [
          `دعتك ${whoAr} للانضمام إليها في ${name}.`,
          `لديك حساب في Munaxa بهذا البريد الإلكتروني. استخدم هذا الرابط خلال ${daysIn('ar', input.days)} للانضمام به: تبقى كلمة مرورك والتحقق بخطوتين كما هما، وتسجّل بهما الدخول إلى كل مؤسساتك.`,
        ],
        link: { href: input.link, label: 'الانضمام' },
        after: [
          'لن يطلب منك أحد من Munaxa كلمة مرورك أبدًا. إذا لم تكن تتوقع هذه الرسالة، يمكنك تجاهلها: لن يتغيّر شيء.',
        ],
        other: `${whoEn} has invited you to join it on ${productName(input.product, 'en')}. Use the link above to join with your existing Munaxa account.`,
      })
    : render({
        locale: 'en',
        subject: `${whoEn} invited you to join it on ${name}`,
        paragraphs: [
          `${whoEn} has invited you to join it on ${name}.`,
          `You already have a Munaxa account with this email address. Use this link within ${daysIn('en', input.days)} to join with it: your password and two-step verification stay as they are, and you use them for every organisation you belong to.`,
        ],
        link: { href: input.link, label: 'Join' },
        after: [
          'Nobody at Munaxa will ever ask you for your password. If you were not expecting this, you can ignore this message: nothing changes.',
        ],
        other: `دعتك ${whoAr} للانضمام إليها في ${productName(input.product, 'ar')}. استخدم الرابط أعلاه للانضمام بحسابك الحالي في Munaxa.`,
      });
};

/**
 * A product was added for somebody who already has a Munaxa account in the organisation (owner
 * test of 23 Dec 2026): the customer's admin made by one product's setup, given a second product,
 * would otherwise hear only about the first. No password is chosen and no token travels: the link
 * is the product's own address from configuration. Fixed wording, like every message here.
 */
export const productAccessEmail = (input: {
  readonly locale: EmailLocale;
  readonly link: string;
  readonly product: InvitingProduct;
  readonly organisationName?: string | null | undefined;
}): RenderedEmail => {
  const name = productName(input.product, input.locale);
  const organisation = organisationNameOf(input.organisationName);
  const whoAr = organisation === undefined ? 'مؤسستك' : `«${organisation}»`;
  const whoEn = organisation ?? 'Your organisation';
  return input.locale === 'ar'
    ? render({
        locale: 'ar',
        subject: `أصبح لديك ${name}`,
        paragraphs: [
          `أضافت ${whoAr} ${name} إلى حسابك في Munaxa.`,
          'سجّل الدخول بهذا البريد الإلكتروني وكلمة مرورك في Munaxa: هي نفسها لكل تطبيقات Munaxa.',
        ],
        link: { href: input.link, label: `فتح ${name}` },
        after: [
          'إذا لم تختر كلمة المرور بعد، فاستخدم أولًا رسالة الدعوة التي أرسلتها لك Munaxa.',
          'لن يطلب منك أحد من Munaxa كلمة مرورك أبدًا.',
        ],
        other: `${whoEn} has added ${productName(input.product, 'en')} to your Munaxa account. Sign in with your Munaxa password.`,
      })
    : render({
        locale: 'en',
        subject: `You now have ${name}`,
        paragraphs: [
          `${whoEn} has added ${name} to your Munaxa account.`,
          'Sign in with this email address and your Munaxa password: it is the same one for every Munaxa app.',
        ],
        link: { href: input.link, label: `Open ${name}` },
        after: [
          'If you have not chosen your password yet, use the invitation email Munaxa sent you first.',
          'Nobody at Munaxa will ever ask you for your password.',
        ],
        other: `أضافت ${whoAr} ${productName(input.product, 'ar')} إلى حسابك في Munaxa. سجّل الدخول بكلمة مرورك في Munaxa.`,
      });
};

export const passwordChangedEmail = (input: {
  readonly locale: EmailLocale;
  readonly when: Date;
  readonly forgotUrl: string;
  /** Passkeys an emailed reset removed (ADR-0018, owner 14 Dec 2026); 0 or absent says nothing. */
  readonly passkeysRemoved?: number | undefined;
}): RenderedEmail => {
  const name = productName(undefined, input.locale);
  const stamp = input.when
    .toISOString()
    .replace('T', ' ')
    .replace(/\.\d+Z$/, ' UTC');
  const removed = (input.passkeysRemoved ?? 0) > 0;
  return input.locale === 'ar'
    ? render({
        locale: 'ar',
        subject: `تم تغيير كلمة مرور ${name}`,
        paragraphs: [
          `تم تغيير كلمة مرورك في ${stamp}، وسُجّل الخروج من جميع الأجهزة.`,
          ...(removed
            ? [
                'وأُزيلت أيضًا جميع مفاتيح المرور الخاصة بك. سجّل الدخول بكلمة المرور الجديدة ثم أضف مفتاحًا جديدًا.',
              ]
            : []),
        ],
        link: { href: input.forgotUrl, label: 'لم أكن أنا: طلب رابط جديد' },
        after: ['إذا لم تكن أنت من غيّرها، فاطلب رابطًا جديدًا وتواصل مع المسؤول.'],
        other: 'Your Munaxa password was changed and every device was signed out.',
      })
    : render({
        locale: 'en',
        subject: `Your ${name} password was changed`,
        paragraphs: [
          `Your password was changed on ${stamp}, and every device was signed out.`,
          ...(removed
            ? [
                'All your passkeys were removed too. Sign in with your new password, then add a new passkey.',
              ]
            : []),
        ],
        link: { href: input.forgotUrl, label: 'This was not me: get a new link' },
        after: ['If this was not you, request a new link and contact your administrator.'],
        other: 'تم تغيير كلمة مرور Munaxa الخاصة بك وسُجّل الخروج من جميع الأجهزة.',
      });
};

/**
 * A passkey was added to the person's account (ADR-0018, security review M-1): sent every time, so
 * a passkey added by somebody who learnt the password is seen at once.
 */
export const passkeyAddedEmail = (input: {
  readonly locale: EmailLocale;
  readonly when: Date;
  readonly passkey: string;
  readonly manageUrl: string;
}): RenderedEmail => {
  const name = productName(undefined, input.locale);
  const stamp = input.when
    .toISOString()
    .replace('T', ' ')
    .replace(/\.\d+Z$/, ' UTC');
  return input.locale === 'ar'
    ? render({
        locale: 'ar',
        subject: `أُضيف مفتاح مرور إلى حسابك على ${name}`,
        paragraphs: [
          `أُضيف مفتاح المرور "${input.passkey}" إلى حسابك في ${stamp}. يمكن الآن تسجيل الدخول به بالبصمة أو الوجه أو قفل الشاشة.`,
        ],
        link: { href: input.manageUrl, label: 'لم أكن أنا: راجع مفاتيح المرور' },
        after: [
          'إذا لم تضفه أنت، فأزله من صفحة مفاتيح المرور وغيّر كلمة المرور وتواصل مع المسؤول.',
        ],
        other: 'A passkey was added to your Munaxa account.',
      })
    : render({
        locale: 'en',
        subject: `A passkey was added to your ${name} account`,
        paragraphs: [
          `The passkey "${input.passkey}" was added to your account on ${stamp}. It can now sign you in with a fingerprint, face or screen lock.`,
        ],
        link: { href: input.manageUrl, label: 'This was not me: review my passkeys' },
        after: [
          'If you did not add it, remove it on your Passkeys page, change your password and contact your administrator.',
        ],
        other: 'أُضيف مفتاح مرور إلى حسابك على Munaxa.',
      });
};

/**
 * The notices to a person about their two-step sign-in being reset by their organisation's
 * administrator (lost device): `done` when it happened, `requested` when one administrator asked
 * and a second must agree (the person is an administrator themselves). Fixed wording, no name of
 * any administrator. The link is the forgot-password page, from configuration, so someone who did
 * not ask can take the account back from whoever knows the password.
 */
export const twoStepResetEmail = (input: {
  readonly locale: EmailLocale;
  readonly when: Date;
  readonly forgotUrl: string;
  readonly stage?: 'done' | 'requested';
}): RenderedEmail => {
  const name = productName(undefined, input.locale);
  const stamp = input.when
    .toISOString()
    .replace('T', ' ')
    .replace(/\.\d+Z$/, ' UTC');
  if (input.stage === 'requested') {
    return input.locale === 'ar'
      ? render({
          locale: 'ar',
          subject: `طلب إعادة ضبط التحقق بخطوتين في حسابك على ${name}`,
          paragraphs: [
            `طلب مسؤول في مؤسستك في ${stamp} إعادة ضبط التحقق بخطوتين لحسابك. لن يحدث ذلك إلا إذا وافق مسؤول ثانٍ خلال 24 ساعة.`,
          ],
          link: { href: input.forgotUrl, label: 'لم أطلب ذلك: غيّر كلمة المرور' },
          after: [
            'إذا لم تطلب ذلك، فتواصل مع مسؤولي مؤسستك فورًا وغيّر كلمة المرور. لن يطلب منك أحد في Munaxa كلمة مرورك أو رموزك.',
          ],
          other:
            'An administrator asked to reset two-step sign-in on your Munaxa account. A second administrator must agree within 24 hours.',
        })
      : render({
          locale: 'en',
          subject: `Reset of two-step sign-in requested on your ${name} account`,
          paragraphs: [
            `An administrator of your organisation asked on ${stamp} to reset two-step sign-in on your account. It happens only if a second administrator agrees within 24 hours.`,
          ],
          link: { href: input.forgotUrl, label: 'I did not ask for this: change my password' },
          after: [
            "If you did not ask for this, contact your organisation's administrators straight away and change your password. Nobody at Munaxa will ever ask you for your password or your codes.",
          ],
          other:
            'طلب مسؤول إعادة ضبط التحقق بخطوتين في حسابك على Munaxa، ويجب أن يوافق مسؤول ثانٍ خلال 24 ساعة.',
        });
  }
  return input.locale === 'ar'
    ? render({
        locale: 'ar',
        subject: `أُعيد ضبط التحقق بخطوتين في حسابك على ${name}`,
        paragraphs: [
          `أعاد مسؤول في مؤسستك ضبط التحقق بخطوتين لحسابك في ${stamp}، وسُجّل الخروج من جميع الأجهزة.`,
          'عند تسجيل الدخول في المرة القادمة ستُعدّ التحقق بخطوتين من جديد بتطبيق المصادقة على هاتفك، وستحصل على رموز استرداد جديدة.',
        ],
        link: { href: input.forgotUrl, label: 'لم أطلب ذلك: غيّر كلمة المرور' },
        after: [
          'إذا لم تطلب ذلك، فغيّر كلمة المرور الآن وتواصل مع المسؤول فورًا. لن يطلب منك أحد في Munaxa كلمة مرورك أو رموزك.',
        ],
        other:
          'An administrator reset two-step sign-in on your Munaxa account and every device was signed out.',
      })
    : render({
        locale: 'en',
        subject: `Two-step sign-in was reset on your ${name} account`,
        paragraphs: [
          `An administrator of your organisation reset two-step sign-in on your account on ${stamp}, and every device was signed out.`,
          'Next time you sign in, you will set up two-step sign-in again with the authenticator app on your phone, and get new recovery codes.',
        ],
        link: { href: input.forgotUrl, label: 'I did not ask for this: change my password' },
        after: [
          'If you did not ask for this, change your password now and contact your administrator straight away. Nobody at Munaxa will ever ask you for your password or your codes.',
        ],
        other: 'أعاد مسؤول ضبط التحقق بخطوتين في حسابك على Munaxa وسُجّل الخروج من جميع الأجهزة.',
      });
};

/**
 * The notice to an organisation's administrators when somebody who is not an administrator (an HR
 * officer holding the employee-login grant, ADR-0016) gives a login or a login's setup code: owner
 * decisions of 2 Dec 2026, "Email admins on every HR login" and "HR gives the code, admins
 * emailed". Names who gave it, to which address or number, and for which job, so an administrator
 * who did not expect it can act. No code, no password, no link.
 */
export const employeeLoginNoticeEmail = (input: {
  readonly locale: EmailLocale;
  readonly when: Date;
  /** What was given: a login, or a setup code that sets a login's password. */
  readonly action: 'login' | 'setup-code';
  /** Who gave it: their address (and name) as Identity knows them. */
  readonly by: string;
  /** Which login: its address or employee number, with its name when it has one. */
  readonly login: string;
  /** Which job, as the product named it (Work: the employment number), when it said. */
  readonly job?: string | undefined;
}): RenderedEmail => {
  const name = productName(undefined, input.locale);
  const stamp = input.when
    .toISOString()
    .replace('T', ' ')
    .replace(/\.\d+Z$/, ' UTC');
  const code = input.action === 'setup-code';
  if (input.locale === 'ar') {
    const job = input.job === undefined ? '' : ` للوظيفة رقم ${input.job}`;
    return render({
      locale: 'ar',
      subject: code ? `أُعطي رمز إعداد لتسجيل دخول في ${name}` : `أُعطي تسجيل دخول جديد في ${name}`,
      paragraphs: [
        code
          ? `في ${stamp} أعطى ${input.by} رمز إعداد لمرة واحدة لتسجيل الدخول ${input.login}${job}. بالرمز يختار حامله كلمة المرور.`
          : `في ${stamp} أعطى ${input.by} تسجيل دخول موظف إلى ${input.login}${job}.`,
      ],
      after: [
        'إذا لم يكن ذلك متوقعًا، فاسحب تسجيل الدخول من صفحة الأعضاء، وتحقق من الأمر مع من أعطاه.',
      ],
      other: code
        ? `${input.by} gave a one-time setup code for the login ${input.login} on Munaxa.`
        : `${input.by} gave an employee login to ${input.login} on Munaxa.`,
    });
  }
  const job = input.job === undefined ? '' : `, for the job with employment number ${input.job}`;
  return render({
    locale: 'en',
    subject: code ? `A setup code was given for a ${name} login` : `A new ${name} login was given`,
    paragraphs: [
      code
        ? `On ${stamp}, ${input.by} gave a one-time setup code for the login ${input.login}${job}. With it, the holder chooses the login's password.`
        : `On ${stamp}, ${input.by} gave an employee login to ${input.login}${job}.`,
    ],
    after: [
      "If you did not expect this, withdraw the login from the member's page, and check with the person who gave it.",
    ],
    other: code
      ? `أعطى ${input.by} رمز إعداد لمرة واحدة لتسجيل الدخول ${input.login} على Munaxa.`
      : `أعطى ${input.by} تسجيل دخول موظف إلى ${input.login} على Munaxa.`,
  });
};
