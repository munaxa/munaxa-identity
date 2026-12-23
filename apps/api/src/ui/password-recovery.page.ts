/**
 * The password-recovery pages: ask for a link, choose a new password, and the outcomes.
 *
 * Plain forms, no script, the same as the sign-in page and for the same reasons. Two properties
 * matter more here than anywhere else:
 *
 * - **The reset page never consumes the link.** It is a GET, and mail scanners, link previewers and
 *   antivirus gateways fetch every link in a message before the person does. The page only renders
 *   a form; the token is spent by the POST that form makes.
 * - **The token leaves the URL as soon as it can.** It arrives in the link's query string because
 *   an email link has nowhere else to carry it, and from there it goes into a hidden form field, so
 *   the POST that uses it carries it in a body. Every response is `no-store` and `same-origin` referrers (the
 *   edge sets both), so the page is neither cached nor named in a `Referer` to anything it links.
 *
 * They are drawn in the shared Identity frame (`layout.ts`), the same card as the sign-in page.
 */

import { SIGNED_IN_PATH } from './signed-in.page.js';
import {
  type Language,
  alert,
  escapeHtml as escape,
  field,
  frame,
  passwordInput,
} from './layout.js';
import { PRODUCT_NAMES, type Product } from './product.js';

export type { Language };

const COPY = {
  en: {
    forgotTitle: 'Reset your password',
    forgotLead:
      'Enter the email address you sign in with. If it belongs to an account, we will send a link to choose a new password.',
    identifier: 'Email address',
    organisation: 'Organisation',
    send: 'Send reset link',
    // The same sentence whether or not the address has an account — that is the whole point.
    sent: 'If that address belongs to an account, a reset link is on its way. It works once and expires soon.',
    limited: 'Too many requests. Wait a while before asking again.',
    unavailable: 'Password reset is temporarily unavailable. Please try again later.',
    resetTitle: 'Choose a new password',
    password: 'New password',
    confirm: 'Confirm new password',
    save: 'Set new password',
    mismatch: 'The two passwords do not match.',
    invalidLink: 'This reset link is invalid, already used or expired. Ask for a new one.',
    newLink: 'Ask for a new link',
    policy: 'That password does not meet the requirements. Choose a longer, less common password.',
    breached: 'That password has appeared in a data breach. Choose a different one.',
    passkey:
      'Your organisation asks you to sign in with a passkey, so a password cannot be set by email. Ask your HR or administrator for a setup code to add a passkey on your new phone.',
    signIn: 'Back to sign in',
    doneTitle: 'Password changed',
    done: 'Your password has been changed and every device has been signed out. Sign in with your new password.',
    signInNow: 'Sign in',
    openApp: 'Open {app}',
    doneApp:
      'Your password has been saved. Open the app and sign in with this email address and your new password.',
    organisationOptional: 'Organisation (only if you were asked for it)',
    joinTitle: 'Join with your Munaxa account',
    joinLead: (organisation: string) =>
      `You already have a Munaxa account with this email address. Join ${organisation} with it: you keep one password and one two-step verification, and sign in to every organisation you belong to with them.`,
    joinButton: (organisation: string) => `Join ${organisation}`,
    joinedTitle: 'You have joined',
    joined: (organisation: string) =>
      `${organisation} is now one of your organisations. Sign in with your existing Munaxa password.`,
    cannotJoin:
      'This email address already has a Munaxa account that cannot be joined from a link. Ask the person who invited you, or Munaxa support.',
    noAccount:
      'This email address has no other Munaxa account any more. Open the invitation link again to choose a password.',
  },
  ar: {
    forgotTitle: 'إعادة تعيين كلمة المرور',
    forgotLead:
      'أدخل البريد الإلكتروني الذي تسجّل به الدخول. إن كان مرتبطًا بحساب فسنرسل رابطًا لاختيار كلمة مرور جديدة.',
    identifier: 'البريد الإلكتروني',
    organisation: 'المؤسسة',
    send: 'إرسال رابط إعادة التعيين',
    sent: 'إن كان هذا البريد مرتبطًا بحساب فقد أُرسل رابط إعادة التعيين. يعمل مرة واحدة وتنتهي صلاحيته قريبًا.',
    limited: 'طلبات كثيرة. انتظر قليلًا قبل الطلب مجددًا.',
    unavailable: 'إعادة تعيين كلمة المرور غير متاحة مؤقتًا. يرجى المحاولة لاحقًا.',
    resetTitle: 'اختر كلمة مرور جديدة',
    password: 'كلمة المرور الجديدة',
    confirm: 'تأكيد كلمة المرور الجديدة',
    save: 'تعيين كلمة المرور',
    mismatch: 'كلمتا المرور غير متطابقتين.',
    invalidLink: 'رابط إعادة التعيين غير صالح أو مستخدم أو منتهي الصلاحية. اطلب رابطًا جديدًا.',
    newLink: 'طلب رابط جديد',
    policy: 'كلمة المرور لا تستوفي المتطلبات. اختر كلمة أطول وأقل شيوعًا.',
    breached: 'ظهرت كلمة المرور هذه في تسريب بيانات. اختر كلمة أخرى.',
    passkey:
      'تطلب مؤسستك تسجيل الدخول بمفتاح مرور، لذا لا يمكن تعيين كلمة مرور عبر البريد الإلكتروني. اطلب من الموارد البشرية أو المسؤول رمز إعداد لإضافة مفتاح مرور على هاتفك الجديد.',
    signIn: 'العودة إلى تسجيل الدخول',
    doneTitle: 'تم تغيير كلمة المرور',
    done: 'تم تغيير كلمة المرور وتسجيل الخروج من جميع الأجهزة. سجّل الدخول بكلمة المرور الجديدة.',
    signInNow: 'تسجيل الدخول',
    openApp: 'فتح {app}',
    doneApp:
      'حُفظت كلمة المرور. افتح التطبيق وسجّل الدخول بهذا البريد الإلكتروني وكلمة المرور الجديدة.',
    organisationOptional: 'المؤسسة (فقط إن طُلبت منك)',
    joinTitle: 'الانضمام بحسابك في Munaxa',
    joinLead: (organisation: string) =>
      `لديك حساب في Munaxa بهذا البريد الإلكتروني. انضم به إلى ${organisation}: تحتفظ بكلمة مرور واحدة وتحقق بخطوتين واحد، وتسجّل بهما الدخول إلى كل مؤسسة تنتمي إليها.`,
    joinButton: (organisation: string) => `الانضمام إلى ${organisation}`,
    joinedTitle: 'تم الانضمام',
    joined: (organisation: string) =>
      `أصبحت ${organisation} إحدى مؤسساتك. سجّل الدخول بكلمة مرورك الحالية في Munaxa.`,
    cannotJoin:
      'لهذا البريد الإلكتروني حساب في Munaxa لا يمكن الانضمام به من رابط. تواصل مع من دعاك أو مع دعم Munaxa.',
    noAccount:
      'لم يعد لهذا البريد الإلكتروني حساب آخر في Munaxa. افتح رابط الدعوة مجددًا لاختيار كلمة مرور.',
  },
} as const;

type Copy = (typeof COPY)[Language];

/** The page's card, inside the shared frame; the body brings its own heading. */
const shell = (language: Language, title: string, body: string, product?: Product): string =>
  frame({ language, title, body, product });

const note = (text: string | undefined): string => alert('info', 'status', text);

export type ForgotNotice = 'sent' | 'limited' | 'unavailable' | undefined;

export const forgotPage = (options: {
  readonly language: Language;
  readonly organisationRequired: boolean;
  readonly notice?: ForgotNotice;
}): string => {
  const copy: Copy = COPY[options.language];
  const text =
    options.notice === 'sent'
      ? copy.sent
      : options.notice === 'limited'
        ? copy.limited
        : options.notice === 'unavailable'
          ? copy.unavailable
          : undefined;
  return shell(
    options.language,
    copy.forgotTitle,
    `  <header>
    <h1>${escape(copy.forgotTitle)}</h1>
    <p class="lead">${escape(copy.forgotLead)}</p>
  </header>
  ${note(text)}
  <form method="post" action="/api/auth/password/forgot">
    <input type="hidden" name="lang" value="${options.language}">
    ${field('identifier', copy.identifier, '<input id="identifier" name="identifier" type="email" autocomplete="username" required autofocus>', true)}
    ${
      options.organisationRequired
        ? field(
            'organisation',
            copy.organisationOptional,
            '<input id="organisation" name="organisation" autocomplete="organization">',
            false,
          )
        : ''
    }
    <button type="submit">${escape(copy.send)}</button>
  </form>
  <a class="link" href="/api/auth/login?lang=${options.language}">${escape(copy.signIn)}</a>`,
  );
};

export type ResetError = 'mismatch' | 'policy' | 'breached' | 'unavailable' | 'passkey' | undefined;

export const resetPage = (options: {
  readonly language: Language;
  readonly organisation: string;
  readonly token: string;
  readonly error?: ResetError;
  /** The product an invitation was for (`work`), carried to the sign-in page afterwards (M-7). */
  readonly product?: Product | undefined;
}): string => {
  const copy: Copy = COPY[options.language];
  const text =
    options.error === 'mismatch'
      ? copy.mismatch
      : options.error === 'policy'
        ? copy.policy
        : options.error === 'breached'
          ? copy.breached
          : options.error === 'unavailable'
            ? copy.unavailable
            : options.error === 'passkey'
              ? copy.passkey
              : undefined;
  return shell(
    options.language,
    copy.resetTitle,
    `  <h1>${escape(copy.resetTitle)}</h1>
  ${note(text)}
  <form method="post" action="/api/auth/password/reset" autocomplete="off">
    <input type="hidden" name="lang" value="${options.language}">
    <input type="hidden" name="organisation" value="${escape(options.organisation)}">
    <input type="hidden" name="token" value="${escape(options.token)}">${
      options.product === undefined
        ? ''
        : `
    <input type="hidden" name="product" value="${options.product}">`
    }
    ${field('password', copy.password, passwordInput(options.language, 'id="password" name="password" autocomplete="new-password" required autofocus'), true)}
    ${field('confirm', copy.confirm, passwordInput(options.language, 'id="confirm" name="confirm" autocomplete="new-password" required'), true)}
    <button type="submit">${escape(copy.save)}</button>
  </form>`,
    options.product,
  );
};

export const invalidLinkPage = (language: Language): string => {
  const copy: Copy = COPY[language];
  return shell(
    language,
    copy.resetTitle,
    `  <h1>${escape(copy.resetTitle)}</h1>
  ${note(copy.invalidLink)}
  <a class="link" href="/api/auth/password/forgot?lang=${language}">${escape(copy.newLink)}</a>`,
  );
};

export const unavailablePage = (language: Language): string => {
  const copy: Copy = COPY[language];
  return shell(
    language,
    copy.forgotTitle,
    `  <h1>${escape(copy.forgotTitle)}</h1>
  ${note(copy.unavailable)}
  <a class="link" href="/api/auth/login?lang=${language}">${escape(copy.signIn)}</a>`,
  );
};

/**
 * After a new password is saved: straight on to sign in, with the organisation the link was for
 * (and the product an invitation came from) already filled in, so a new member of staff never has
 * to know their organisation key (Work walkthrough M-7). The sign-in checks it as usual.
 */
export const donePage = (
  language: Language,
  carry: {
    readonly organisation?: string;
    readonly product?: Product | undefined;
    /** The product's own address, from configuration (`productHomeFor`): its button goes there. */
    readonly home?: string | undefined;
  } = {},
): string => {
  const copy: Copy = COPY[language];
  if (carry.home !== undefined && carry.product !== undefined) {
    // Straight on to the app the invitation was for (owner, 23 Dec 2026), not to a Munaxa page
    // that ends in "You are signed in". The app's own sign-in brings the person back here.
    return shell(
      language,
      copy.doneTitle,
      `  <h1>${escape(copy.doneTitle)}</h1>
  ${note(copy.doneApp)}
  <a class="link" href="${escape(carry.home)}">${escape(copy.openApp.replace('{app}', PRODUCT_NAMES[carry.product]))}</a>`,
      carry.product,
    );
  }
  const signIn = `/api/auth/login?lang=${language}&amp;returnTo=${encodeURIComponent(SIGNED_IN_PATH)}${
    carry.organisation === undefined
      ? ''
      : `&amp;organisation=${encodeURIComponent(carry.organisation)}`
  }${carry.product === undefined ? '' : `&amp;product=${carry.product}`}`;
  return shell(
    language,
    copy.doneTitle,
    `  <h1>${escape(copy.doneTitle)}</h1>
  ${note(copy.done)}
  <a class="link" href="${signIn}">${escape(copy.signInNow)}</a>`,
    carry.product,
  );
};

/**
 * An invitation for an address that already has a Munaxa account (ADR-0010): join this organisation
 * with that account, instead of choosing a second password. A GET, like the reset page: rendering
 * it spends nothing; the button's POST does.
 */
export const joinPage = (options: {
  readonly language: Language;
  readonly organisation: string;
  readonly organisationName: string;
  readonly token: string;
  readonly product?: Product | undefined;
}): string => {
  const copy: Copy = COPY[options.language];
  return shell(
    options.language,
    copy.joinTitle,
    `  <header>
    <h1>${escape(copy.joinTitle)}</h1>
    <p class="lead">${escape(copy.joinLead(options.organisationName))}</p>
  </header>
  <form method="post" action="/api/auth/password/join" autocomplete="off">
    <input type="hidden" name="lang" value="${options.language}">
    <input type="hidden" name="organisation" value="${escape(options.organisation)}">
    <input type="hidden" name="token" value="${escape(options.token)}">${
      options.product === undefined
        ? ''
        : `
    <input type="hidden" name="product" value="${options.product}">`
    }
    <button type="submit">${escape(copy.joinButton(options.organisationName))}</button>
  </form>`,
    options.product,
  );
};

/** Joined: on to sign in to the organisation just joined, with the existing password. */
export const joinedPage = (options: {
  readonly language: Language;
  readonly organisation: string;
  readonly organisationName: string;
  readonly product?: Product | undefined;
  /** The product's own address, from configuration: its button goes there. */
  readonly home?: string | undefined;
}): string => {
  const copy: Copy = COPY[options.language];
  if (options.home !== undefined && options.product !== undefined) {
    return shell(
      options.language,
      copy.joinedTitle,
      `  <h1>${escape(copy.joinedTitle)}</h1>
  ${note(copy.joined(options.organisationName))}
  <a class="link" href="${escape(options.home)}">${escape(copy.openApp.replace('{app}', PRODUCT_NAMES[options.product]))}</a>`,
      options.product,
    );
  }
  const signIn = `/api/auth/login?lang=${options.language}&amp;returnTo=${encodeURIComponent(
    SIGNED_IN_PATH,
  )}&amp;organisation=${encodeURIComponent(
    options.organisation,
  )}${options.product === undefined ? '' : `&amp;product=${options.product}`}`;
  return shell(
    options.language,
    copy.joinedTitle,
    `  <h1>${escape(copy.joinedTitle)}</h1>
  ${note(copy.joined(options.organisationName))}
  <a class="link" href="${signIn}">${escape(copy.signInNow)}</a>`,
    options.product,
  );
};

/** The link is good, but joining could not finish: says which, never a "dead link". */
export const joinRefusedPage = (
  language: Language,
  reason: 'cannot-join' | 'no-account',
): string => {
  const copy: Copy = COPY[language];
  return shell(
    language,
    copy.joinTitle,
    `  <h1>${escape(copy.joinTitle)}</h1>
  ${note(reason === 'no-account' ? copy.noAccount : copy.cannotJoin)}
  <a class="link" href="/api/auth/login?lang=${language}">${escape(copy.signIn)}</a>`,
  );
};

const SETUP_COPY = {
  en: {
    title: 'Set your password',
    lead: 'Type your organisation, your employee number and the setup code your manager gave you. Then choose your own password.',
    organisation: 'Organisation',
    employeeNumber: 'Employee number',
    code: 'Setup code',
    codeHint: 'Eight digits. It works once, for 3 days.',
    submit: 'Continue',
    invalid:
      'Those details were not accepted. Check them, or ask your manager for a new setup code.',
    locked: 'That setup code no longer works. Ask your manager for a new one.',
    limited: 'Too many attempts. Wait a few minutes before trying again.',
    signIn: 'Back to sign in',
  },
  ar: {
    title: 'تعيين كلمة المرور',
    lead: 'اكتب مؤسستك ورقمك الوظيفي ورمز الإعداد الذي أعطاك إياه مديرك، ثم اختر كلمة المرور الخاصة بك.',
    organisation: 'المؤسسة',
    employeeNumber: 'الرقم الوظيفي',
    code: 'رمز الإعداد',
    codeHint: 'ثمانية أرقام. يعمل مرة واحدة خلال 3 أيام.',
    submit: 'متابعة',
    invalid: 'لم تُقبل هذه البيانات. تحقّق منها، أو اطلب من مديرك رمز إعداد جديدًا.',
    locked: 'لم يعد رمز الإعداد هذا صالحًا. اطلب من مديرك رمزًا جديدًا.',
    limited: 'محاولات كثيرة. انتظر بضع دقائق قبل المحاولة مجددًا.',
    signIn: 'العودة إلى تسجيل الدخول',
  },
} as const;

export type SetupCodeError = 'invalid' | 'locked' | 'limited' | 'unavailable' | undefined;

/**
 * A setup code from the person's administrator (ADR-0015): organisation, employee number, code.
 * Right, and the next page is `resetPage` with the reset token in a hidden field, never in a URL.
 */
export const setupCodePage = (options: {
  readonly language: Language;
  readonly organisation?: string | undefined;
  /** The app the person came from, carried to the new-password page. */
  readonly product?: 'work' | 'school' | undefined;
  readonly error?: SetupCodeError;
}): string => {
  const copy = SETUP_COPY[options.language];
  const text =
    options.error === 'invalid'
      ? copy.invalid
      : options.error === 'locked'
        ? copy.locked
        : options.error === 'limited'
          ? copy.limited
          : options.error === 'unavailable'
            ? COPY[options.language].unavailable
            : undefined;
  return shell(
    options.language,
    copy.title,
    `  <header>
    <h1>${escape(copy.title)}</h1>
    <p class="lead">${escape(copy.lead)}</p>
  </header>
  ${alert('danger', 'alert', text)}
  <form method="post" action="/api/auth/password/setup-code">
    <input type="hidden" name="lang" value="${options.language}">
    <input type="hidden" name="product" value="${options.product ?? 'work'}">
    ${field(
      'organisation',
      copy.organisation,
      `<input id="organisation" name="organisation" type="text" autocomplete="organization" autocapitalize="none" spellcheck="false" maxlength="128" required${
        options.organisation === undefined
          ? ' autofocus'
          : ` value="${escape(options.organisation)}"`
      }>`,
      true,
    )}
    ${field(
      'employee_number',
      copy.employeeNumber,
      `<input id="employee_number" name="employee_number" type="text" autocomplete="username" autocapitalize="characters" spellcheck="false" maxlength="64" required${
        options.organisation === undefined ? '' : ' autofocus'
      }>`,
      true,
    )}
    ${field(
      'code',
      copy.code,
      `<input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="12" required aria-describedby="code-hint"><p class="hint" id="code-hint">${escape(copy.codeHint)}</p>`,
      true,
    )}
    <button type="submit">${escape(copy.submit)}</button>
  </form>
  <a class="link" href="/api/auth/login?lang=${options.language}&amp;product=work&amp;with=number">${escape(copy.signIn)}</a>`,
    'work',
  );
};
