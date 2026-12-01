/**
 * "Recovery codes": where a signed-in person sees how many of their recovery codes are left and
 * makes a new set (owner request, 1 Dec 2026). Until this, a new set was an API call only.
 *
 * Making a new set needs the person to prove it is them *now*, on this page: their password and a
 * code from their authenticator app (or one of their recovery codes). The new codes are then shown
 * once, on the same page the two-step setup shows them (`mfa.page.ts`, `recovery-codes` state).
 *
 * Plain HTML, no script, in the shared frame and the product's colours, like every Identity page.
 */

import { alert, escapeHtml as escape, field, frame, type Language } from './layout.js';
import { codeField } from './mfa.page.js';
import { pageProduct, type Product } from './product.js';
import { SHIELD } from './shield.js';

export const RECOVERY_CODES_PATH = '/api/auth/mfa/recovery-codes';
export const NEW_RECOVERY_CODES_PATH = '/api/auth/mfa/recovery-codes/new';

/** How many codes a set has (`MfaFlowService.regenerateRecoveryCodes`). */
const SET_SIZE = 10;

export type RecoveryCodesPageState =
  | { readonly kind: 'unavailable' }
  | { readonly kind: 'not-enrolled' }
  | {
      readonly kind: 'enrolled';
      readonly remaining: number;
      /** False for an account that signs in only with Microsoft or Google (no password here). */
      readonly hasPassword: boolean;
      /** Signed in or confirmed within the step-up window on this session. */
      readonly recent: boolean;
    };

export interface RecoveryCodesPageOptions {
  readonly language: Language;
  readonly returnTo: string;
  readonly state: RecoveryCodesPageState;
  readonly error?: 'invalid' | 'locked' | 'expired' | 'unavailable' | undefined;
  readonly product?: Product | undefined;
}

const COPY = {
  en: {
    title: 'Recovery codes',
    lead: 'Recovery codes let you sign in if you lose your phone. Each code works once.',
    remaining: (left: number) =>
      left === 1
        ? `You have 1 of ${String(SET_SIZE)} recovery codes left.`
        : `You have ${String(left)} of ${String(SET_SIZE)} recovery codes left.`,
    none: `You have no recovery codes left. Make a new set now, so you are not locked out if you lose your phone.`,
    replace: 'Making a new set stops every old code working. The new codes are shown once.',
    confirm: 'To make a new set, confirm it is you.',
    password: 'Password',
    code: 'Code from your authenticator app',
    useRecovery: 'No phone? Use one of your recovery codes',
    recovery: 'Recovery code',
    submit: 'Make new recovery codes',
    noPassword:
      'You sign in with your company account. Sign in again, then come back here within a few minutes to make new codes.',
    signInAgain: 'Sign in again',
    notEnrolled: 'Two-step sign-in is not set up on your account, so there are no recovery codes.',
    unavailable: 'Two-step sign-in is temporarily unavailable. Please try again shortly.',
    invalid: 'That password or code was not accepted. Try again.',
    locked: 'Too many attempts. Wait a few minutes, then try again.',
    expired: 'Please confirm it is you again.',
    back: 'Back',
  },
  ar: {
    title: 'رموز الاسترداد',
    lead: 'تتيح لك رموز الاسترداد تسجيل الدخول إذا فقدت هاتفك. كل رمز يعمل مرة واحدة.',
    remaining: (left: number) =>
      left === 1
        ? `بقي لديك رمز استرداد واحد من ${String(SET_SIZE)}.`
        : left === 2
          ? `بقي لديك رمزا استرداد من ${String(SET_SIZE)}.`
          : left >= 3 && left <= 10
            ? `بقي لديك ${String(left)} رموز استرداد من ${String(SET_SIZE)}.`
            : `بقي لديك ${String(left)} رمز استرداد من ${String(SET_SIZE)}.`,
    none: 'لم يبقَ لديك أي رمز استرداد. أنشئ مجموعة جديدة الآن حتى لا تفقد الوصول إلى حسابك إذا فقدت هاتفك.',
    replace: 'إنشاء مجموعة جديدة يوقف عمل كل الرموز القديمة. تُعرض الرموز الجديدة مرة واحدة.',
    confirm: 'لإنشاء مجموعة جديدة، أكّد أنك أنت.',
    password: 'كلمة المرور',
    code: 'الرمز من تطبيق المصادقة',
    useRecovery: 'ليس معك هاتفك؟ استخدم أحد رموز الاسترداد',
    recovery: 'رمز الاسترداد',
    submit: 'إنشاء رموز استرداد جديدة',
    noPassword:
      'تسجّل الدخول بحساب شركتك. سجّل الدخول مجددًا ثم ارجع إلى هذه الصفحة خلال بضع دقائق لإنشاء رموز جديدة.',
    signInAgain: 'تسجيل الدخول مجددًا',
    notEnrolled: 'التحقق بخطوتين غير مُعدّ في حسابك، لذا لا توجد رموز استرداد.',
    unavailable: 'التحقق بخطوتين غير متاح مؤقتًا. يرجى المحاولة بعد قليل.',
    invalid: 'لم تُقبل كلمة المرور أو الرمز. حاول مرة أخرى.',
    locked: 'محاولات كثيرة. انتظر بضع دقائق ثم حاول مرة أخرى.',
    expired: 'يرجى تأكيد هويتك مرة أخرى.',
    back: 'رجوع',
  },
} as const;

/** This page's own address with the same language, product and destination. */
export const recoveryCodesHref = (
  language: Language,
  returnTo: string,
  product: Product | undefined,
  extra = '',
): string =>
  `${RECOVERY_CODES_PATH}?lang=${language}${product === undefined ? '' : `&product=${product}`}&returnTo=${encodeURIComponent(returnTo)}${extra}`;

export const recoveryCodesPage = (options: RecoveryCodesPageOptions): string => {
  const copy = COPY[options.language];
  const product = pageProduct(options.product, options.returnTo);
  const back = `<p><a class="link" href="${escape(options.returnTo)}">${escape(copy.back)}</a></p>`;
  const message = options.error === undefined ? undefined : copy[options.error];

  let lead: string = copy.lead;
  let body: string;
  switch (options.state.kind) {
    case 'unavailable':
      body = `${alert('info', 'status', copy.unavailable)}\n  ${back}`;
      break;
    case 'not-enrolled':
      body = `${alert('info', 'status', copy.notEnrolled)}\n  ${back}`;
      break;
    case 'enrolled': {
      const { remaining, hasPassword, recent } = options.state;
      lead = `${copy.lead} ${remaining === 0 ? copy.none : copy.remaining(remaining)}`;
      const hidden = `<input type="hidden" name="returnTo" value="${escape(options.returnTo)}">
    <input type="hidden" name="lang" value="${options.language}">${
      options.product === undefined
        ? ''
        : `\n    <input type="hidden" name="product" value="${options.product}">`
    }`;
      if (hasPassword) {
        body = `<form method="post" action="${NEW_RECOVERY_CODES_PATH}">
    ${hidden}
    <p class="lead">${escape(copy.replace)} ${escape(copy.confirm)}</p>
    ${field('password', copy.password, '<input id="password" name="password" type="password" autocomplete="current-password" required>', true)}
    ${codeField(copy.code, false)}
    <details class="alt">
      <summary>${escape(copy.useRecovery)}</summary>
      ${field('recoveryCode', copy.recovery, '<input id="recoveryCode" name="recoveryCode" autocomplete="off" spellcheck="false">', false)}
    </details>
    <button type="submit">${escape(copy.submit)}</button>
  </form>
  ${back}`;
      } else if (recent) {
        body = `<form method="post" action="${NEW_RECOVERY_CODES_PATH}">
    ${hidden}
    <p class="lead">${escape(copy.replace)}</p>
    <button type="submit">${escape(copy.submit)}</button>
  </form>
  ${back}`;
      } else {
        const again = `/api/auth/login?lang=${options.language}${options.product === undefined ? '' : `&product=${options.product}`}&returnTo=${encodeURIComponent(recoveryCodesHref(options.language, options.returnTo, options.product))}`;
        body = `${alert('info', 'status', copy.noPassword)}
  <div class="actions"><a class="button" href="${escape(again)}">${escape(copy.signInAgain)}</a></div>
  ${back}`;
      }
      break;
    }
  }

  return frame({
    language: options.language,
    product,
    title: copy.title,
    body: `    <header class="centred">
      ${SHIELD}<h1>${escape(copy.title)}</h1>
      <p class="lead">${escape(lead)}</p>
    </header>
    ${alert('danger', 'alert', message)}
  ${body}`,
  });
};
