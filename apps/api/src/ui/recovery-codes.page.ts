/**
 * "Two-step sign-in": where a signed-in person turns two-step sign-in on or off, sees how many of
 * their recovery codes are left and makes a new set (owner requests, 1 Dec 2026: recovery codes;
 * two-step optional and the person's own choice, ADR-0014). The address stays the recovery-codes
 * one, so every existing link keeps working.
 *
 * Making a new set needs the person to prove it is them *now*, on this page: their password and a
 * code from their authenticator app (or one of their recovery codes). The new codes are then shown
 * once, on the same page the two-step setup shows them (`mfa.page.ts`, `recovery-codes` state).
 *
 * Plain HTML, no script, in the shared frame and the product's colours, like every Identity page.
 */

import {
  alert,
  escapeHtml as escape,
  field,
  frame,
  passwordInput,
  type Language,
} from './layout.js';
import { codeField } from './mfa.page.js';
import { pageProduct, type Product } from './product.js';
import { SHIELD } from './shield.js';

export const RECOVERY_CODES_PATH = '/api/auth/mfa/recovery-codes';
export const NEW_RECOVERY_CODES_PATH = '/api/auth/mfa/recovery-codes/new';
export const TURN_ON_PATH = '/api/auth/mfa/recovery-codes/turn-on';
export const TURN_OFF_PATH = '/api/auth/mfa/recovery-codes/turn-off';

/** How many codes a set has (`MfaFlowService.regenerateRecoveryCodes`). */
const SET_SIZE = 10;

export type RecoveryCodesPageState =
  | { readonly kind: 'unavailable' }
  | {
      readonly kind: 'not-enrolled';
      readonly hasPassword: boolean;
      readonly recent: boolean;
      /** Just turned off on this page. */
      readonly turnedOff?: boolean;
    }
  | {
      readonly kind: 'enrolled';
      /** The person's organisation requires it: it cannot be turned off here. */
      readonly required: boolean;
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
    title: 'Two-step sign-in',
    lead: 'Recovery codes let you sign in if you lose your phone. Each code works once.',
    onLead: 'Two-step sign-in is on: signing in asks for your password and a code from your phone.',
    offLead:
      'Two-step sign-in is off. Turn it on so that a stolen password alone cannot open your account: signing in will also ask for a code from an authenticator app on your phone.',
    turnedOff: 'Two-step sign-in is now off.',
    turnOnConfirm: 'To turn it on, confirm it is you.',
    turnOn: 'Turn on two-step sign-in',
    turnOffTitle: 'Turn off two-step sign-in',
    turnOffLead:
      'Signing in will ask only for your password. Your recovery codes stop working. Confirm it is you to turn it off.',
    turnOff: 'Turn off two-step sign-in',
    required: 'Your organisation requires two-step sign-in, so it stays on.',
    codesHeading: 'Recovery codes',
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
    title: 'التحقق بخطوتين',
    lead: 'تتيح لك رموز الاسترداد تسجيل الدخول إذا فقدت هاتفك. كل رمز يعمل مرة واحدة.',
    onLead: 'التحقق بخطوتين مُفعّل: يطلب تسجيل الدخول كلمة مرورك ورمزًا من هاتفك.',
    offLead:
      'التحقق بخطوتين غير مُفعّل. فعّله حتى لا تكفي كلمة مرور مسروقة وحدها لفتح حسابك: سيطلب تسجيل الدخول أيضًا رمزًا من تطبيق مصادقة على هاتفك.',
    turnedOff: 'تم إيقاف التحقق بخطوتين.',
    turnOnConfirm: 'لتفعيله، أكّد أنك أنت.',
    turnOn: 'تفعيل التحقق بخطوتين',
    turnOffTitle: 'إيقاف التحقق بخطوتين',
    turnOffLead:
      'سيطلب تسجيل الدخول كلمة مرورك فقط، وتتوقف رموز الاسترداد عن العمل. أكّد أنك أنت لإيقافه.',
    turnOff: 'إيقاف التحقق بخطوتين',
    required: 'تشترط مؤسستك التحقق بخطوتين، لذا يبقى مُفعّلًا.',
    codesHeading: 'رموز الاسترداد',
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
  const hidden = `<input type="hidden" name="returnTo" value="${escape(options.returnTo)}">
    <input type="hidden" name="lang" value="${options.language}">${
      options.product === undefined
        ? ''
        : `\n    <input type="hidden" name="product" value="${options.product}">`
    }`;
  const again = `/api/auth/login?lang=${options.language}${options.product === undefined ? '' : `&product=${options.product}`}&returnTo=${encodeURIComponent(recoveryCodesHref(options.language, options.returnTo, options.product))}`;
  const passwordField = field(
    'password',
    copy.password,
    passwordInput(
      options.language,
      'id="password" name="password" autocomplete="current-password" required',
    ),
    true,
  );
  switch (options.state.kind) {
    case 'unavailable':
      body = `${alert('info', 'status', copy.unavailable)}\n  ${back}`;
      break;
    case 'not-enrolled': {
      const { hasPassword, recent, turnedOff } = options.state;
      lead = copy.offLead;
      const done = turnedOff === true ? alert('info', 'status', copy.turnedOff) : '';
      if (hasPassword) {
        body = `${done}<form method="post" action="${TURN_ON_PATH}">
    ${hidden}
    <p class="lead">${escape(copy.turnOnConfirm)}</p>
    ${passwordField}
    <button type="submit">${escape(copy.turnOn)}</button>
  </form>
  ${back}`;
      } else if (recent) {
        body = `${done}<form method="post" action="${TURN_ON_PATH}">
    ${hidden}
    <button type="submit">${escape(copy.turnOn)}</button>
  </form>
  ${back}`;
      } else {
        body = `${done}${alert('info', 'status', copy.noPassword)}
  <div class="actions"><a class="button" href="${escape(again)}">${escape(copy.signInAgain)}</a></div>
  ${back}`;
      }
      break;
    }
    case 'enrolled': {
      const { remaining, hasPassword, recent, required } = options.state;
      lead = `${copy.onLead} ${copy.lead} ${remaining === 0 ? copy.none : copy.remaining(remaining)}`;
      const turnOff = required
        ? alert('info', 'status', copy.required)
        : hasPassword
          ? `<form method="post" action="${TURN_OFF_PATH}">
    ${hidden}
    <h2>${escape(copy.turnOffTitle)}</h2>
    <p class="lead">${escape(copy.turnOffLead)}</p>
    ${field('offPassword', copy.password, passwordInput(options.language, 'id="offPassword" name="password" autocomplete="current-password" required'), true)}
    ${field('offCode', copy.code, '<input id="offCode" name="code" dir="ltr" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" spellcheck="false">', false)}
    <details class="alt">
      <summary>${escape(copy.useRecovery)}</summary>
      ${field('offRecoveryCode', copy.recovery, '<input id="offRecoveryCode" name="recoveryCode" autocomplete="off" spellcheck="false">', false)}
    </details>
    <button type="submit" class="secondary">${escape(copy.turnOff)}</button>
  </form>`
          : recent
            ? `<form method="post" action="${TURN_OFF_PATH}">
    ${hidden}
    <h2>${escape(copy.turnOffTitle)}</h2>
    <button type="submit" class="secondary">${escape(copy.turnOff)}</button>
  </form>`
            : '';
      if (hasPassword) {
        body = `<form method="post" action="${NEW_RECOVERY_CODES_PATH}">
    ${hidden}
    <h2>${escape(copy.codesHeading)}</h2>
    <p class="lead">${escape(copy.replace)} ${escape(copy.confirm)}</p>
    ${passwordField}
    ${codeField(copy.code, false)}
    <details class="alt">
      <summary>${escape(copy.useRecovery)}</summary>
      ${field('recoveryCode', copy.recovery, '<input id="recoveryCode" name="recoveryCode" autocomplete="off" spellcheck="false">', false)}
    </details>
    <button type="submit">${escape(copy.submit)}</button>
  </form>
  ${turnOff}
  ${back}`;
      } else if (recent) {
        body = `<form method="post" action="${NEW_RECOVERY_CODES_PATH}">
    ${hidden}
    <p class="lead">${escape(copy.replace)}</p>
    <button type="submit">${escape(copy.submit)}</button>
  </form>
  ${turnOff}
  ${back}`;
      } else {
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
