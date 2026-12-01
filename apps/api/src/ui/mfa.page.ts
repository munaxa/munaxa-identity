/**
 * The second-factor pages, in the same no-JavaScript form-post style as the sign-in page.
 *
 * Four states: asking for a code at sign-in, starting an enrollment, confirming it (the only page
 * that ever shows the secret), and showing the recovery codes (the only page that ever shows them,
 * once). Every response carrying one of these is `no-store` with `Referrer-Policy: same-origin`, set
 * by the controller.
 *
 * They are drawn in the shared Identity frame (`layout.ts`), the same card as the sign-in page.
 */

import { alert, escapeHtml as escape, field, frame } from './layout.js';
import { pageProduct, type Product } from './product.js';
import { qrSvg } from './qr-code.js';
import { SHIELD } from './shield.js';

export type MfaPageState =
  | { readonly kind: 'verify' }
  | { readonly kind: 'enroll-start' }
  | { readonly kind: 'enroll-confirm'; readonly secret: string; readonly uri: string }
  | { readonly kind: 'recovery-codes'; readonly codes: readonly string[]; readonly next: string };

export interface MfaPageOptions {
  readonly language: 'en' | 'ar';
  readonly returnTo: string;
  readonly state: MfaPageState;
  readonly error?: 'invalid' | 'expired' | 'locked' | 'unavailable' | undefined;
  /** `required`: a product sent the person here because their role needs a second factor. */
  readonly reason?: 'required' | undefined;
  /**
   * The product that sent the person here (`product=work`), so this page keeps its colours. A
   * product that signs people in with Identity's own session (Work) has no OIDC request in
   * `returnTo` to read it from. Cosmetic only, like everything in `product.ts`.
   */
  readonly product?: Product | undefined;
}

const COPY = {
  en: {
    verifyTitle: 'Two-step verification',
    verifyLead: 'Enter the six-digit code from your authenticator app.',
    code: 'Authentication code',
    recovery: 'Recovery code',
    useRecovery: 'Lost your phone? Use a recovery code',
    verify: 'Verify',
    enrollTitle: 'Set up two-step verification',
    enrollLead:
      'This account must use an authenticator app. Start setup, add the key to your app, then enter the code it shows.',
    start: 'Start setup',
    required:
      'Your role needs two-step verification before you can continue. Setup takes about a minute: you need an authenticator app (such as Microsoft Authenticator or Google Authenticator) on your phone.',
    scan: 'Scan this code with your authenticator app',
    key: 'Or enter this setup key in the app',
    link: 'Or open this link on the device with the app',
    confirm: 'Confirm',
    codesTitle: 'Save your recovery codes',
    codesLead:
      'Each code works once if you lose your device. They are shown only now. Store them somewhere safe.',
    codesCopy: 'All codes, to copy',
    download: 'Download the codes',
    continue: 'Continue',
    invalid: 'That code was not accepted. Try again.',
    expired: 'This sign-in has expired. Sign in again.',
    locked: 'Too many attempts. Wait a few minutes, then sign in again.',
    unavailable: 'Two-step verification is temporarily unavailable. Please try again shortly.',
    signIn: 'Back to sign-in',
  },
  ar: {
    verifyTitle: 'التحقق بخطوتين',
    verifyLead: 'أدخل الرمز المكوّن من ستة أرقام من تطبيق المصادقة.',
    code: 'رمز المصادقة',
    recovery: 'رمز الاسترداد',
    useRecovery: 'فقدت هاتفك؟ استخدم رمز استرداد',
    verify: 'تحقّق',
    enrollTitle: 'إعداد التحقق بخطوتين',
    enrollLead:
      'يجب أن يستخدم هذا الحساب تطبيق مصادقة. ابدأ الإعداد وأضف المفتاح إلى التطبيق ثم أدخل الرمز الذي يظهر.',
    start: 'بدء الإعداد',
    required:
      'يحتاج دورك إلى التحقق بخطوتين قبل المتابعة. يستغرق الإعداد نحو دقيقة: تحتاج إلى تطبيق مصادقة (مثل Microsoft Authenticator أو Google Authenticator) على هاتفك.',
    scan: 'امسح هذا الرمز بتطبيق المصادقة',
    key: 'أو أدخل مفتاح الإعداد هذا في التطبيق',
    link: 'أو افتح هذا الرابط على الجهاز الذي فيه التطبيق',
    confirm: 'تأكيد',
    codesTitle: 'احفظ رموز الاسترداد',
    codesLead: 'كل رمز يعمل مرة واحدة إذا فقدت جهازك. تُعرض الآن فقط. احفظها في مكان آمن.',
    codesCopy: 'كل الرموز، للنسخ',
    download: 'تنزيل الرموز',
    continue: 'متابعة',
    invalid: 'لم يُقبل هذا الرمز. حاول مرة أخرى.',
    expired: 'انتهت صلاحية تسجيل الدخول هذا. سجّل الدخول مجددًا.',
    locked: 'محاولات كثيرة. انتظر بضع دقائق ثم سجّل الدخول مجددًا.',
    unavailable: 'التحقق بخطوتين غير متاح مؤقتًا. يرجى المحاولة بعد قليل.',
    signIn: 'العودة إلى تسجيل الدخول',
  },
} as const;

/**
 * The six-digit code (owner, 1 Dec 2026: "change the field to 6 digits"). One real input, drawn
 * over six boxes: typing moves along the boxes by itself, a pasted or autofilled code (iOS and
 * Android offer \`one-time-code\`) fills all six at once, a screen reader hears one labelled field,
 * and the page still needs no script. Digits run left to right on Arabic pages too.
 */
export const codeField = (label: string, required: boolean): string =>
  `<div class="field otp-field">
      <label for="code">${escape(label)}${required ? '<span class="req" aria-hidden="true">*</span>' : ''}</label>
      <div class="otp">
        <div class="cells" aria-hidden="true"><span></span><span></span><span></span><span></span><span></span><span></span></div>
        <input id="code" name="code" dir="ltr" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" spellcheck="false"${required ? ' required' : ''} autofocus>
      </div>
    </div>`;

export const mfaPage = (options: MfaPageOptions): string => {
  const copy = COPY[options.language];
  const product = pageProduct(options.product, options.returnTo);
  // Only a named product from the fixed list is carried on, never request text.
  const productField =
    options.product === undefined
      ? ''
      : `
    <input type="hidden" name="product" value="${options.product}">`;
  const productQuery = options.product === undefined ? '' : `&amp;product=${options.product}`;
  const hidden = `<input type="hidden" name="returnTo" value="${escape(options.returnTo)}">
    <input type="hidden" name="lang" value="${options.language}">${productField}`;
  const message = options.error === undefined ? undefined : copy[options.error];
  const terminal = options.error === 'expired' || options.error === 'locked';
  const signInLink = `<p><a class="link" href="/api/auth/login?lang=${options.language}${productQuery}&amp;returnTo=${encodeURIComponent(options.returnTo)}">${escape(copy.signIn)}</a></p>`;

  let title: string;
  let body: string;
  let lead: string | undefined;
  switch (options.state.kind) {
    case 'verify':
      title = copy.verifyTitle;
      body = terminal
        ? signInLink
        : `<form method="post" action="/api/auth/mfa/verify">
    ${hidden}
    ${codeField(copy.code, false)}
    <details class="alt">
      <summary>${escape(copy.useRecovery)}</summary>
      ${field('recoveryCode', copy.recovery, '<input id="recoveryCode" name="recoveryCode" autocomplete="off" spellcheck="false">', false)}
    </details>
    <button type="submit">${escape(copy.verify)}</button>
  </form>`;
      lead = terminal ? undefined : copy.verifyLead;
      break;
    case 'enroll-start':
      title = copy.enrollTitle;
      body = terminal
        ? signInLink
        : `<form method="post" action="/api/auth/mfa/enrollment">
    ${hidden}
    <button type="submit">${escape(copy.start)}</button>
  </form>`;
      lead = terminal
        ? undefined
        : options.reason === 'required'
          ? `${copy.required} ${copy.enrollLead}`
          : copy.enrollLead;
      break;
    case 'enroll-confirm':
      title = copy.enrollTitle;
      lead = copy.enrollLead;
      body = `<div class="field">
    <p class="lead">${escape(copy.scan)}</p>
    ${qrSvg(options.state.uri, copy.scan)}
    <p class="lead">${escape(copy.key)}</p>
    <p class="secret"><code>${escape(options.state.secret.replaceAll(/(.{4})/g, '$1 ').trim())}</code></p>
    <p><a class="link" href="${escape(options.state.uri)}">${escape(copy.link)}</a></p>
  </div>
  <form method="post" action="/api/auth/mfa/enrollment/confirm">
    ${hidden}
    ${codeField(copy.code, true)}
    <button type="submit">${escape(copy.confirm)}</button>
  </form>`;
      break;
    case 'recovery-codes':
      title = copy.codesTitle;
      lead = copy.codesLead;
      // Walkthrough L-4: a way to keep them without retyping. No script runs on this page, so the
      // copy is a read-only text box (select all, copy) and the download a data: link.
      body = `<ul class="codes">${options.state.codes.map((code) => `<li><code>${escape(code)}</code></li>`).join('')}</ul>
  ${field('allCodes', copy.codesCopy, `<textarea id="allCodes" readonly rows="${String(Math.min(options.state.codes.length, 10))}" spellcheck="false" autocomplete="off">${escape(options.state.codes.join('\n'))}</textarea>`, false)}
  <div class="actions">
    <a class="button secondary" download="munaxa-recovery-codes.txt" href="data:text/plain;charset=utf-8,${encodeURIComponent(`${copy.codesTitle}\n\n${options.state.codes.join('\n')}\n`)}">${escape(copy.download)}</a>
    <a class="button" href="${escape(options.state.next)}">${escape(copy.continue)}</a>
  </div>`;
      break;
  }

  const emblem = options.state.kind === 'verify' || options.state.kind === 'enroll-start';
  return frame({
    language: options.language,
    product,
    title,
    body: `    <header${emblem ? ' class="centred"' : ''}>
      ${emblem ? SHIELD : ''}<h1>${escape(title)}</h1>
      ${lead === undefined ? '' : `<p class="lead">${escape(lead)}</p>`}
    </header>
    ${alert('danger', 'alert', message)}
  ${body}`,
  });
};
