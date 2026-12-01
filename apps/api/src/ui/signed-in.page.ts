/**
 * Where a sign-in lands when no product asked for it (Testing B-1): after setting a password from
 * an invitation or a reset link, or after joining an organisation, the person signs in on Identity
 * itself and no product is waiting for them. Identity owns no page at `/`, so they used to land on
 * "Cannot GET /". This page says they are signed in and sends them back to the product they use.
 *
 * Plain HTML, no script, in the shared frame like every Identity page.
 */

import { type Language, alert, escapeHtml as escape, frame } from './layout.js';

export const SIGNED_IN_PATH = '/api/auth/signed-in';

const COPY = {
  en: {
    title: 'You are signed in',
    lead: 'You are signed in to Munaxa. Go back to the Munaxa app you were using and continue there.',
    organisations: 'Your organisations',
    recoveryCodes: 'Two-step sign-in: recovery codes',
    notSignedIn: 'You are not signed in',
    notSignedInLead: 'Go back to the Munaxa app you were using and sign in there.',
    signIn: 'Sign in',
  },
  ar: {
    title: 'لقد سجّلت الدخول',
    lead: 'لقد سجّلت الدخول إلى Munaxa. ارجع إلى تطبيق Munaxa الذي كنت تستخدمه وتابع من هناك.',
    organisations: 'مؤسساتك',
    recoveryCodes: 'التحقق بخطوتين: رموز الاسترداد',
    notSignedIn: 'لم تسجّل الدخول',
    notSignedInLead: 'ارجع إلى تطبيق Munaxa الذي كنت تستخدمه وسجّل الدخول من هناك.',
    signIn: 'تسجيل الدخول',
  },
} as const;

export const signedInPage = (language: Language, signedIn = true): string => {
  const copy = COPY[language];
  if (!signedIn) {
    return frame({
      language,
      title: copy.notSignedIn,
      body: `  <h1>${escape(copy.notSignedIn)}</h1>
  ${alert('info', 'status', copy.notSignedInLead)}
  <a class="link" href="/api/auth/login?lang=${language}&amp;returnTo=${encodeURIComponent(
    SIGNED_IN_PATH,
  )}">${escape(copy.signIn)}</a>`,
    });
  }
  return frame({
    language,
    title: copy.title,
    body: `  <h1>${escape(copy.title)}</h1>
  ${alert('info', 'status', copy.lead)}
  <div class="links">
  <a class="link" href="/api/auth/organisations?lang=${language}&amp;returnTo=${encodeURIComponent(
    SIGNED_IN_PATH,
  )}">${escape(copy.organisations)}</a>
  <a class="link" href="/api/auth/mfa/recovery-codes?lang=${language}&amp;returnTo=${encodeURIComponent(
    SIGNED_IN_PATH,
  )}">${escape(copy.recoveryCodes)}</a>
  </div>`,
  });
};
