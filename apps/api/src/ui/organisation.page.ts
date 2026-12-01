/**
 * Choosing an organisation (ADR-0010): after a sign-in that named none, and when switching.
 *
 * Plain forms and no script, like every Identity page, drawn in the shared frame. Each organisation
 * is its own one-button form, so choosing is one click and works without JavaScript. Names are the
 * ones Munaxa recorded for the organisation (an operator or product typed them), escaped like every
 * other value on these pages.
 */

import { type Language, alert, escapeHtml as escape, frame } from './layout.js';
import { pageProduct, type Product } from './product.js';

const COPY = {
  en: {
    chooseTitle: 'Choose an organisation',
    chooseLead:
      'Your Munaxa account belongs to more than one organisation. Which one do you want to use now?',
    switchTitle: 'Your organisations',
    switchLead:
      'You can use any organisation you belong to. You are signed in to the one marked current.',
    current: 'current',
    back: 'Back',
    signIn: 'Sign in again',
    notSignedIn: 'You are not signed in.',
  },
  ar: {
    chooseTitle: 'اختر مؤسسة',
    chooseLead: 'ينتمي حسابك في Munaxa إلى أكثر من مؤسسة. أيّها تريد استخدامها الآن؟',
    switchTitle: 'مؤسساتك',
    switchLead:
      'يمكنك استخدام أي مؤسسة تنتمي إليها. أنت مسجّل الدخول في المؤسسة المعلَّمة بالحالية.',
    current: 'الحالية',
    back: 'رجوع',
    signIn: 'تسجيل الدخول مجددًا',
    notSignedIn: 'لم تسجّل الدخول.',
  },
} as const;

export interface OrganisationOption {
  readonly key: string;
  readonly name: string;
  readonly current?: boolean;
}

const hidden = (name: string, value: string): string =>
  `<input type="hidden" name="${name}" value="${escape(value)}">`;

const choices = (
  action: string,
  organisations: readonly OrganisationOption[],
  carry: {
    readonly language: Language;
    readonly returnTo: string;
    readonly product?: Product | undefined;
  },
  currentLabel: string,
): string =>
  organisations
    .map(
      (organisation) => `  <form method="post" action="${action}">
    ${hidden('lang', carry.language)}
    ${hidden('returnTo', carry.returnTo)}${
      carry.product === undefined ? '' : `\n    ${hidden('product', carry.product)}`
    }
    ${hidden('organisation', organisation.key)}
    <button type="submit"${organisation.current === true ? ' class="button secondary" disabled' : ''}>${escape(
      organisation.name,
    )}${organisation.current === true ? ` (${escape(currentLabel)})` : ''}</button>
  </form>`,
    )
    .join('\n');

/** After the password: the person's own organisations, one button each. */
export const chooseOrganisationPage = (options: {
  readonly language: Language;
  readonly returnTo: string;
  readonly product?: Product | undefined;
  readonly organisations: readonly OrganisationOption[];
}): string => {
  const copy = COPY[options.language];
  return frame({
    language: options.language,
    product: pageProduct(options.product, options.returnTo),
    title: copy.chooseTitle,
    body: `  <header>
    <h1>${escape(copy.chooseTitle)}</h1>
    <p class="lead">${escape(copy.chooseLead)}</p>
  </header>
${choices('/api/auth/login/organisation', options.organisations, options, copy.current)}`,
  });
};

/** The switcher: every organisation the signed-in person belongs to. */
export const switchOrganisationPage = (options: {
  readonly language: Language;
  readonly returnTo: string;
  readonly organisations: readonly OrganisationOption[] | undefined;
}): string => {
  const copy = COPY[options.language];
  if (options.organisations === undefined) {
    return frame({
      language: options.language,
      product: pageProduct(undefined, options.returnTo),
      title: copy.switchTitle,
      body: `  <h1>${escape(copy.switchTitle)}</h1>
  ${alert('info', 'status', copy.notSignedIn)}
  <a class="link" href="/api/auth/login?lang=${options.language}&amp;returnTo=${encodeURIComponent(options.returnTo)}">${escape(copy.signIn)}</a>`,
    });
  }
  return frame({
    language: options.language,
    product: pageProduct(undefined, options.returnTo),
    title: copy.switchTitle,
    body: `  <header>
    <h1>${escape(copy.switchTitle)}</h1>
    <p class="lead">${escape(copy.switchLead)}</p>
  </header>
${choices('/api/auth/organisations/switch', options.organisations, options, copy.current)}
  <a class="link" href="${escape(options.returnTo)}">${escape(copy.back)}</a>`,
  });
};
