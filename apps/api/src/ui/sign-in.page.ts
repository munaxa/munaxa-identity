/**
 * The sign-in page, rendered as HTML by the service that owns the credential.
 *
 * **Why not a Next.js application.** The page has one form, no state, no client data fetching and
 * nothing to hydrate. A second deployable unit for it would mean a second container, a second route
 * through the front door and a second place the credential passes through — for a form. Serving it
 * from the service that already owns the password is fewer moving parts *and* a shorter path for
 * the one value that matters.
 *
 * **Why it works without JavaScript.** A plain form post is the most robust thing a login page can
 * be: no script to fail, no fetch to mis-handle, no token ever touched by client code. The endpoint
 * accepts `application/x-www-form-urlencoded` alongside JSON and answers a form post with a
 * redirect, so the browser does what browsers have always done here.
 *
 * There is no password in `localStorage`, no token read by script, and no cookie readable by
 * script — the session is `httpOnly` and the response body carries nothing.
 *
 * It is drawn in the shared Identity frame (`layout.ts`): the Munaxa Docs sign-in layout in the
 * Munaxa Group colours.
 */

import { alert, escapeHtml as escape, field, frame, passwordInput } from './layout.js';
import { PRODUCT_NAMES, pageProduct, productOf, type Product } from './product.js';
import { passkeyScript, signInPasskeyBlock } from './passkeys.page.js';

export interface SignInPageOptions {
  readonly language: 'en' | 'ar';
  readonly returnTo: string;
  /** Present only after a failed attempt. Every credential failure produces the same one. */
  readonly error?:
    | 'invalid'
    | 'locked'
    | 'mfa'
    | 'password-policy'
    | 'unavailable'
    | 'sso'
    | 'too-large'
    | 'choice'
    | 'passkey'
    | 'passkey-invalid'
    | undefined;
  /**
   * Whether this deployment has no default organisation, so a product-named organisation is carried
   * (hidden). The page never shows an organisation box (owner, 1 Dec 2026): the address finds its own
   * account and a person who belongs to several picks one after the password (ADR-0010).
   */
  readonly organisationRequired: boolean;
  /**
   * Prefills the organisation field, when a product sent the person here for a known organisation
   * (Identity as an OIDC provider, ADR-0008). Only ever a validated organisation key shape.
   */
  readonly organisation?: string | undefined;
  /**
   * The product that sent the person here (`?product=work`), so the page says "Munaxa Work" rather
   * than a name staff do not recognise, in that product's colours. Only names in `product.ts`;
   * anything else is no product. Without one, the product behind `returnTo` (an OIDC request).
   */
  readonly product?: SignInProduct | undefined;
  /** Whether company sign-in is enabled on this deployment; adds the "company account" link. */
  readonly companySignIn?: boolean;
  /**
   * Whether self-service password reset can deliver a link on this deployment; adds the "Forgot
   * your password?" link. Off whenever recovery is disabled or has no transport, so the page never
   * offers a route that answers 404 or 503.
   */
  readonly passwordRecovery?: boolean;
  /**
   * `mfa`: a product needs this person signed in with their second factor, and the current sign-in
   * did not use it (walkthrough H-2). Said up front, so signing in again does not look like a loop.
   */
  readonly reason?: 'mfa' | undefined;
  /**
   * Sign in with the organisation, an employee number and the password instead of an address
   * (ADR-0015, `?with=number`). Offered on Munaxa Work's page only, the product that knows staff by
   * their number.
   */
  readonly employeeNumber?: boolean | undefined;
  /**
   * Whether passkeys are on (ADR-0018): the "Sign in with a passkey" button, the browser's passkey
   * suggestion in the address box, and the one script that drives them. The caller must then send
   * `PASSKEY_PAGE_CSP` rather than `PAGE_CSP`.
   */
  readonly passkeys?: boolean | undefined;
}

export type SignInProduct = Product;

/** The products a sign-in page can be titled for. */
export const signInProductOf = productOf;

/** "Munaxa" and the product's name stay in Latin letters in Arabic too (owner rule, 1 Dec 2026). */
const productTitle = (product: Product, language: 'en' | 'ar'): string =>
  language === 'en'
    ? `Sign in to ${PRODUCT_NAMES[product]}`
    : `تسجيل الدخول إلى ${PRODUCT_NAMES[product]}`;

const COPY = {
  en: {
    title: 'Sign in to Munaxa',
    welcome: 'Welcome back',
    lead: 'Use your Munaxa account to continue. Only Munaxa Identity sees your password.',
    identifier: 'Email address',
    password: 'Password',
    submit: 'Sign in',
    choice: 'That took too long. Sign in again.',
    invalid: 'Those details were not accepted. Check them and try again.',
    locked: 'Too many attempts. Wait a few minutes before trying again.',
    mfa: 'This account needs a second factor, which is unavailable on this deployment right now.',
    policy: 'This password must be changed before the account can be used.',
    // Deliberately says nothing about which part is unwell, and deliberately does not blame the
    // person's details — this is the one message on the page that is not about their credentials.
    unavailable: 'Sign-in is temporarily unavailable. Please try again in a moment.',
    or: 'or',
    company: 'Sign in with Microsoft or Google',
    forgot: 'Forgot your password?',
    sso: 'Sign-in with your company account could not be completed. Try again, or ask your administrator.',
    stepUp:
      'Please sign in again. You will be asked for the code from your authenticator app, which this service needs.',
    // Munaxa Work H-2. The details were right; the account holds more access than one browser
    // sign-in can carry. Only an administrator can fix it, so the message says who to ask.
    organisation: 'Organisation',
    organisationHint: 'The short name of your workplace on Munaxa, as your manager gave it to you.',
    employeeNumber: 'Employee number',
    withNumber: 'Sign in with your employee number',
    withEmail: 'Sign in with your email address',
    setupCode: 'First time, or have a setup code from your manager?',
    tooLarge:
      'Your details were accepted, but your account holds more access than a browser sign-in can carry, so you were not signed in. Ask your administrator to review your roles (reference: session too large).',
    passkey:
      'Your organisation asks you to sign in with your passkey: use "Sign in with a passkey". Lost your phone? Ask your HR or administrator.',
    passkeyInvalid: 'That passkey was not accepted. Try again, or sign in with your password.',
  },
  ar: {
    title: 'تسجيل الدخول إلى Munaxa',
    welcome: 'أهلًا بعودتك',
    lead: 'استخدم حساب Munaxa للمتابعة. لا يرى كلمة المرور إلا Munaxa Identity.',
    identifier: 'البريد الإلكتروني',
    password: 'كلمة المرور',
    submit: 'تسجيل الدخول',
    choice: 'استغرق ذلك وقتًا طويلًا. سجّل الدخول مجددًا.',
    invalid: 'لم تُقبل هذه البيانات. تحقّق منها وحاول مرة أخرى.',
    locked: 'محاولات كثيرة. انتظر بضع دقائق قبل المحاولة مجددًا.',
    mfa: 'يحتاج هذا الحساب إلى عامل ثانٍ غير متاح على هذا النشر حاليًا.',
    policy: 'يجب تغيير كلمة المرور قبل استخدام هذا الحساب.',
    unavailable: 'تسجيل الدخول غير متاح مؤقتًا. يرجى المحاولة بعد قليل.',
    or: 'أو',
    company: 'تسجيل الدخول عبر Microsoft أو Google',
    forgot: 'نسيت كلمة المرور؟',
    sso: 'تعذّر إكمال تسجيل الدخول بحساب مؤسستك. حاول مرة أخرى أو تواصل مع المسؤول.',
    stepUp:
      'يرجى تسجيل الدخول مجددًا. سيُطلب منك الرمز من تطبيق المصادقة، وهو ما تحتاجه هذه الخدمة.',
    organisation: 'المؤسسة',
    organisationHint: 'الاسم المختصر لجهة عملك على Munaxa، كما أعطاك إياه مديرك.',
    employeeNumber: 'الرقم الوظيفي',
    withNumber: 'تسجيل الدخول بالرقم الوظيفي',
    withEmail: 'تسجيل الدخول بالبريد الإلكتروني',
    setupCode: 'أول مرة، أو لديك رمز إعداد من مديرك؟',
    tooLarge:
      'قُبلت بياناتك، لكن حسابك يحمل صلاحيات أكثر مما يتّسع له تسجيل الدخول في المتصفح، لذا لم يتم تسجيل دخولك. اطلب من المسؤول مراجعة أدوارك (المرجع: الجلسة كبيرة جدًا).',
    passkey:
      'تطلب مؤسستك تسجيل الدخول بمفتاح المرور: استخدم «تسجيل الدخول بمفتاح المرور». فقدت هاتفك؟ تواصل مع الموارد البشرية أو المسؤول.',
    passkeyInvalid: 'لم يُقبل مفتاح المرور. حاول مرة أخرى أو سجّل الدخول بكلمة المرور.',
  },
} as const;

type Copy = (typeof COPY)[keyof typeof COPY];

const messageFor = (error: SignInPageOptions['error'], copy: Copy): string | undefined => {
  switch (error) {
    // A wrong password, an unknown address and a disabled account all arrive here as `invalid`,
    // and all render the same sentence. Any difference would tell somebody enumerating addresses
    // which ones are real.
    case 'invalid':
      return copy.invalid;
    case 'locked':
      return copy.locked;
    case 'mfa':
      return copy.mfa;
    case 'password-policy':
      return copy.policy;
    case 'unavailable':
      return copy.unavailable;
    case 'sso':
      return copy.sso;
    case 'too-large':
      return copy.tooLarge;
    case 'choice':
      return copy.choice;
    case 'passkey':
      return copy.passkey;
    case 'passkey-invalid':
      return copy.passkeyInvalid;
    default:
      return undefined;
  }
};

const organisationField = (options: SignInPageOptions): string => {
  // Carried even where Identity has a default organisation (Testing's munaxa-group): the link after
  // a new customer admin chooses their password names their organisation, and dropping it signed
  // them in to the default one, where they have no account (Testing, 23 Dec 2026).
  if (options.organisation === undefined) {
    // No box to fill in (owner, 1 Dec 2026: "Work and Docs ask for organisation"). The address
    // finds its own account (`identity_sign_in_home`) and a person who belongs to several
    // organisations picks one after the password (ADR-0010), so the box only ever asked a question
    // the account already answers.
    return '';
  }
  // A product sent the person here for its own organisation (the school code they already typed
  // there): do not ask again (walkthrough L-3). Identity still checks it. `organisation_fixed` lets
  // a failed attempt come back to this same page, organisation still hidden, instead of an empty
  // box the person fills with another organisation (Testing B-3).
  return `<input type="hidden" name="organisation" value="${escape(options.organisation)}"><input type="hidden" name="organisation_fixed" value="1">`;
};

/**
 * The organisation, then the employee number (ADR-0015). The organisation is typed, as the person's
 * manager gave it, or prefilled from the last sign-in on this browser; Identity checks it, and an
 * unknown one is refused exactly like a wrong password.
 */
const numberFields = (options: SignInPageOptions, copy: Copy): string =>
  `<input type="hidden" name="with" value="number">
    ${field(
      'organisation',
      copy.organisation,
      `<input id="organisation" name="organisation" type="text" autocomplete="organization" autocapitalize="none" spellcheck="false" maxlength="128" required${
        options.organisation === undefined
          ? ' autofocus'
          : ` value="${escape(options.organisation)}"`
      } aria-describedby="organisation-hint"><p class="hint" id="organisation-hint">${escape(copy.organisationHint)}</p>`,
      true,
    )}
    ${field(
      'identifier',
      copy.employeeNumber,
      `<input id="identifier" name="identifier" type="text" autocomplete="username" autocapitalize="characters" spellcheck="false" maxlength="64" required${
        options.organisation === undefined ? '' : ' autofocus'
      }>`,
      true,
    )}`;

export const signInPage = (options: SignInPageOptions): string => {
  const copy = COPY[options.language];
  const other = options.language === 'en' ? 'ar' : 'en';
  const product = pageProduct(options.product, options.returnTo);
  const title = product === undefined ? copy.title : productTitle(product, options.language);
  // Employee numbers are Munaxa Work's (ADR-0015): offered on its page only.
  // Staff of Munaxa Work and Munaxa School (drivers, office staff) may have no email (ADR-0015).
  const numberOffered = product === 'work' || product === 'school';
  const byNumber = numberOffered && options.employeeNumber === true;
  const carried = `${options.product === undefined ? '' : `&amp;product=${options.product}`}${
    options.organisation === undefined
      ? ''
      : `&amp;organisation=${encodeURIComponent(options.organisation)}`
  }`;

  return frame({
    language: options.language,
    product,
    title,
    // `returnTo` reaches this from the query string: escaped where it is an attribute, encoded
    // where it is part of a URL.
    languageSwitch: {
      href: `?lang=${other}${byNumber ? '&amp;with=number' : ''}&amp;returnTo=${encodeURIComponent(options.returnTo)}${carried}`,
    },
    body: `    <header>
      <h1>${escape(copy.welcome)}</h1>
      <p class="lead">${escape(copy.lead)}</p>
    </header>
    ${alert('danger', 'alert', messageFor(options.error, copy))}
    ${options.error === undefined && options.reason === 'mfa' ? alert('info', 'status', copy.stepUp) : ''}${
      options.passkeys === true
        ? `
    ${signInPasskeyBlock({
      language: options.language,
      returnTo: options.returnTo,
      product: options.product,
      // Only an organisation the password form would carry too (a product named it).
      organisation: !byNumber && options.organisationRequired ? options.organisation : undefined,
    })}`
        : ''
    }
    <form method="post" action="/api/auth/login">
    <input type="hidden" name="returnTo" value="${escape(options.returnTo)}">
    <input type="hidden" name="lang" value="${options.language}">${
      options.product === undefined
        ? ''
        : `
    <input type="hidden" name="product" value="${options.product}">`
    }
    ${
      byNumber
        ? numberFields(options, copy)
        : `${field(
            'identifier',
            copy.identifier,
            `<input id="identifier" name="identifier" type="email" autocomplete="${
              options.passkeys === true ? 'username webauthn' : 'username'
            }" required autofocus>`,
            true,
          )}`
    }
    ${field(
      'password',
      copy.password,
      passwordInput(
        options.language,
        'id="password" name="password" autocomplete="current-password" required',
      ),
      true,
    )}
    ${byNumber ? '' : organisationField(options)}
    <button type="submit">${escape(copy.submit)}</button>
    </form>${
      numberOffered
        ? `
    <a class="link" href="/api/auth/login?lang=${options.language}${byNumber ? '' : '&amp;with=number'}&amp;returnTo=${encodeURIComponent(options.returnTo)}${carried}">${escape(byNumber ? copy.withEmail : copy.withNumber)}</a>`
        : ''
    }${
      byNumber && options.passwordRecovery === true
        ? `
    <a class="link" href="/api/auth/password/setup-code?lang=${options.language}&amp;product=${product ?? 'work'}${options.organisation === undefined ? '' : `&amp;organisation=${encodeURIComponent(options.organisation)}`}">${escape(copy.setupCode)}</a>`
        : ''
    }${
      options.passwordRecovery === true && !byNumber
        ? `
    <a class="link" href="/api/auth/password/forgot?lang=${options.language}">${escape(copy.forgot)}</a>`
        : ''
    }${
      options.companySignIn === true
        ? `
    <p class="divider">${escape(copy.or)}</p>
    <a class="button secondary" href="/api/auth/sso?lang=${options.language}&amp;returnTo=${encodeURIComponent(options.returnTo)}">${escape(copy.company)}</a>`
        : ''
    }${
      options.passkeys === true
        ? `
    ${passkeyScript()}`
        : ''
    }`,
  });
};
