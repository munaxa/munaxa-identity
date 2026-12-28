/**
 * Passkeys on Identity's own pages (ADR-0018): the "Sign in with a passkey" button on the sign-in
 * page, the one-time offer after a password sign-in, and the person's Passkeys page.
 *
 * **The one script.** A passkey needs the browser's WebAuthn API, so these pages carry a script: one
 * inline script, allowed by its hash and nothing else (`PASSKEY_PAGE_CSP`), that may only call
 * Identity's own origin (`connect-src 'self'`). It reads no cookie and sees no token: it fetches a
 * challenge, hands it to the browser, and posts the browser's signed answer back, as a form field
 * on sign-in (so the server answers with the same redirects as the password form) or as JSON when a
 * passkey is added. Without script, or in a browser without passkeys, everything passkey-shaped
 * stays hidden and the page is exactly the password page it was.
 */

import { alert, pageCspWith, escapeHtml as escape, frame, type Language } from './layout.js';
import { PRODUCT_NAMES, pageProduct, type Product } from './product.js';

export const PASSKEY_SIGN_IN_OPTIONS_PATH = '/api/auth/passkey/options';
export const PASSKEY_SIGN_IN_PATH = '/api/auth/passkey';
export const PASSKEYS_PATH = '/api/auth/passkeys';
export const PASSKEY_REGISTRATION_OPTIONS_PATH = '/api/auth/passkeys/registration/options';
export const PASSKEY_REGISTRATION_PATH = '/api/auth/passkeys/registration';
export const PASSKEY_REMOVE_PATH = '/api/auth/passkeys/remove';
export const PASSKEY_OFFER_PATH = '/api/auth/passkeys/offer';
export const PASSKEY_LATER_PATH = '/api/auth/passkeys/offer/later';

/**
 * Plain ES2017, no framework. Base64url by hand, so it works in browsers older than the WebAuthn
 * JSON helpers (`parseRequestOptionsFromJSON`).
 */
export const PASSKEY_SCRIPT = `(function () {
  'use strict';
  var available = !!(window.PublicKeyCredential && navigator.credentials && window.fetch);
  var all = function (selector) { return Array.prototype.slice.call(document.querySelectorAll(selector)); };
  all(available ? '[data-pk-reveal]' : '[data-pk-fallback]').forEach(function (el) { el.hidden = false; });
  // Every removal asks first (owner rule: a delete always has a confirmation pop-up).
  all('form[data-pk-confirm]').forEach(function (el) {
    el.addEventListener('submit', function (event) {
      if (!window.confirm(el.getAttribute('data-pk-confirm'))) event.preventDefault();
    });
  });
  if (!available) return;
  var fromB64 = function (text) {
    var b = String(text).replace(/-/g, '+').replace(/_/g, '/');
    b += '===='.slice(0, (4 - (b.length % 4)) % 4);
    var raw = atob(b), out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i += 1) out[i] = raw.charCodeAt(i);
    return out.buffer;
  };
  var toB64 = function (buffer) {
    if (!buffer) return undefined;
    var bytes = new Uint8Array(buffer), raw = '';
    for (var i = 0; i < bytes.length; i += 1) raw += String.fromCharCode(bytes[i]);
    return btoa(raw).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  };
  var descriptors = function (list) {
    return (list || []).map(function (d) { return { id: fromB64(d.id), type: d.type, transports: d.transports }; });
  };
  var serialise = function (credential) {
    var r = credential.response, response = { clientDataJSON: toB64(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = toB64(r.attestationObject);
      response.transports = typeof r.getTransports === 'function' ? r.getTransports() : [];
    } else {
      response.authenticatorData = toB64(r.authenticatorData);
      response.signature = toB64(r.signature);
      if (r.userHandle) response.userHandle = toB64(r.userHandle);
    }
    return JSON.stringify({
      id: credential.id, rawId: toB64(credential.rawId), type: credential.type,
      authenticatorAttachment: credential.authenticatorAttachment || undefined,
      clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {},
      response: response
    });
  };
  var post = function (url, body) {
    return fetch(url, {
      method: 'POST', credentials: 'same-origin', cache: 'no-store',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(body || {})
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (json) {
        if (!res.ok) { var e = new Error(json.code || 'failed'); e.code = json.code; throw e; }
        return json;
      });
    });
  };
  var say = function (box, text) { if (box) { box.textContent = text; box.hidden = !text; } };

  // Signing in: the button, and the browser's own suggestion in the username box.
  var form = document.getElementById('pk-signin');
  if (form) {
    var box = document.getElementById('pk-signin-error');
    var field = form.querySelector('input[name="credential"]');
    var pending = null;
    var request = function (mediation) {
      if (pending) pending.abort();
      var control = window.AbortController ? new AbortController() : null;
      pending = control;
      return post(form.getAttribute('data-options')).then(function (json) {
        var o = json.options;
        var publicKey = { challenge: fromB64(o.challenge), rpId: o.rpId, timeout: o.timeout,
          userVerification: o.userVerification, allowCredentials: descriptors(o.allowCredentials) };
        var ask = { publicKey: publicKey };
        if (control) ask.signal = control.signal;
        if (mediation) ask.mediation = mediation;
        return navigator.credentials.get(ask);
      }).then(function (credential) {
        if (!credential) return;
        field.value = serialise(credential);
        form.submit();
      });
    };
    var button = document.getElementById('pk-signin-button');
    if (button) button.addEventListener('click', function () {
      say(box, '');
      button.disabled = true;
      request(null).catch(function (error) {
        if (error && error.name === 'AbortError') return;
        say(box, error && error.name === 'NotAllowedError' ? form.getAttribute('data-cancelled') : form.getAttribute('data-failed'));
      }).then(function () { button.disabled = false; });
    });
    if (PublicKeyCredential.isConditionalMediationAvailable) {
      PublicKeyCredential.isConditionalMediationAvailable().then(function (yes) {
        if (yes) request('conditional').catch(function () { /* the person typed a password instead */ });
      });
    }
  }

  // Adding a passkey: the Passkeys page and the offer after a password sign-in.
  var add = document.getElementById('pk-add');
  if (add) {
    var addBox = document.getElementById('pk-add-error');
    add.addEventListener('click', function () {
      say(addBox, '');
      add.disabled = true;
      var handle;
      post(add.getAttribute('data-options')).then(function (json) {
        handle = json.handle;
        var o = json.options;
        var publicKey = {
          challenge: fromB64(o.challenge), rp: o.rp, timeout: o.timeout, attestation: o.attestation,
          user: { id: fromB64(o.user.id), name: o.user.name, displayName: o.user.displayName },
          pubKeyCredParams: o.pubKeyCredParams, authenticatorSelection: o.authenticatorSelection,
          excludeCredentials: descriptors(o.excludeCredentials), extensions: o.extensions
        };
        return navigator.credentials.create({ publicKey: publicKey });
      }).then(function (credential) {
        return post(add.getAttribute('data-register'), { handle: handle, credential: JSON.parse(serialise(credential)) });
      }).then(function () {
        window.location.assign(add.getAttribute('data-done'));
      }).catch(function (error) {
        add.disabled = false;
        var name = error && error.name, code = error && error.code;
        say(addBox, name === 'InvalidStateError' || code === 'PASSKEY_DUPLICATE'
          ? add.getAttribute('data-duplicate')
          : name === 'NotAllowedError' ? add.getAttribute('data-cancelled')
          : code === 'PASSKEY_CONFIRM_REQUIRED' ? add.getAttribute('data-confirm')
          : add.getAttribute('data-failed'));
      });
    });
  }
})();`;

/** The page policy, plus exactly this script by its hash, allowed to call Identity's own origin. */
export const PASSKEY_PAGE_CSP = pageCspWith([PASSKEY_SCRIPT], "; connect-src 'self'");

export const withPasskeyPageCsp = <R extends { setHeader(name: string, value: string): unknown }>(
  response: R,
): R => {
  response.setHeader('content-security-policy', PASSKEY_PAGE_CSP);
  return response;
};

/** The script element, once per page, at the end of the card. */
export const passkeyScript = (): string => `<script>${PASSKEY_SCRIPT}</script>`;

const ICON =
  '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" class="pk-icon"><circle cx="8" cy="7" r="4"/><path d="M2 21v-1a6 6 0 0 1 9.5-4.9"/><circle cx="17.5" cy="15.5" r="2.5"/><path d="M17.5 18v4M17.5 20.5h2"/></svg>';

const SIGN_IN_COPY = {
  en: {
    button: 'Sign in with a passkey',
    or: 'or use your password',
    cancelled: 'No passkey was used. Try again, or sign in with your password.',
    failed: 'That passkey could not be used here. Try again, or sign in with your password.',
  },
  ar: {
    button: 'تسجيل الدخول بمفتاح المرور',
    or: 'أو استخدم كلمة المرور',
    cancelled: 'لم يُستخدم مفتاح مرور. حاول مرة أخرى أو سجّل الدخول بكلمة المرور.',
    failed: 'تعذّر استخدام مفتاح المرور هنا. حاول مرة أخرى أو سجّل الدخول بكلمة المرور.',
  },
} as const;

/**
 * The sign-in page's passkey button: hidden until the script finds WebAuthn. Its form posts the
 * signed answer with the same `returnTo`, language, product and fixed organisation the password
 * form carries, so the server answers both alike.
 */
export const signInPasskeyBlock = (options: {
  readonly language: Language;
  readonly returnTo: string;
  readonly product?: Product | undefined;
  readonly organisation?: string | undefined;
}): string => {
  const copy = SIGN_IN_COPY[options.language];
  return `<form id="pk-signin" method="post" action="${PASSKEY_SIGN_IN_PATH}" data-options="${PASSKEY_SIGN_IN_OPTIONS_PATH}" data-cancelled="${escape(copy.cancelled)}" data-failed="${escape(copy.failed)}" data-pk-reveal hidden>
    <input type="hidden" name="returnTo" value="${escape(options.returnTo)}">
    <input type="hidden" name="lang" value="${options.language}">${
      options.product === undefined
        ? ''
        : `
    <input type="hidden" name="product" value="${options.product}">`
    }${
      options.organisation === undefined
        ? ''
        : `
    <input type="hidden" name="organisation" value="${escape(options.organisation)}">`
    }
    <input type="hidden" name="credential" value="">
    <p class="alert danger" role="alert" id="pk-signin-error" hidden></p>
    <button type="button" id="pk-signin-button">${ICON}${escape(copy.button)}</button>
    </form>
    <p class="divider" data-pk-reveal hidden>${escape(copy.or)}</p>`;
};

const ADD_COPY = {
  en: {
    cancelled: 'No passkey was added. Try again when you are ready.',
    failed: 'The passkey could not be added. Try again, or use another device.',
    duplicate: 'This device already has a passkey for your account.',
    confirm: 'For your safety, sign in again before adding a passkey.',
  },
  ar: {
    cancelled: 'لم يُضَف مفتاح مرور. حاول مجددًا عندما تكون جاهزًا.',
    failed: 'تعذّرت إضافة مفتاح المرور. حاول مجددًا أو استخدم جهازًا آخر.',
    duplicate: 'لهذا الجهاز مفتاح مرور لحسابك بالفعل.',
    confirm: 'حفاظًا على أمانك، سجّل الدخول مجددًا قبل إضافة مفتاح مرور.',
  },
} as const;

const addButton = (language: Language, label: string, done: string): string => {
  const copy = ADD_COPY[language];
  return `<p class="alert danger" role="alert" id="pk-add-error" hidden></p>
    <button type="button" id="pk-add" data-options="${PASSKEY_REGISTRATION_OPTIONS_PATH}" data-register="${PASSKEY_REGISTRATION_PATH}" data-done="${escape(done)}" data-cancelled="${escape(copy.cancelled)}" data-failed="${escape(copy.failed)}" data-duplicate="${escape(copy.duplicate)}" data-confirm="${escape(copy.confirm)}" data-pk-reveal hidden>${ICON}${escape(label)}</button>`;
};

const OFFER_COPY = {
  en: {
    title: 'Sign in faster next time',
    lead: 'Add a passkey and next time use your fingerprint, face or screen lock instead of typing your password. Your fingerprint never leaves your device.',
    add: 'Add a passkey',
    later: 'Not now',
    note: 'Your password keeps working unless your organisation decides otherwise.',
    unsupported: 'This browser cannot make passkeys. You can add one later from another device.',
    continue: 'Continue',
  },
  ar: {
    title: 'سجّل الدخول أسرع في المرة القادمة',
    lead: 'أضف مفتاح مرور واستخدم في المرة القادمة بصمتك أو وجهك أو قفل الشاشة بدل كتابة كلمة المرور. لا تغادر بصمتك جهازك أبدًا.',
    add: 'إضافة مفتاح مرور',
    later: 'ليس الآن',
    note: 'تبقى كلمة المرور صالحة ما لم تقرّر مؤسستك غير ذلك.',
    unsupported: 'لا يستطيع هذا المتصفح إنشاء مفاتيح مرور. يمكنك إضافة واحد لاحقًا من جهاز آخر.',
    continue: 'متابعة',
  },
} as const;

const BADGE = `<div class="pk-badge" aria-hidden="true">${ICON.replace('width="18" height="18"', 'width="36" height="36"')}</div>`;

/**
 * Asked once on a browser after a password sign-in (owner rule 4): "Add a passkey" or "Not now"
 * (this browser is not asked again for 30 days). A browser that cannot make passkeys is told so and
 * continues.
 */
export const passkeyOfferPage = (options: {
  readonly language: Language;
  readonly returnTo: string;
  readonly product?: Product | undefined;
}): string => {
  const copy = OFFER_COPY[options.language];
  const product = pageProduct(options.product, options.returnTo);
  return frame({
    language: options.language,
    product,
    title: copy.title,
    body: `    <header class="centred">${BADGE}
      <h1>${escape(copy.title)}</h1>
      <p class="lead">${escape(copy.lead)}</p>
    </header>
    <div class="actions">
    ${addButton(options.language, copy.add, options.returnTo)}
    <form method="post" action="${PASSKEY_LATER_PATH}" data-pk-reveal hidden>
      <input type="hidden" name="returnTo" value="${escape(options.returnTo)}">
      <button type="submit" class="button secondary">${escape(copy.later)}</button>
    </form>
    </div>
    <p class="hint" data-pk-reveal hidden>${escape(copy.note)}</p>
    <p class="alert info" role="status" data-pk-fallback hidden>${escape(copy.unsupported)}</p>
    <a class="button secondary" href="${escape(options.returnTo)}" data-pk-fallback hidden>${escape(copy.continue)}</a>
    ${passkeyScript()}`,
  });
};

export interface PasskeyListItem {
  readonly id: string;
  readonly name: string;
  readonly createdAt: Date;
  readonly lastUsedAt: Date | null;
  readonly synced: boolean;
}

const PAGE_COPY = {
  en: {
    title: 'Passkeys',
    lead: 'Sign in with your fingerprint, face or screen lock. A passkey counts as two-step sign-in, so you are not asked for a code.',
    none: 'You have no passkey yet.',
    add: 'Add a passkey',
    remove: 'Remove',
    removeConfirm: (name: string) =>
      `Remove the passkey "${name}"? You will not be able to sign in with it any more.`,
    added: (date: string) => `Added ${date}`,
    used: (date: string) => `last used ${date}`,
    never: 'never used',
    synced: 'synced to your other devices',
    passwordOn: 'Password: on',
    passwordOnBody: 'You can still sign in with your password.',
    passwordOff: 'Password: off',
    passwordOffBody:
      'Your organisation asks you to sign in with a passkey. Keep at least one. Lost your phone? Ask your HR or administrator.',
    confirm:
      'For your safety, adding or removing a passkey needs a recent sign-in. Sign in again, then come back here.',
    signInAgain: 'Sign in again',
    unsupported: 'This browser cannot make passkeys. Add one from your phone or another browser.',
    back: 'Back',
    backTo: (name: string) => `Back to ${name}`,
    removed: 'The passkey was removed.',
    addedNotice: 'Your passkey was added.',
    lastRequired:
      'This is your last passkey and your organisation asks you to sign in with one. Add another before removing it.',
    notFound: 'That passkey was not found.',
  },
  ar: {
    title: 'مفاتيح المرور',
    lead: 'سجّل الدخول ببصمتك أو وجهك أو قفل الشاشة. يُحتسب مفتاح المرور تحققًا بخطوتين، فلا يُطلب منك رمز.',
    none: 'ليس لديك مفتاح مرور بعد.',
    add: 'إضافة مفتاح مرور',
    remove: 'إزالة',
    removeConfirm: (name: string) =>
      `هل تريد إزالة مفتاح المرور "${name}"؟ لن تتمكن من تسجيل الدخول به بعد الآن.`,
    added: (date: string) => `أُضيف في ${date}`,
    used: (date: string) => `آخر استخدام ${date}`,
    never: 'لم يُستخدم بعد',
    synced: 'متزامن مع أجهزتك الأخرى',
    passwordOn: 'كلمة المرور: مفعّلة',
    passwordOnBody: 'ما زال بإمكانك تسجيل الدخول بكلمة المرور.',
    passwordOff: 'كلمة المرور: متوقفة',
    passwordOffBody:
      'تطلب مؤسستك تسجيل الدخول بمفتاح مرور. احتفظ بواحد على الأقل. فقدت هاتفك؟ تواصل مع الموارد البشرية أو المسؤول.',
    confirm:
      'حفاظًا على أمانك، تحتاج إضافة مفتاح مرور أو إزالته إلى تسجيل دخول حديث. سجّل الدخول مجددًا ثم عُد إلى هنا.',
    signInAgain: 'تسجيل الدخول مجددًا',
    unsupported: 'لا يستطيع هذا المتصفح إنشاء مفاتيح مرور. أضف واحدًا من هاتفك أو متصفح آخر.',
    back: 'رجوع',
    backTo: (name: string) => `الرجوع إلى ${name}`,
    removed: 'أُزيل مفتاح المرور.',
    addedNotice: 'أُضيف مفتاح المرور.',
    lastRequired:
      'هذا آخر مفتاح مرور لديك، وتطلب مؤسستك تسجيل الدخول بمفتاح مرور. أضف مفتاحًا آخر قبل إزالته.',
    notFound: 'لم يُعثر على مفتاح المرور.',
  },
} as const;

const day = (date: Date, language: Language): string =>
  date.toLocaleDateString(language === 'ar' ? 'ar-JO' : 'en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'Asia/Amman',
  });

export const passkeysPage = (options: {
  readonly language: Language;
  readonly returnTo: string;
  readonly product?: Product | undefined;
  readonly passkeys: readonly PasskeyListItem[];
  /** Whether this session may add or remove one now (a recent sign-in). */
  readonly recent: boolean;
  /** Whether an organisation of theirs asks them to sign in with a passkey. */
  readonly passwordOff: boolean;
  readonly notice?: 'removed' | 'added' | undefined;
  readonly error?: 'last-required' | 'not-found' | undefined;
  /** The product's own address for "Back", when no page of the product's was given to return to. */
  readonly backTo?: string | undefined;
}): string => {
  const copy = PAGE_COPY[options.language];
  const product = pageProduct(options.product, options.returnTo);
  const here = `${PASSKEYS_PATH}?lang=${options.language}${
    options.product === undefined ? '' : `&product=${options.product}`
  }&returnTo=${encodeURIComponent(options.returnTo)}`;
  const items =
    options.passkeys.length === 0
      ? `<p class="hint">${escape(copy.none)}</p>`
      : `<ul class="pk-list">${options.passkeys
          .map(
            (passkey) =>
              `<li class="pk-item"><span class="pk-mark" aria-hidden="true">${ICON}</span><span class="pk-text"><b>${escape(passkey.name)}</b><small>${escape(
                `${copy.added(day(passkey.createdAt, options.language))} · ${
                  passkey.lastUsedAt === null
                    ? copy.never
                    : copy.used(day(passkey.lastUsedAt, options.language))
                }${passkey.synced ? ` · ${copy.synced}` : ''}`,
              )}</small></span>${
                options.recent
                  ? `<form method="post" action="${PASSKEY_REMOVE_PATH}" class="pk-remove" data-pk-confirm="${escape(copy.removeConfirm(passkey.name))}">
        <input type="hidden" name="id" value="${escape(passkey.id)}">
        <input type="hidden" name="lang" value="${options.language}">${
          options.product === undefined
            ? ''
            : `<input type="hidden" name="product" value="${options.product}">`
        }
        <input type="hidden" name="returnTo" value="${escape(options.returnTo)}">
        <button type="submit" class="link-button">${escape(copy.remove)}</button>
      </form>`
                  : ''
              }</li>`,
          )
          .join('')}</ul>`;
  return frame({
    language: options.language,
    product,
    title: copy.title,
    languageSwitch: {
      href: `${PASSKEYS_PATH}?lang=${options.language === 'en' ? 'ar' : 'en'}${
        options.product === undefined ? '' : `&amp;product=${options.product}`
      }&amp;returnTo=${encodeURIComponent(options.returnTo)}`,
    },
    body: `    <header>
      <h1>${escape(copy.title)}</h1>
      <p class="lead">${escape(copy.lead)}</p>
    </header>
    ${alert('info', 'status', options.notice === 'removed' ? copy.removed : options.notice === 'added' ? copy.addedNotice : undefined)}
    ${alert('danger', 'alert', options.error === 'last-required' ? copy.lastRequired : options.error === 'not-found' ? copy.notFound : undefined)}
    ${items}
    ${
      options.recent
        ? addButton(options.language, copy.add, `${here}&notice=added`)
        : `<p class="alert info" role="status">${escape(copy.confirm)}</p>
    <a class="button" href="/api/auth/login?lang=${options.language}${
      options.product === undefined ? '' : `&amp;product=${options.product}`
    }&amp;returnTo=${encodeURIComponent(here)}">${escape(copy.signInAgain)}</a>`
    }
    <p class="alert info" role="status" data-pk-fallback hidden>${escape(copy.unsupported)}</p>
    <div class="pk-state"><b>${escape(options.passwordOff ? copy.passwordOff : copy.passwordOn)}</b>${escape(
      options.passwordOff ? copy.passwordOffBody : copy.passwordOnBody,
    )}</div>
    <a class="${options.backTo === undefined ? 'link' : 'button secondary'}" href="${escape(options.backTo ?? options.returnTo)}">${escape(
      options.backTo !== undefined && product !== undefined
        ? copy.backTo(PRODUCT_NAMES[product])
        : copy.back,
    )}</a>
    ${passkeyScript()}`,
  });
};
