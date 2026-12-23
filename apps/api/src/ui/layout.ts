/**
 * The one frame every Identity page is drawn in: sign-in, second factor and password recovery.
 *
 * **Daylight split (owner, 14 Dec 2026).** A light page in two halves: a brand side, washed in the
 * product's pale accent, with its lockup, one line about the product and a large faint Munaxa mark
 * (always on the right, in Arabic too: owner); and a white side with the form and nothing around
 * it. On a phone the brand side becomes a short band above the form. The controls a reader may need
 * *before* signing in (the language) sit at the top of the form side, and a line under the form
 * says that access is audited. These pages are the front door of every product (Munaxa Control's
 * operator console, Docs, Work, School), so they all take this layout.
 *
 * **Whose colours.** A page a product sent the person to (`product.ts`: School, Work or Docs) is
 * drawn in that product's palette with its lockup, so leaving the app for its sign-in does not
 * look like arriving somewhere else (owner, 1 Dec 2026). Any other page is the Munaxa Group's: the
 * front door belongs to the company. Every value below is copied from `@munaxa/platform`
 * `themes/<group|school|work|docs>/palette.css` and `themes/base/base.css`; change them there
 * first. All the palettes are in the one stylesheet, chosen by `data-product` on `<html>`, so the
 * page's Content-Security-Policy still names exactly one stylesheet hash.
 *
 * **Why still no script and no external file.** The page is served by the service that owns the
 * credential and must work with no JavaScript and nothing else to load. The styles are inline,
 * there is no web font (the system face), and the marks are data URIs: the corporate symbol from
 * `assets/group/logos/symbol.png`, cropped to its artwork and reduced to 91x60 px, and the same
 * artwork as a mask (`shield.ts`) for the faint mark, coloured by the palette.
 * The corporate identity has no lockup, so the wordmark is set as text beside it, which is what
 * the platform's own brand module tells corporate surfaces to do.
 *
 * **No theme toggle.** The colour scheme follows the device (`prefers-color-scheme`), which needs
 * no script.
 */

import { createHash } from 'node:crypto';

import { LOCKUPS } from './lockups.js';
import { PRODUCT_NAMES, type Product } from './product.js';
import { PRODUCT_LOOK_DARK, PRODUCT_LOOK_LIGHT } from './product-look.generated.js';
import { SHIELD_MARK_MASK } from './shield.js';
import { WATERMARK_MASK } from './watermark.js';

export type Language = 'en' | 'ar';

export const escapeHtml = (value: string): string =>
  value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#x27;');

/** The Munaxa Group symbol, 91x60 px, 32-colour PNG. sha256 of the bytes: c974f894…f8ed033. */
const SYMBOL =
  'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAFsAAAA8CAMAAAA+GTZJAAAAYFBMVEVFUHWXmqYjI3xpcYxMV3ldZoRxd5Hd19MJb28AAP9QWnsbNj86R257gZeKj6MA//9bY4RXX3t9gpi5ucIjMl8+SnF/f/8qOWYAAAA3RG9VVVX///1VVap/f39IVHdNWHqiKmfQAAAAIHRSTlPwIgNdmpUsDwIBdgTXUUYB2BcxHf+vAv4A/AMDAwLMr4Qed5QAAAPmSURBVHjanZjrdqwoEIU3qK2edHeSk5kRRPH933K42a1Sha74K1nVbD+LugEU88xKiWqxGkvVhv+OVlM1FrCNNxtSAoz0qNoGevCPRmUO4rNTttqbtXZmRhyc9N+4Nqp/iZ34rISzvs1LS4qDccjtvTSKy/dqqcR92D56MdNV7VkK7BejcZ+Snn5s7bB/dKOmi9qTqvV+MXB7rZaqOVidXWTbTWs7d2aLh2UF/1Q3ZGYHLi9pS1Vn0gNM2i+pqvzNgzWXfOK8TSzWIjlFmmUgzFUOjiveDtx1dIpRLWH14Be0R8rbPknW7bpR0h58OtWe1EIuHtYw/Ka1beYU5Ng3TWvHOPtUh9h/pUAGnmsb0NJrnEljaXsGjiz+KgbbgYeyIdUf5t3iAH7U7oxltWOcGXqvfVV51wVK+6OAPQz3tu9DajHit734XruXbUE6gc/Mbm7qAqXtfFnUdh7vmZqQPD5y2jzREfySx3FapPYeD5k9FsBnWpvlycGZ/NL1NgyxS0lf9DV0EXyO4PocHLsi9eVngmdVncX4f+zGbMG32nPz9Ux/i4VTt8njDf0D/LzBsfX2w+/nJCa/msuhs1DZNLetv12xuE1i9t1pZhPUxVn0+MKkgPApkMfgd6opcymNdOj4PPifFzh2M55qxVO0KmTAh7Lcdo0FcBcqvTlqT8o8FgBuzhFpbPsd+KsrYxOB6/SI2EJYsqUMjjaB4yVdYW267vEz2MSSXQTH6pD9D5199GT6d+BxTEraxyaoren9C1HoXuMZOJguGewdU+90cwk8aBvZIv9u6RZ/ay5BpsK4kcChmOrg3l2od4v7psKY5AbTPmqTO46nEgWyUEtZMwI4greJeHDf1fnV/9KL40GBjSS0UXsiy1LUntSDHjxRBg8eRxh3+J7dkVXFJfBaVWq2zBt4bNDbEZPqiV96vIORdAYsKXE7phymtstGkgMHMzfoR2p8E9skhE+QEjjovNbLq8Kz4LF7dVyMW+dv8ps250UOXMfM5qvlA/QnbY+Ls6JHinTCkRx4DRq77bYHoAeY5iZVAdwC+vTMNdIedw7/UAWPA3fykDvvT26kx91+f0Qz6dd/gAvzPweetLnxV+N+Ov6z4OskwoAvsCdDdAoV4vv035WB9LiukBeT+ojNgL9P8CS4FvjBOTZ5YN0Gk1SUGdlJtKauh3Lw3dmG+C5rOoxmnz1WdJ/kxVudF+jthhwm07twNbZXoj67eEqBtl29iP213bgXtze//+4njjzdMuqGkw4zzCuHdXO8jfQn6rXsOJnWOxZhpBf++tOddYRipcMcU/lB1/3ux991HG8C3uYk8z/xKNfsHzHiDgAAAABJRU5ErkJggg==';

const FRAME_COPY = {
  en: {
    dir: 'ltr',
    audited: 'Access is logged to the audit trail.',
    brand: 'Munaxa',
    tagline: {
      work: 'Your people, pay and time in one place.',
      school: 'Your school day, from the first bell to the last.',
      docs: 'Your documents, approved and in order.',
      group: 'One account for every Munaxa app.',
    },
  },
  // "Munaxa" is never translated or transliterated (owner rule, 1 Dec 2026).
  ar: {
    dir: 'rtl',
    audited: 'يُسجَّل كل دخول في سجل التدقيق.',
    brand: 'Munaxa',
    tagline: {
      work: 'موظفوك ورواتبهم وأوقاتهم في مكان واحد.',
      school: 'يومك المدرسي، من الجرس الأول حتى الأخير.',
      docs: 'مستنداتك، معتمدة ومنظّمة.',
      group: 'حساب واحد لكل تطبيقات Munaxa.',
    },
  },
} as const;

/**
 * Group palette (light), base geometry, and the dark scheme. School's colours come from
 * `@munaxa/platform` through `product-look.generated.ts`; Work and Docs are still written here.
 */
const STYLES = `
  :root { color-scheme: light;
    --background: #f2f4f7; --foreground: #101828; --card: #ffffff;
    --primary: #2b3a67; --primary-hover: #3c4e85; --primary-foreground: #ffffff; --link: #2b3a67;
    --muted-foreground: #667085; --border: #e4e7ec; --input: #d0d5dd; --ring: #2b3a67;
    --accent: #f4f7fe; --accent-foreground: #2b3a67;
    --destructive: #ef4444; --destructive-strong: #c70f22; --info: #0ea5e9;
    --shadow-tint: 31 43 77; --symbol-ground: transparent; --symbol-pad: 0; }
  @media (prefers-color-scheme: dark) {
    :root { color-scheme: dark;
      --background: #0a0f1a; --foreground: #fafbfc; --card: #101828;
      --primary: #7e93c9; --primary-hover: #9babd5; --primary-foreground: #101828; --link: #9babd5;
      --muted-foreground: #98a2b3; --border: rgb(255 255 255 / .12); --input: rgb(255 255 255 / .16);
      --ring: #7e93c9; --accent: #1d2939; --accent-foreground: #fafbfc;
      --destructive-strong: #ff5f5b; --shadow-tint: 0 0 0; --symbol-ground: #ffffff; --symbol-pad: 3px 4px; }
  }
  ${PRODUCT_LOOK_LIGHT}
  :root[data-product="work"] { --primary: #6e1e43; --primary-hover: #8c2c58; --primary-foreground: #ffffff;
    --link: #6e1e43; --ring: #6e1e43; --accent: #fff3f7; --accent-foreground: #6e1e43; --shadow-tint: 81 21 49; }
  :root[data-product="docs"] { --background: #f3f5f2; --primary: #6b8e62; --primary-hover: #56774d;
    --primary-foreground: #101828; --link: #43613c; --ring: #6b8e62; --accent: #f4f8f3; --accent-foreground: #334b2c;
    --shadow-tint: 36 54 31; }
  @media (prefers-color-scheme: dark) {
    ${PRODUCT_LOOK_DARK}
    :root[data-product="work"] { --primary: #d27499; --primary-hover: #de95b0; --primary-foreground: #101828;
      --link: #de95b0; --ring: #d27499; --accent: #1d2939; --accent-foreground: #fafbfc; --shadow-tint: 0 0 0; }
    :root[data-product="docs"] { --background: #0a0f1a; --primary: #85a37e; --primary-hover: #a1b79b;
      --primary-foreground: #101828; --link: #85a37e; --ring: #85a37e; --accent: #1d2939; --accent-foreground: #fafbfc;
      --shadow-tint: 0 0 0; }
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; }
  body { min-height: 100vh; min-height: 100dvh; display: grid; grid-template-columns: minmax(0, 1.05fr) minmax(0, 1fr);
         background: var(--card); color: var(--foreground);
         font: 16px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, Tahoma, "Noto Sans Arabic", sans-serif;
         -webkit-font-smoothing: antialiased; }
  .side { position: relative; overflow: hidden; display: flex; flex-direction: column; padding: 3rem 4rem 5rem;
          background: linear-gradient(160deg, var(--accent) 0%, var(--card) 72%); }
  .side .mark { position: absolute; right: -8rem; top: 7rem; width: 36rem; height: 24rem; opacity: .07;
                background: var(--primary); -webkit-mask: url(${WATERMARK_MASK}) center / contain no-repeat;
                mask: url(${WATERMARK_MASK}) center / contain no-repeat; }
  .side p { position: relative; margin: auto 0 0; max-width: 32rem; font-size: 2.75rem; line-height: 1.12;
            letter-spacing: -.02em; font-weight: 700; color: var(--accent-foreground); }
  .pane { display: flex; flex-direction: column; min-width: 0; }
  .top { display: flex; justify-content: flex-end; gap: .375rem; padding: 2rem 4rem 0; min-height: 4rem; }
  .chip { display: inline-flex; align-items: center; height: 2.125rem; padding: 0 .875rem; border-radius: 999px;
          border: 1px solid var(--border); background: var(--card); color: var(--foreground);
          font-size: .875rem; font-weight: 500; text-decoration: none; }
  .chip:hover { background: var(--accent); color: var(--accent-foreground); }
  main { flex: 1; display: flex; align-items: center; justify-content: center; padding: 1.5rem 4rem; }
  .card { width: 100%; max-width: 400px; display: flex; flex-direction: column; gap: 1.5rem; }
  .brand { display: flex; align-items: center; gap: .625rem; height: 30px; }
  .brand img { box-sizing: content-box; height: 26px; width: auto; display: block; padding: var(--symbol-pad); border-radius: 6px;
               background: var(--symbol-ground); }
  .brand span { font-size: 1.625rem; font-weight: 800; letter-spacing: -.03em; line-height: 1; direction: ltr; }
  .brand b { color: var(--primary); }
  .lockup { display: flex; align-items: center; height: 32px; }
  .lockup img { height: 32px; width: auto; display: block; }
  .side .lockup { height: 40px; } .side .lockup img { height: 40px; }
  .lockup .on-dark { display: none; }
  @media (prefers-color-scheme: dark) { .lockup .on-light { display: none; } .lockup .on-dark { display: block; } }
  header { display: flex; flex-direction: column; gap: .5rem; }
  h1 { font-size: 2rem; line-height: 2.5rem; font-weight: 700; letter-spacing: -.02em; margin: 0; }
  p { margin: 0; }
  .lead { color: var(--muted-foreground); font-size: .9375rem; }
  .hint { color: var(--muted-foreground); font-size: .8125rem; margin: 0; }
  form { display: flex; flex-direction: column; gap: 1.125rem; margin: 0; }
  .field { display: flex; flex-direction: column; gap: .375rem; }
  label { font-size: .875rem; font-weight: 500; line-height: 1.25rem; color: var(--foreground); }
  label .req { color: var(--destructive); margin-inline-start: .125rem; }
  input { width: 100%; height: 3rem; padding: 0 .875rem; font: inherit; font-size: .9375rem;
          color: var(--foreground); background: transparent; border: 1px solid var(--input); border-radius: .625rem;
          box-shadow: 0 1px 2px 0 rgb(16 24 40 / .05); }
  input:focus { outline: none; border-color: var(--ring); box-shadow: 0 0 0 4px rgb(var(--shadow-tint) / .14); }
  .pw { position: relative; }
  .pw input { padding-inline-end: 3rem; }
  .pw .reveal { position: absolute; inset-block: 0; inset-inline-end: .25rem; margin: auto 0; width: 2.5rem; height: 2.5rem;
                padding: 0; border-radius: .5rem; background: none; color: var(--muted-foreground); box-shadow: none; }
  .pw .reveal:hover { background: none; color: var(--foreground); }
  .pw .reveal[hidden] { display: none; }
  .pw .reveal .shut { display: none; }
  .pw .reveal[aria-pressed="true"] .open { display: none; }
  .pw .reveal[aria-pressed="true"] .shut { display: inline; }
  input:focus-visible, .button:focus-visible, button:focus-visible, a:focus-visible {
          outline: 2px solid var(--ring); outline-offset: 2px; }
  button, .button { display: inline-flex; align-items: center; justify-content: center; width: 100%; height: 3rem;
          padding: 0 1rem; font: inherit; font-size: .9375rem; font-weight: 600; cursor: pointer; text-decoration: none;
          border: 0; border-radius: .625rem; background: var(--primary); color: var(--primary-foreground); }
  button:hover, .button:hover { background: var(--primary-hover); }
  .button.secondary { background: transparent; color: var(--foreground); border: 1px solid var(--input); }
  .button.secondary:hover { background: var(--background); }
  .divider { display: flex; align-items: center; gap: .75rem; font-size: .75rem; color: var(--muted-foreground); }
  .divider::before, .divider::after { content: ""; flex: 1; border-top: 1px solid var(--border); }
  .alert { padding: 1rem; font-size: .875rem; border-radius: .5rem; border: 1px solid; }
  .alert.danger { border-color: rgb(239 68 68 / .3); background: rgb(239 68 68 / .1); }
  .alert.info { border-color: rgb(14 165 233 / .3); background: rgb(14 165 233 / .1); }
  .link { font-size: .875rem; font-weight: 500; color: var(--link); text-decoration: none; text-align: center; }
  .link:hover { text-decoration: underline; text-underline-offset: 3px; }
  .links { display: flex; flex-direction: column; gap: .5rem; }
  .secret code, .codes code { font-size: 1.05rem; letter-spacing: .05em; word-break: break-all; direction: ltr; }
  .secret { padding: .75rem; border-radius: .5rem; background: var(--background); }
  .codes { columns: 2; margin: 0; padding-inline-start: 1.25rem; }
  .qr { display: block; margin: .5rem auto; max-width: 100%; height: auto; border: 1px solid var(--input); border-radius: .5rem; }
  .actions { display: flex; flex-direction: column; gap: .5rem; }
  .audited { margin: 0 0 1.5rem; text-align: center; font-size: .75rem; color: var(--muted-foreground); }
  .shield { position: relative; width: 56px; height: 56px; margin: 0 0 .75rem; border-radius: 16px;
            background: var(--accent); }
  .shield svg { display: none; }
  .shield i { position: absolute; left: 50%; top: 50%; width: 30px; height: 20px; transform: translate(-50%, -50%);
              background: var(--primary);
              -webkit-mask: url(${SHIELD_MARK_MASK}) center / contain no-repeat;
              mask: url(${SHIELD_MARK_MASK}) center / contain no-repeat; }
  header.centred { align-items: flex-start; text-align: start; }
  .otp-field { container-type: inline-size; }
  /* Two-step code (owner, 16 Dec 2026): six rounded gray boxes, a dash between the third and the
     fourth, and no coloured ring when typing starts. Without the script (code-field.ts) the boxes
     sit evenly and the digits are typed straight over them; with it (.live) the dash appears and
     the digits are drawn inside the boxes. */
  .otp { --gap: .625rem; --dash: 1.25rem; --cell: min(3.25rem, calc((100cqw - 5 * var(--gap)) / 6));
         --cell-bg: #eef0f3; position: relative; direction: ltr;
         width: calc(6 * var(--cell) + 5 * var(--gap)); height: 3.75rem; overflow: clip; }
  .otp .cells { position: absolute; inset: 0; display: flex; align-items: stretch; gap: var(--gap); pointer-events: none; }
  .otp .cells span { position: relative; display: flex; align-items: center; justify-content: center;
                     flex: 0 0 var(--cell); border: 0; border-radius: .875rem; background: var(--cell-bg);
                     color: var(--foreground); font: 600 1.5rem/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .otp .cells .dash { display: none; }
  .otp input { position: absolute; top: 0; left: 0; width: calc(100% + var(--cell) + var(--gap)); height: 100%;
               padding: 0 0 0 calc((var(--cell) - 1ch) / 2); border: 0; border-radius: 0; background: transparent;
               box-shadow: none; outline: none; color: var(--foreground);
               font: 600 1.375rem/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
               letter-spacing: calc(var(--cell) + var(--gap) - 1ch); }
  .otp input:focus, .otp input:focus-visible { border: 0; box-shadow: none; outline: none; }
  .otp.live { --cell: min(3.25rem, calc((100cqw - 6 * var(--gap) - var(--dash)) / 6));
              width: calc(6 * var(--cell) + 6 * var(--gap) + var(--dash)); }
  .otp.live .cells .dash { display: block; flex: 0 0 var(--dash); align-self: center; height: 2px;
                           border-radius: 1px; background: var(--muted-foreground); }
  .otp.live input { width: 100%; padding: 0; letter-spacing: normal; color: transparent; caret-color: transparent;
                    -webkit-text-fill-color: transparent; }
  .otp.live input::selection { background: transparent; }
  .otp.live:focus-within .cells span.next::after { content: ""; width: 2px; height: 1.5rem; border-radius: 1px;
                                                   background: var(--foreground); animation: otp-caret 1s steps(1) infinite; }
  @keyframes otp-caret { 50% { opacity: 0; } }
  @media (prefers-reduced-motion: reduce) { .otp.live:focus-within .cells span.next::after { animation: none; } }
  @media (prefers-color-scheme: dark) { .otp { --cell-bg: rgb(255 255 255 / .08); } }
  details.alt summary { cursor: pointer; font-size: .875rem; font-weight: 500; color: var(--link); }
  details.alt[open] summary { margin-bottom: .75rem; }
  .side .lockup, .side .brand { position: relative; }
  @media (max-width: 960px) {
    body { display: flex; flex-direction: column; }
    .side { padding: 1.5rem 1.5rem 1.75rem; }
    .side .lockup { height: 32px; } .side .lockup img { height: 32px; }
    .side .mark { width: 15rem; height: 10rem; top: .5rem; right: -4rem; }
    .side p { margin-top: .875rem; font-size: 1rem; line-height: 1.5rem; font-weight: 500; max-width: 17rem; }
    .pane { flex: 1; }
    .top { position: absolute; top: 0; inset-inline-end: 0; padding: 1.25rem 1.25rem 0; min-height: 0; }
    main { align-items: flex-start; padding: 1.75rem 1.5rem 1.5rem; }
  }
  @media (max-width: 960px) and (min-width: 600px) { main { padding-top: 3rem; } }
  [hidden] { display: none !important; }
  .pk-icon { margin-inline-end: .5rem; flex: none; }
  .pk-badge { display: flex; align-items: center; justify-content: center; width: 4rem; height: 4rem; margin: 0 auto .75rem;
              border-radius: 1rem; color: var(--primary); background: color-mix(in srgb, var(--primary) 12%, transparent); }
  .pk-badge .pk-icon { margin: 0; }
  .pk-list { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: .5rem; }
  .pk-item { display: flex; align-items: center; gap: .75rem; padding: .75rem; border: 1px solid var(--border); border-radius: .5rem; }
  .pk-mark { display: flex; align-items: center; justify-content: center; width: 2.25rem; height: 2.25rem; flex: none;
             border-radius: .625rem; color: var(--primary); background: color-mix(in srgb, var(--primary) 10%, transparent); }
  .pk-mark .pk-icon { margin: 0; }
  .pk-text { display: flex; flex-direction: column; gap: .125rem; min-width: 0; flex: 1; }
  .pk-text b { font-size: .875rem; font-weight: 600; overflow-wrap: anywhere; }
  .pk-text small { font-size: .75rem; color: var(--muted-foreground); }
  .pk-remove { margin-inline-start: auto; }
  .link-button { width: auto; height: auto; padding: 0; background: none; color: var(--link); font-size: .8125rem;
                 text-decoration: underline; text-underline-offset: 3px; }
  .link-button:hover { background: none; }
  .pk-state { display: flex; flex-direction: column; gap: .125rem; padding: .75rem; border-radius: .5rem;
              background: var(--background); font-size: .8125rem; }
`;

const PAGE_CSP_BASE = `default-src 'none'; style-src 'sha256-${createHash('sha256')
  .update(STYLES, 'utf8')
  .digest('base64')}'; img-src data:; frame-ancestors 'none'; base-uri 'none'`;

/**
 * The eye button beside a password box (owner, 23 Dec 2026: "eye icon in password field to show
 * the password"). The only script every page may run, allowed by its hash: it shows the buttons
 * (hidden without script, so the page still works without one) and switches its own box between
 * hidden and shown text. Nothing is read, stored or sent.
 */
export const REVEAL_SCRIPT = `(function () {
  var buttons = document.querySelectorAll('.pw .reveal');
  for (var i = 0; i < buttons.length; i++) {
    (function (button) {
      var input = button.parentNode.querySelector('input');
      if (!input) return;
      var show = button.getAttribute('aria-label');
      var hide = button.getAttribute('data-hide');
      button.hidden = false;
      button.addEventListener('click', function () {
        var shown = input.type === 'password';
        input.type = shown ? 'text' : 'password';
        button.setAttribute('aria-pressed', shown ? 'true' : 'false');
        button.setAttribute('aria-label', shown ? hide : show);
        input.focus();
      });
    })(buttons[i]);
  }
})();`;

const hashOf = (script: string): string =>
  `'sha256-${createHash('sha256').update(script, 'utf8').digest('base64')}'`;

/**
 * The page policy with these scripts allowed by their hashes, the eye button's always among them,
 * and any extra directives (`connect-src 'self'` for passkeys). One `script-src`: a browser obeys
 * only the first of two.
 */
export const pageCspWith = (scripts: readonly string[], extra = ''): string =>
  `${PAGE_CSP_BASE}; script-src ${[REVEAL_SCRIPT, ...scripts].map(hashOf).join(' ')}${extra}`;

/**
 * The Content-Security-Policy every page response carries, replacing the edge's API policy.
 *
 * The edge (Platform's `apiOnly` headers) answers every route with `default-src 'none'`, which is
 * right for JSON and wrong for these pages: the browser refused the inline styles and the data-URI
 * mark, and the operator saw an unstyled form (Testing, 26 Nov 2026). This policy opens exactly
 * three things: the one stylesheet below, by its hash rather than `'unsafe-inline'`, `data:` images
 * for the mark, and the eye button's script by its hash. No framing, no `<base>`, and nothing else
 * may load. `form-action` is left as before (not governed by `default-src`).
 */
export const PAGE_CSP = pageCspWith([]);

/** Sets {@link PAGE_CSP} on a response that is about to carry one of these pages. */
export const withPageCsp = <R extends { setHeader(name: string, value: string): unknown }>(
  response: R,
): R => {
  response.setHeader('content-security-policy', PAGE_CSP);
  return response;
};

export interface FrameOptions {
  readonly language: Language;
  readonly title: string;
  /** The card's contents below the brand: heading, message, form, links. Already escaped. */
  readonly body: string;
  /** The other language's version of this same page, when the page has one. */
  readonly languageSwitch?: { readonly href: string } | undefined;
  /** The product that sent the person here (`product.ts`): its colours and lockup. */
  readonly product?: Product | undefined;
}

/** One labelled field, the label above the control as in the platform's `Field`. */
export const field = (id: string, label: string, control: string, required: boolean): string =>
  `<div class="field">
      <label for="${id}">${escapeHtml(label)}${required ? '<span class="req" aria-hidden="true">*</span>' : ''}</label>
      ${control}
    </div>`;

/** A bordered message with a tone, as the platform's `Alert`. */
export const alert = (
  tone: 'danger' | 'info',
  role: 'alert' | 'status',
  text: string | undefined,
): string =>
  text === undefined ? '' : `<p class="alert ${tone}" role="${role}">${escapeHtml(text)}</p>`;

/** The brand at the head of the card: the product's lockup, or the Munaxa Group mark. */
const brandMark = (product: Product | undefined, label: string): string => {
  if (product === undefined) {
    return `<div class="brand" role="img" aria-label="${escapeHtml(label)}"><img src="${SYMBOL}" width="39" height="26" alt=""><span aria-hidden="true">munaxa<b>.</b></span></div>`;
  }
  const lockup = LOCKUPS[product];
  const width = Math.round((lockup.width / lockup.height) * 32);
  // Two images, one per colour scheme: the `munaxa.` wordmark is dark ink on light and white on
  // dark, and no CSS filter recolours one part of the artwork only (platform `ProductLogo`).
  return `<div class="lockup" role="img" aria-label="${escapeHtml(PRODUCT_NAMES[product])}"><img class="on-light" src="${lockup.light}" width="${String(width)}" height="32" alt=""><img class="on-dark" src="${lockup.dark}" width="${String(width)}" height="32" alt=""></div>`;
};

export const frame = (options: FrameOptions): string => {
  const copy = FRAME_COPY[options.language];
  const other = options.language === 'en' ? 'ar' : 'en';
  const switchLink =
    options.languageSwitch === undefined
      ? ''
      : `<a class="chip" href="${options.languageSwitch.href}" lang="${other}" hreflang="${other}">${
          other === 'ar' ? 'العربية' : 'English'
        }</a>`;

  return `<!doctype html>
<html lang="${options.language}" dir="${copy.dir}"${
    options.product === undefined ? '' : ` data-product="${options.product}"`
  }>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="same-origin">
<meta name="color-scheme" content="light dark">
<title>${escapeHtml(options.title)}</title>
<style>${STYLES}</style>
</head>
<body>
<aside class="side">
  ${brandMark(options.product, copy.brand)}
  <span class="mark" aria-hidden="true"></span>
  <p>${escapeHtml(copy.tagline[options.product ?? 'group'])}</p>
</aside>
<div class="pane">
<div class="top">${switchLink}</div>
<main>
  <div class="card">
${options.body}${options.body.includes('class="pw"') ? `\n<script>${REVEAL_SCRIPT}</script>` : ''}
  </div>
</main>
<p class="audited">${escapeHtml(copy.audited)}</p>
</div>
</body>
</html>`;
};

const EYE =
  '<svg class="open" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>' +
  '<svg class="shut" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10.6 5.1A10.4 10.4 0 0 1 12 5c6.5 0 10 7 10 7a17.7 17.7 0 0 1-2.2 3.2M6.6 6.6C3.7 8.4 2 12 2 12s3.5 7 10 7a9.7 9.7 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2M2 2l20 20"/></svg>';

const REVEAL_COPY = {
  en: { show: 'Show password', hide: 'Hide password' },
  ar: { show: 'إظهار كلمة المرور', hide: 'إخفاء كلمة المرور' },
} as const;

/**
 * A password box with the eye button that shows what was typed. `attributes` are the input's own
 * (id, name, autocomplete, required, autofocus), already safe. The button stays hidden until the
 * page's one script ({@link REVEAL_SCRIPT}) runs.
 */
export const passwordInput = (language: Language, attributes: string): string => {
  const copy = REVEAL_COPY[language];
  return `<div class="pw"><input ${attributes} type="password"><button type="button" class="reveal" hidden aria-pressed="false" aria-label="${escapeHtml(copy.show)}" data-hide="${escapeHtml(copy.hide)}">${EYE}</button></div>`;
};
