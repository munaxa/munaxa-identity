/**
 * The six-digit two-step code field: six rounded gray boxes, three, a dash, three (owner,
 * 16 Dec 2026: "keep the 6 boxes rounded gray and put dash - in the middle", and "don't round
 * them with color when start typing").
 *
 * **One real input.** A screen reader hears one labelled field, the phone offers the code from the
 * authenticator or a text (`autocomplete="one-time-code"`), and a pasted code fills all six boxes.
 *
 * **Why a small script now.** With one input, its digits can only sit over evenly spaced boxes, so
 * the wider gap that holds the dash needs the digits drawn into the boxes themselves. The script
 * below does only that: it copies the input's digits into the six boxes, keeps the caret at the
 * end, and takes the digits out of a pasted "123 456". It is allowed by its hash and nothing else
 * (`CODE_PAGE_CSP`): no network, no storage. With no script (or a blocked one) the field falls back
 * to the 1 Dec layout, the same six gray boxes, evenly spaced, typing straight over them.
 *
 * **No colour while typing.** The boxes stay gray when the field has focus; the only cue is a thin
 * caret in the next empty box, in the text colour (and it does not blink with reduced motion).
 */

import { createHash } from 'node:crypto';

import { PAGE_CSP, escapeHtml as escape } from './layout.js';

export const CODE_SCRIPT = `(function () {
  var fields = document.querySelectorAll('.otp');
  for (var f = 0; f < fields.length; f++) {
    (function (otp) {
      var input = otp.querySelector('input');
      var cells = otp.querySelectorAll('.cells span');
      if (!input || cells.length !== 6 || otp.classList.contains('live')) return;
      var draw = function () {
        var digits = input.value.replace(/[^0-9]/g, '').slice(0, 6);
        if (digits !== input.value) input.value = digits;
        for (var k = 0; k < 6; k++) {
          cells[k].textContent = digits.charAt(k);
          if (k === digits.length) cells[k].classList.add('next');
          else cells[k].classList.remove('next');
        }
      };
      var toEnd = function () {
        var end = input.value.length;
        try { input.setSelectionRange(end, end); } catch (e) {}
      };
      input.addEventListener('input', draw);
      input.addEventListener('change', draw);
      input.addEventListener('paste', function (event) {
        var data = event.clipboardData && event.clipboardData.getData('text');
        if (typeof data !== 'string') return;
        event.preventDefault();
        input.value = data.replace(/[^0-9]/g, '').slice(0, 6);
        draw();
        toEnd();
      });
      input.addEventListener('click', toEnd);
      input.addEventListener('focus', function () { setTimeout(toEnd, 0); });
      input.addEventListener('keydown', function (event) {
        if (event.key === 'ArrowLeft' || event.key === 'ArrowRight' || event.key === 'Home' || event.key === 'End') {
          event.preventDefault();
        }
      });
      otp.classList.add('live');
      draw();
    })(fields[f]);
  }
})();`;

/** The page policy, plus exactly {@link CODE_SCRIPT} by its hash. Nothing may be fetched. */
export const CODE_PAGE_CSP = `${PAGE_CSP}; script-src 'sha256-${createHash('sha256')
  .update(CODE_SCRIPT, 'utf8')
  .digest('base64')}'`;

/** Sets {@link CODE_PAGE_CSP} on a response that may carry a code field. */
export const withCodePageCsp = <R extends { setHeader(name: string, value: string): unknown }>(
  response: R,
): R => {
  response.setHeader('content-security-policy', CODE_PAGE_CSP);
  return response;
};

/**
 * The field itself. Digits run left to right on Arabic pages too. The dash is drawn, not read:
 * the code is still typed, pasted and sent as six digits.
 */
export const codeField = (label: string, required: boolean): string =>
  `<div class="field otp-field">
      <label for="code">${escape(label)}${required ? '<span class="req" aria-hidden="true">*</span>' : ''}</label>
      <div class="otp">
        <div class="cells" aria-hidden="true"><span></span><span></span><span></span><i class="dash"></i><span></span><span></span><span></span></div>
        <input id="code" name="code" dir="ltr" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" spellcheck="false"${required ? ' required' : ''} autofocus>
      </div>
    </div>
    <script>${CODE_SCRIPT}</script>`;
