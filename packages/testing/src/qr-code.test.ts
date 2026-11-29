import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { mfaPage } from '../../../apps/api/src/ui/mfa.page.js';
import { qrModules, qrSvg } from '../../../apps/api/src/ui/qr-code.js';
import { signInPage } from '../../../apps/api/src/ui/sign-in.page.js';

/**
 * The two-step setup QR code (walkthrough M-15). The fingerprints below are of the module matrix
 * the independent `qrcode` 1.5.4 npm encoder draws for the same text, level M, byte mode and mask:
 * a match means the codes are bit-identical. (Checked when this was written over 264 texts and all
 * eight masks, and every automatically masked code decoded back to its text with `jsqr`.)
 */
const URI =
  'otpauth://totp/Munaxa:principal%40school.example?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Munaxa&algorithm=SHA1&digits=6&period=30';

const fingerprint = (modules: boolean[][]): string =>
  createHash('sha256')
    .update(modules.map((row) => `${row.map((dark) => (dark ? '1' : '0')).join('')}\n`).join(''))
    .digest('hex');

describe('two-step setup QR code', () => {
  it.each([
    [0, '311f20d5e208399a1f5a06676ca0f54a43678637e334c1d9926cf8eea1cdafe6'],
    [5, 'c93576b8a102f10f802e3e04c451adb1afef2e9a2b20272e3afa1e1e8f21b68a'],
  ])('matches an independent encoder bit for bit (mask %i)', (mask, expected) => {
    const modules = qrModules(URI, mask);
    expect(modules).toHaveLength(49); // version 8
    expect(fingerprint(modules)).toBe(expected);
  });

  it('draws the three finder patterns', () => {
    const modules = qrModules(URI);
    const size = modules.length;
    for (const [x, y] of [
      [0, 0],
      [size - 7, 0],
      [0, size - 7],
    ] as const) {
      expect(modules[y]!.slice(x, x + 7)).toEqual(new Array(7).fill(true));
      expect(modules[y + 3]!.slice(x, x + 7)).toEqual([true, false, true, true, true, false, true]);
    }
  });

  it('renders SVG with no style attribute or script, and escapes the label', () => {
    const svg = qrSvg(URI, 'Scan "this" <code>');
    expect(svg.startsWith('<svg')).toBe(true);
    expect(svg).not.toMatch(/style=|<script/);
    expect(svg).toContain('aria-label="Scan &#34;this&#34; &#60;code&#62;"');
  });

  it('refuses text too long for the encoder instead of drawing a wrong code', () => {
    expect(() => qrModules('x'.repeat(300))).toThrow();
  });
});

describe('two-step pages (walkthrough H-2, M-15, L-4)', () => {
  it('shows the QR code beside the setup key', () => {
    const page = mfaPage({
      language: 'en',
      returnTo: '/',
      state: { kind: 'enroll-confirm', secret: 'JBSWY3DPEHPK3PXP', uri: URI },
    });
    expect(page).toContain('<svg class="qr"');
    expect(page).toContain('Scan this code with your authenticator app');
    expect(page).toContain('JBSW Y3DP EHPK 3PXP');
  });

  it('says why when a product sent the person to set it up', () => {
    const page = mfaPage({
      language: 'en',
      returnTo: '/',
      state: { kind: 'enroll-start' },
      reason: 'required',
    });
    expect(page).toContain('Your role needs two-step verification before you can continue.');
  });

  it('lets the recovery codes be copied and downloaded', () => {
    const page = mfaPage({
      language: 'ar',
      returnTo: '/',
      state: { kind: 'recovery-codes', codes: ['aaaa-bbbb', 'cccc-dddd'], next: '/next' },
    });
    expect(page).toContain('<textarea id="allCodes" readonly');
    expect(page).toContain('aaaa-bbbb\ncccc-dddd</textarea>');
    expect(page).toContain('download="munaxa-recovery-codes.txt"');
    expect(page).toContain(encodeURIComponent('aaaa-bbbb\ncccc-dddd'));
  });

  it('tells the person why they are signing in again', () => {
    const page = signInPage({
      language: 'en',
      returnTo: '/',
      organisationRequired: true,
      reason: 'mfa',
    });
    expect(page).toContain('Please sign in again. You will be asked for the code');
  });

  it('does not ask again for an organisation a product already named (walkthrough L-3)', () => {
    const page = signInPage({
      language: 'en',
      returnTo: '/',
      organisationRequired: true,
      organisation: 'munaxa-test-school',
    });
    expect(page).toContain('<input type="hidden" name="organisation" value="munaxa-test-school">');
    expect(page).not.toContain('id="organisation"');
  });
});
