import type { NotificationMessage } from '@munaxa/interfaces';
import type { TenantId, UserId } from '@munaxa/types';
import { describe, expect, it } from 'vitest';

import {
  SesEmailTransport,
  emailTransportFor,
  sendEmail,
  type SesSender,
} from '../../../apps/api/src/delivery/email.js';
import { signInPage } from '../../../apps/api/src/ui/sign-in.page.js';

/**
 * The SES transport, against a stub of the one SES call it makes. What matters: the sender comes
 * from configuration and never from the message, the configuration set is always attached, and a
 * failure is classified (retry or revoke) without the recipient's address ever reaching the result,
 * which ends up in logs and audit payloads.
 */

const RECIPIENT = 'person@example.test';

const message = (overrides: Partial<NotificationMessage> = {}): NotificationMessage => ({
  id: 'mail_1',
  tenantId: 'tenant-1' as TenantId,
  channel: 'email',
  recipient: { userId: 'user-1' as UserId, email: RECIPIENT },
  subject: 'Reset your Munaxa password',
  body: 'Use this link within 30 minutes: https://id.example.test/api/auth/password/reset?org=o&token=t',
  templateId: 'security.password-reset-requested',
  priority: 'critical',
  // A message's metadata must never pick the sender.
  metadata: { from: 'attacker@evil.example' },
  ...overrides,
});

/** The SDK command the transport hands to SES (typed through the transport, so no SDK import here). */
type SendEmailCommand = Parameters<SesSender['send']>[0];

class StubSes implements SesSender {
  public readonly calls: SendEmailCommand[] = [];
  public failWith: unknown[] = [];

  public send(command: SendEmailCommand): Promise<{ MessageId?: string }> {
    this.calls.push(command);
    const failure = this.failWith.shift();
    if (failure !== undefined) return Promise.reject(failure as Error);
    return Promise.resolve({ MessageId: `ses-${String(this.calls.length)}` });
  }
}

const sesError = (name: string, status: number, fault: 'client' | 'server'): Error =>
  Object.assign(new Error(`Email address is not verified: ${RECIPIENT}`), {
    name,
    $fault: fault,
    $metadata: { httpStatusCode: status },
  });

const transport = (client: StubSes, extra: { fromName?: string; configurationSet?: string } = {}) =>
  new SesEmailTransport({
    from: 'no-reply@munaxa.example',
    region: 'eu-central-1',
    configurationSet: 'identity-test',
    client,
    ...extra,
  });

describe('SesEmailTransport', () => {
  it('sends one plain-text message from the configured sender with the configuration set', async () => {
    const client = new StubSes();
    const result = await transport(client, { fromName: 'Munaxa' }).send(message());

    expect(result).toEqual({ delivered: true, providerMessageId: 'ses-1' });
    expect(client.calls).toHaveLength(1);
    const input = client.calls[0]!.input;
    expect(input.FromEmailAddress).toBe('"Munaxa" <no-reply@munaxa.example>');
    expect(input.Destination).toEqual({ ToAddresses: [RECIPIENT] });
    expect(input.ConfigurationSetName).toBe('identity-test');
    expect(input.Content?.Simple?.Subject?.Data).toBe('Reset your Munaxa password');
    expect(input.Content?.Simple?.Body?.Text?.Data).toContain('/api/auth/password/reset?');
    expect(input.Content?.Simple?.Body?.Html).toBeUndefined();
    expect(input.EmailTags).toEqual([
      { Name: 'template', Value: 'security_password-reset-requested' },
    ]);
    expect(JSON.stringify(input)).not.toContain('evil.example');
  });

  it('uses the bare address when there is no display name, and omits an empty configuration set', async () => {
    const client = new StubSes();
    await transport(client, { configurationSet: '' }).send(message({ templateId: undefined }));
    const input = client.calls[0]!.input;
    expect(input.FromEmailAddress).toBe('no-reply@munaxa.example');
    expect(input).not.toHaveProperty('ConfigurationSetName');
    expect(input).not.toHaveProperty('EmailTags');
  });

  it('refuses a message without an address, without calling SES', async () => {
    const client = new StubSes();
    const result = await transport(client).send(message({ recipient: { userId: 'u' as UserId } }));
    expect(result).toEqual({ delivered: false, error: 'ses:NoRecipient', retryable: false });
    expect(client.calls).toHaveLength(0);
  });

  it('calls throttling, server faults and network errors retryable', async () => {
    for (const failure of [
      sesError('TooManyRequestsException', 429, 'client'),
      sesError('InternalFailure', 500, 'server'),
      Object.assign(new Error('socket hang up'), { name: 'Error', code: 'ECONNRESET' }),
      Object.assign(new Error('timed out'), { name: 'TimeoutError' }),
    ]) {
      const client = new StubSes();
      client.failWith = [failure];
      const result = await transport(client).send(message());
      expect(result.delivered).toBe(false);
      expect(result.retryable).toBe(true);
    }
  });

  it('calls a rejected, suppressed or unauthorised send permanent', async () => {
    for (const name of [
      'MessageRejected',
      'MailFromDomainNotVerifiedException',
      'AccountSuspendedException',
      'SendingPausedException',
      'AccessDeniedException',
      'BadRequestException',
    ]) {
      const client = new StubSes();
      client.failWith = [sesError(name, 400, 'client')];
      const result = await transport(client).send(message());
      expect(result).toEqual({ delivered: false, error: `ses:${name}`, retryable: false });
    }
  });

  it('never lets the recipient address or an SES error message into the result', async () => {
    const client = new StubSes();
    client.failWith = [sesError('MessageRejected', 400, 'client')];
    const result = await transport(client).send(message());
    expect(JSON.stringify(result)).not.toContain(RECIPIENT);
    expect(JSON.stringify(result)).not.toContain('not verified');

    const odd = new StubSes();
    odd.failWith = [Object.assign(new Error('x'), { name: `Weird ${RECIPIENT}` })];
    expect((await transport(odd).send(message())).error).toBe('ses:Error');
  });

  it('is retried by sendEmail only while SES says it may help', async () => {
    const client = new StubSes();
    client.failWith = [sesError('TooManyRequestsException', 429, 'client')];
    const result = await sendEmail(transport(client), message(), { retryDelayMs: 1 });
    expect(result.delivered).toBe(true);
    expect(client.calls).toHaveLength(2);

    const rejected = new StubSes();
    rejected.failWith = [sesError('MessageRejected', 400, 'client')];
    await expect(
      sendEmail(transport(rejected), message(), { retryDelayMs: 1 }),
    ).rejects.toMatchObject({
      name: 'EmailDeliveryError',
      reason: 'ses:MessageRejected',
      attempts: 1,
    });
    expect(rejected.calls).toHaveLength(1);
  });

  it('is production-grade and selected by IDENTITY_EMAIL_TRANSPORT=ses', () => {
    const selected = emailTransportFor({
      IDENTITY_EMAIL_TRANSPORT: 'ses',
      IDENTITY_EMAIL_OUTBOX_DIR: '',
      IDENTITY_EMAIL_FROM: 'no-reply@munaxa.example',
      IDENTITY_EMAIL_FROM_NAME: 'Munaxa',
      IDENTITY_EMAIL_SES_REGION: 'eu-central-1',
      IDENTITY_EMAIL_SES_CONFIGURATION_SET: 'identity-test',
    });
    expect(selected).toBeInstanceOf(SesEmailTransport);
    expect(selected?.productionGrade).toBe(true);
    expect(selected?.name).toBe('ses');
  });
});

describe('the sign-in page', () => {
  const page = (passwordRecovery: boolean | undefined, language: 'en' | 'ar' = 'en') =>
    signInPage({ language, returnTo: '/', organisationRequired: false, passwordRecovery });

  it('offers "Forgot your password?" only when recovery can deliver a link', () => {
    expect(page(true)).toContain('href="/api/auth/password/forgot?lang=en"');
    expect(page(true)).toContain('Forgot your password?');
    expect(page(true, 'ar')).toContain('href="/api/auth/password/forgot?lang=ar"');
    expect(page(false)).not.toContain('/api/auth/password/forgot');
    expect(page(undefined)).not.toContain('/api/auth/password/forgot');
  });
});
