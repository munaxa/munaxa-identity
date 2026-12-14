import { Controller, Get, NotFoundException, Res } from '@nestjs/common';
import type { Response } from 'express';

import { PasskeyService } from './passkey.service.js';

/** Served outside the `api` prefix (`createApplication`): Android reads it at the domain's root. */
export const ASSET_LINKS_ROUTE = '.well-known/assetlinks.json';

/**
 * `GET /.well-known/assetlinks.json` on Identity's host (ADR-0018): the Digital Asset Links
 * statement that lets Munaxa's Android apps, by package name and signing key, use the passkeys made
 * for this host. Public by design, as every site's is. 404 while passkeys are off or no app is
 * configured (`IDENTITY_PASSKEY_ANDROID_APPS`).
 */
@Controller()
export class AssetLinksController {
  public constructor(private readonly passkeys: PasskeyService) {}

  @Get(ASSET_LINKS_ROUTE)
  public assetLinks(@Res() response: Response): void {
    const statements = this.passkeys.assetLinks();
    if (statements.length === 0) throw new NotFoundException();
    response.setHeader('cache-control', 'public, max-age=300');
    response.status(200).type('application/json').send(JSON.stringify(statements));
  }
}
