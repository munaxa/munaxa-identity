import { Controller, Get, NotFoundException, Res } from '@nestjs/common';
import type { Response } from 'express';

import { PasskeyService } from './passkey.service.js';

/** Served outside the `api` prefix (`createApplication`): Android reads it at the domain's root. */
export const ASSET_LINKS_ROUTE = '.well-known/assetlinks.json';
/** WebAuthn related origins, also at the root. */
export const RELATED_ORIGINS_ROUTE = '.well-known/webauthn';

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

  /**
   * `GET /.well-known/webauthn`: the sites, besides Identity's own host, that serve Identity's
   * sign-in pages (the edge routes `work.munaxa.com/api/auth/*` here), so browsers that support
   * related origins let those pages use passkeys made for Identity's host. 404 when there are none.
   */
  @Get(RELATED_ORIGINS_ROUTE)
  public relatedOrigins(@Res() response: Response): void {
    const origins = this.passkeys.relatedOrigins();
    if (origins.length === 0) throw new NotFoundException();
    response.setHeader('cache-control', 'public, max-age=300');
    response.status(200).type('application/json').send(JSON.stringify({ origins }));
  }
}
