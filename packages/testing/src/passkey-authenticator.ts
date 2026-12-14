import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';

/**
 * A software passkey for tests (ADR-0018): just enough CBOR, an ES256 key and "none" attestation,
 * answering exactly what a phone's passkey answers to `navigator.credentials.create` and `.get`.
 */

const cborHead = (major: number, length: number): Buffer => {
  if (length < 24) return Buffer.from([(major << 5) | length]);
  if (length < 256) return Buffer.from([(major << 5) | 24, length]);
  const out = Buffer.alloc(3);
  out[0] = (major << 5) | 25;
  out.writeUInt16BE(length, 1);
  return out;
};

type Cbor = number | string | Buffer | Map<Cbor, Cbor>;

const cbor = (value: Cbor): Buffer => {
  if (typeof value === 'number') {
    return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([cborHead(3, bytes.length), bytes]);
  }
  if (Buffer.isBuffer(value)) return Buffer.concat([cborHead(2, value.length), value]);
  const parts: Buffer[] = [cborHead(5, value.size)];
  for (const [key, item] of value) parts.push(cbor(key), cbor(item));
  return Buffer.concat(parts);
};

const b64url = (bytes: Buffer): string => bytes.toString('base64url');
const sha256 = (bytes: Buffer | string): Buffer => createHash('sha256').update(bytes).digest();

export class SoftwareAuthenticator {
  public readonly credentialId = randomBytes(32);
  private readonly key: { privateKey: KeyObject; publicKey: KeyObject } = generateKeyPairSync(
    'ec',
    { namedCurve: 'prime256v1' },
  );
  private userHandle: Buffer | undefined;
  /** The signature counter the next answer carries (0: this authenticator keeps none). */
  public counter = 0;

  /** `origin`: the web origin, or an Android app's `android:apk-key-hash:…`. */
  public constructor(
    private readonly rpId: string,
    private readonly origin: string,
  ) {}

  public get id(): string {
    return b64url(this.credentialId);
  }

  public create(options: { challenge: string; user: { id: string } }): Record<string, unknown> {
    this.userHandle = Buffer.from(options.user.id, 'base64url');
    const jwk = this.key.publicKey.export({ format: 'jwk' });
    const cose = cbor(
      new Map<Cbor, Cbor>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, Buffer.from(jwk.x!, 'base64url')],
        [-3, Buffer.from(jwk.y!, 'base64url')],
      ]),
    );
    const length = Buffer.alloc(2);
    length.writeUInt16BE(this.credentialId.length);
    const authData = Buffer.concat([
      sha256(this.rpId),
      // UP | UV | BE | BS | AT: present, verified, a synced passkey, with credential data.
      Buffer.from([0x01 | 0x04 | 0x08 | 0x10 | 0x40]),
      Buffer.alloc(4),
      Buffer.alloc(16),
      length,
      this.credentialId,
      cose,
    ]);
    const clientData = Buffer.from(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: options.challenge,
        origin: this.origin,
      }),
    );
    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64url(clientData),
        attestationObject: b64url(
          cbor(
            new Map<Cbor, Cbor>([
              ['fmt', 'none'],
              ['attStmt', new Map()],
              ['authData', authData],
            ]),
          ),
        ),
        transports: ['internal', 'hybrid'],
      },
    };
  }

  public get(
    challenge: string,
    origin = this.origin,
    options: { readonly verified?: boolean } = {},
  ): Record<string, unknown> {
    const count = Buffer.alloc(4);
    count.writeUInt32BE(this.counter);
    const authData = Buffer.concat([
      sha256(this.rpId),
      Buffer.from([0x01 | (options.verified === false ? 0 : 0x04) | 0x08 | 0x10]),
      count,
    ]);
    const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
    const signature = sign(
      'sha256',
      Buffer.concat([authData, sha256(clientData)]),
      this.key.privateKey,
    );
    return {
      id: this.id,
      rawId: this.id,
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64url(clientData),
        authenticatorData: b64url(authData),
        signature: b64url(signature),
        ...(this.userHandle === undefined ? {} : { userHandle: b64url(this.userHandle) }),
      },
    };
  }
}
