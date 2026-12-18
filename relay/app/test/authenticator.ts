import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { isoCBOR } from '@simplewebauthn/server/helpers';

type PublicKeyOptions = {
  challenge: string;
  user?: { id: string };
};

export class SoftwareAuthenticator {
  private readonly keys: { publicKey: KeyObject; privateKey: KeyObject };
  readonly credentialId: Buffer;

  constructor() {
    this.keys = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    this.credentialId = randomBytes(16);
  }

  register(options: PublicKeyOptions, origin: string) {
    const authData = this.authData(origin, true);
    const clientDataJSON = clientData('webauthn.create', options.challenge, origin);
    const attestation = new Map<string, unknown>();
    attestation.set('fmt', 'none');
    attestation.set('attStmt', new Map());
    attestation.set('authData', new Uint8Array(authData));
    return {
      id: this.credentialId.toString('base64url'),
      rawId: this.credentialId.toString('base64url'),
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        attestationObject: Buffer.from(isoCBOR.encode(attestation)).toString('base64url'),
        transports: ['internal'],
      },
    };
  }

  authenticate(options: PublicKeyOptions, origin: string) {
    const authData = this.authData(origin, false);
    const clientDataJSON = clientData('webauthn.get', options.challenge, origin);
    const clientHash = createHash('sha256').update(clientDataJSON).digest();
    const signature = sign('sha256', Buffer.concat([authData, clientHash]), this.keys.privateKey);
    return {
      id: this.credentialId.toString('base64url'),
      rawId: this.credentialId.toString('base64url'),
      type: 'public-key',
      clientExtensionResults: {},
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        authenticatorData: authData.toString('base64url'),
        signature: signature.toString('base64url'),
        userHandle: options.user?.id ?? null,
      },
    };
  }

  private authData(origin: string, attested: boolean): Buffer {
    const rpId = new URL(origin).hostname;
    const header = Buffer.concat([
      createHash('sha256').update(rpId).digest(),
      Buffer.from([attested ? 0x45 : 0x05]),
      Buffer.alloc(4),
    ]);
    if (!attested) return header;
    const cose = coseKey(this.keys.publicKey);
    return Buffer.concat([
      header,
      Buffer.alloc(16),
      Buffer.from([(this.credentialId.length >> 8) & 0xff, this.credentialId.length & 0xff]),
      this.credentialId,
      Buffer.from(cose),
    ]);
  }
}

function coseKey(publicKey: KeyObject): Uint8Array {
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
  const map = new Map<number, number | Uint8Array>();
  map.set(1, 2);
  map.set(3, -7);
  map.set(-1, 1);
  map.set(-2, new Uint8Array(Buffer.from(jwk.x, 'base64url')));
  map.set(-3, new Uint8Array(Buffer.from(jwk.y, 'base64url')));
  return Uint8Array.from(isoCBOR.encode(map));
}

function clientData(type: string, challenge: string, origin: string): Buffer {
  return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
}
