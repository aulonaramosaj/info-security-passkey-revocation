// A minimal passkey device in code, so the attacker scenarios can run without a browser.
// It creates P-256 keys and answers WebAuthn create/get requests like a real authenticator.
import crypto from 'crypto';
import { isoBase64URL, isoCBOR } from '@simplewebauthn/server/helpers';

const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
const b64 = (bytes) => isoBase64URL.fromBuffer(new Uint8Array(bytes));

export default class SoftAuthenticator {
  constructor({ origin, rpID }) {
    this.origin = origin;
    this.rpID = rpID;
    this.keys = new Map();
  }

  authData(flags, counter, attestedCredentialData) {
    const head = Buffer.concat([sha256(this.rpID), Buffer.from([flags]), Buffer.alloc(4)]);
    head.writeUInt32BE(counter, 33);
    return attestedCredentialData ? Buffer.concat([head, attestedCredentialData]) : head;
  }

  clientData(type, challenge) {
    return Buffer.from(JSON.stringify({ type, challenge, origin: this.origin }));
  }

  // Answers navigator.credentials.create() with "none" attestation
  create(options) {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = publicKey.export({ format: 'jwk' });
    const credentialId = crypto.randomBytes(16);
    this.keys.set(b64(credentialId), { privateKey, counter: 0, userHandle: options.user.id });

    const coseKey = isoCBOR.encode(new Map([
      [1, 2], [3, -7], [-1, 1],
      [-2, new Uint8Array(Buffer.from(jwk.x, 'base64url'))],
      [-3, new Uint8Array(Buffer.from(jwk.y, 'base64url'))],
    ]));
    const idLength = Buffer.alloc(2);
    idLength.writeUInt16BE(credentialId.length);
    const attested = Buffer.concat([Buffer.alloc(16), idLength, credentialId, Buffer.from(coseKey)]);
    // Flags: user present, user verified, attested credential data included
    const authData = this.authData(0x45, 0, attested);
    const attestationObject = isoCBOR.encode(new Map([
      ['fmt', 'none'], ['attStmt', new Map()], ['authData', new Uint8Array(authData)],
    ]));

    return {
      id: b64(credentialId),
      rawId: b64(credentialId),
      type: 'public-key',
      response: {
        clientDataJSON: b64(this.clientData('webauthn.create', options.challenge)),
        attestationObject: b64(attestationObject),
        transports: ['internal'],
      },
      clientExtensionResults: {},
    };
  }

  // Answers navigator.credentials.get() for one of the stored credentials
  get(options, credentialId) {
    const key = this.keys.get(credentialId);
    key.counter += 1;
    const authData = this.authData(0x05, key.counter);
    const clientDataJSON = this.clientData('webauthn.get', options.challenge);
    const signature = crypto.sign('sha256', Buffer.concat([authData, sha256(clientDataJSON)]), key.privateKey);

    return {
      id: credentialId,
      rawId: credentialId,
      type: 'public-key',
      response: {
        clientDataJSON: b64(clientDataJSON),
        authenticatorData: b64(authData),
        signature: b64(signature),
        userHandle: key.userHandle,
      },
      clientExtensionResults: {},
    };
  }
}
