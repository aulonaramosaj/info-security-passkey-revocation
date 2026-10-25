import crypto from 'crypto';
import Session from './models/Session.js';

export const COOKIE_NAME = 'sid';

const cookieOptions = {
  httpOnly: true,
  sameSite: 'lax',
  secure: process.env.NODE_ENV === 'production',
  path: '/',
};

// Only the hash is stored, so a database leak doesn't give usable cookies
export function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export async function createSession(res, user, authMethod, credentialId) {
  const token = crypto.randomBytes(32).toString('base64url');

  const session = await Session.create({
    userId: user._id,
    tokenHash: hashToken(token),
    authMethod,
    credentialId,
  });

  res.cookie(COOKIE_NAME, token, cookieOptions);
  return session;
}

export function clearSessionCookie(res) {
  res.clearCookie(COOKIE_NAME, cookieOptions);
}
