import express from 'express';
import mongoose from 'mongoose';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import Challenge from '../models/Challenge.js';
import Credential from '../models/Credential.js';
import User from '../models/User.js';
import requireAuth from '../middleware/requireAuth.js';
import { createSession } from '../sessions.js';
import { onPasskeyDeleted } from '../policies.js';

const router = express.Router();

const CHALLENGE_COOKIE = 'webauthn_challenge';
const CHALLENGE_TTL_MS = 5 * 60 * 1000;

const rp = () => ({
  rpID: process.env.RP_ID,
  rpName: process.env.RP_NAME,
  origin: process.env.ORIGIN,
});

async function saveChallenge(res, challenge, purpose, sessionId) {
  const doc = await Challenge.create({
    challenge,
    purpose,
    sessionId,
    expiresAt: new Date(Date.now() + CHALLENGE_TTL_MS),
  });
  res.cookie(CHALLENGE_COOKIE, doc._id.toString(), {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/api/passkeys',
    maxAge: CHALLENGE_TTL_MS,
  });
}

// Deletes the challenge as it is read, so each one can only be used once
async function takeChallenge(req, res, purpose, sessionId) {
  const id = req.cookies[CHALLENGE_COOKIE];
  res.clearCookie(CHALLENGE_COOKIE, { path: '/api/passkeys' });
  if (!mongoose.isValidObjectId(id)) return null;

  const doc = await Challenge.findOneAndDelete({
    _id: id,
    purpose,
    sessionId: sessionId ?? null,
    expiresAt: { $gt: new Date() },
  });
  return doc?.challenge ?? null;
}

router.post('/passkeys/register/options', requireAuth, async (req, res) => {
  const existing = await Credential.find({ userId: req.user._id });

  const options = await generateRegistrationOptions({
    rpName: rp().rpName,
    rpID: rp().rpID,
    userName: req.user.email,
    userID: Buffer.from(req.user._id.toString()),
    excludeCredentials: existing.map((c) => ({ id: c.credentialId, transports: c.transports })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
  });

  await saveChallenge(res, options.challenge, 'registration', req.session._id);
  res.json(options);
});

router.post('/passkeys/register/verify', requireAuth, async (req, res) => {
  const expectedChallenge = await takeChallenge(req, res, 'registration', req.session._id);
  if (!expectedChallenge) {
    return res.status(400).json({ error: 'Passkey setup expired. Please try again.' });
  }

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge,
      expectedOrigin: rp().origin,
      expectedRPID: rp().rpID,
    });
  } catch {
    return res.status(400).json({ error: 'Could not verify the passkey' });
  }
  if (!verification.verified) {
    return res.status(400).json({ error: 'Could not verify the passkey' });
  }

  const { credential } = verification.registrationInfo;
  const saved = await Credential.create({
    userId: req.user._id,
    credentialId: credential.id,
    publicKey: Buffer.from(credential.publicKey),
    counter: credential.counter,
    transports: credential.transports,
    registeredBySessionId: req.session._id,
  });

  res.status(201).json({ id: saved._id, createdAt: saved.createdAt });
});

router.post('/passkeys/login/options', async (req, res) => {
  const options = await generateAuthenticationOptions({
    rpID: rp().rpID,
    userVerification: 'preferred',
  });

  await saveChallenge(res, options.challenge, 'authentication');
  res.json(options);
});

router.post('/passkeys/login/verify', async (req, res) => {
  const expectedChallenge = await takeChallenge(req, res, 'authentication');
  if (!expectedChallenge) {
    return res.status(400).json({ error: 'Passkey sign-in expired. Please try again.' });
  }

  // A deleted passkey is no longer in the database, so it fails here
  const credential = typeof req.body?.id === 'string'
    ? await Credential.findOne({ credentialId: req.body.id })
    : null;
  const user = credential && await User.findById(credential.userId);
  if (!user) {
    return res.status(401).json({ error: 'This passkey is not registered' });
  }

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge,
      expectedOrigin: rp().origin,
      expectedRPID: rp().rpID,
      credential: {
        id: credential.credentialId,
        publicKey: new Uint8Array(credential.publicKey),
        counter: credential.counter,
        transports: credential.transports,
      },
    });
  } catch {
    return res.status(401).json({ error: 'Could not verify the passkey' });
  }
  if (!verification.verified) {
    return res.status(401).json({ error: 'Could not verify the passkey' });
  }

  credential.counter = verification.authenticationInfo.newCounter;
  credential.lastUsedAt = new Date();
  await credential.save();

  await createSession(res, user, 'passkey', credential.credentialId);
  res.json({ id: user._id, email: user.email });
});

router.get('/passkeys', requireAuth, async (req, res) => {
  const credentials = await Credential.find({ userId: req.user._id }).sort({ createdAt: -1 });

  res.json(credentials.map((c) => ({
    id: c._id,
    credentialId: c.credentialId,
    createdAt: c.createdAt,
    lastUsedAt: c.lastUsedAt,
    current: c.credentialId === req.session.credentialId,
  })));
});

// What happens to existing sessions depends on REVOCATION_POLICY
router.delete('/passkeys/:id', requireAuth, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) {
    return res.status(404).json({ error: 'Passkey not found' });
  }

  const deleted = await Credential.findOneAndDelete({ _id: req.params.id, userId: req.user._id });
  if (!deleted) {
    return res.status(404).json({ error: 'Passkey not found' });
  }

  const { sessionsEnded } = await onPasskeyDeleted({
    userId: req.user._id,
    credentialId: deleted.credentialId,
    currentSessionId: req.session._id,
  });
  res.json({ ok: true, sessionsEnded });
});

export default router;
