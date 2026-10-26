import express from 'express';
import argon2 from 'argon2';
import User from '../models/User.js';
import requireAuth from '../middleware/requireAuth.js';
import { createSession } from '../sessions.js';

const router = express.Router();
// Reuse one hash so unknown emails still perform Argon2 verification.
const dummyPasswordHash = await argon2.hash('dummy-password-not-for-login');

function readCredentials(body) {
  if (typeof body?.email !== 'string' || typeof body?.password !== 'string') {
    return null;
  }

  const email = body.email.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !body.password.length) {
    return null;
  }

  return { email, password: body.password };
}

router.post('/register', async (req, res) => {
  const credentials = readCredentials(req.body);
  if (!credentials) {
    return res.status(400).json({ error: 'A valid email and a password are required' });
  }

  const { email, password } = credentials;
  if (password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }

  if (await User.findOne({ email })) {
    return res.status(409).json({ error: 'Email is already used' });
  }

  const passwordHash = await argon2.hash(password);
  let user;
  try {
    user = await User.create({ email, passwordHash });
  } catch (error) {
    // The unique index also handles two registrations arriving at the same time.
    if (error.code === 11000) {
      return res.status(409).json({ error: 'Email is already used' });
    }
    throw error;
  }

  await createSession(res, user, 'password');
  res.status(201).json({ id: user._id, email: user.email });
});

router.post('/login', async (req, res) => {
  const credentials = readCredentials(req.body);
  if (!credentials) {
    return res.status(400).json({ error: 'A valid email and a password are required' });
  }

  const user = await User.findOne({ email: credentials.email });
  // Old dev users have unusable hashes; failed verification still denies login.
  const validPassword = await argon2.verify(user ? user.passwordHash : dummyPasswordHash, credentials.password)
    .catch(() => false);
  if (!user || !validPassword) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  await createSession(res, user, 'password');
  res.json({ id: user._id, email: user.email });
});

router.get('/me', requireAuth, (req, res) => {
  res.json({ id: req.user._id, email: req.user.email });
});

export default router;
