import express from 'express';
import argon2 from 'argon2';
import User from '../models/User.js';
import requireAuth from '../middleware/requireAuth.js';
import { createSession } from '../sessions.js';

const router = express.Router();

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
  let validPassword = false;
  if (user) {
    // Users created by the old dev login have no usable Argon2 password hash.
    validPassword = await argon2.verify(user.passwordHash, credentials.password)
      .catch(() => false);
  }
  if (!validPassword) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  await createSession(res, user, 'password');
  res.json({ id: user._id, email: user.email });
});

router.get('/me', requireAuth, (req, res) => {
  res.json({ id: req.user._id, email: req.user.email });
});

export default router;
