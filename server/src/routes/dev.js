// Temporary: lets us test sessions before real login exists. Remove once login is done.
import express from 'express';
import User from '../models/User.js';
import { createSession } from '../sessions.js';

const router = express.Router();

router.post('/dev/login', async (req, res) => {
  const { email } = req.body;
  if (!email) {
    return res.status(400).json({ error: 'Email is required' });
  }

  let user = await User.findOne({ email });
  if (!user) {
    user = await User.create({ email, passwordHash: 'dev-no-password' });
  }

  const session = await createSession(res, user, 'password');
  res.json({ ok: true, sessionId: session._id });
});

export default router;
