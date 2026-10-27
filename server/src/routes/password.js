import crypto from 'crypto';
import express from 'express';
import argon2 from 'argon2';
import PasswordResetToken from '../models/PasswordResetToken.js';
import User from '../models/User.js';
import { hashToken } from '../sessions.js';

const router = express.Router();
const invalidTokenError = 'Invalid or expired reset link';

async function afterPasswordReset(user, req) {
  // Reserved for handling versions; user and the current request are available here.
}

router.post('/password/forgot', async (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  const user = email ? await User.findOne({ email }) : null;

  if (user) {
    const token = crypto.randomBytes(32).toString('base64url');
    await PasswordResetToken.updateMany(
      { userId: user._id, usedAt: null },
      { $set: { usedAt: new Date() } },
    );
    await PasswordResetToken.create({ userId: user._id, tokenHash: hashToken(token) });
    console.log(`Password reset link: http://localhost:5173/reset?token=${token}`);
  }

  res.json({ ok: true, message: 'If an account exists for this email, a reset link has been sent.' });
});

router.post('/password/reset', async (req, res) => {
  const { token, password } = req.body ?? {};
  if (typeof token !== 'string' || !token) {
    return res.status(400).json({ error: invalidTokenError });
  }

  const resetToken = await PasswordResetToken.findOne({ tokenHash: hashToken(token) });
  if (!resetToken || resetToken.usedAt || resetToken.expiresAt <= new Date()) {
    return res.status(400).json({ error: invalidTokenError });
  }
  if (typeof password !== 'string' || password.length < 8) {
    return res.status(400).json({ error: 'Password must be at least 8 characters' });
  }

  const user = await User.findById(resetToken.userId);
  if (!user) {
    return res.status(400).json({ error: invalidTokenError });
  }

  const passwordHash = await argon2.hash(password);
  // Claim the token atomically so concurrent requests cannot use it twice.
  // Recheck expiry after hashing; MongoDB's TTL cleanup can be delayed.
  const claimedToken = await PasswordResetToken.findOneAndUpdate(
    { _id: resetToken._id, usedAt: null, expiresAt: { $gt: new Date() } },
    { $set: { usedAt: new Date() } },
    { returnDocument: 'after' },
  );
  if (!claimedToken) {
    return res.status(400).json({ error: invalidTokenError });
  }

  user.passwordHash = passwordHash;
  await user.save();
  // Handling versions plug in here: ending sessions / passkeys after a reset
  await afterPasswordReset(user, req);

  res.json({ ok: true });
});

export default router;
