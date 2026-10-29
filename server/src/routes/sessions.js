import express from 'express';
import mongoose from 'mongoose';
import Session from '../models/Session.js';
import requireAuth from '../middleware/requireAuth.js';
import { clearSessionCookie } from '../sessions.js';

const router = express.Router();

router.post('/logout', requireAuth, async (req, res) => {
  req.session.revokedAt = new Date();
  req.session.revokedReason = 'logout';
  await req.session.save();
  clearSessionCookie(res);
  res.json({ ok: true });
});

router.get('/sessions', requireAuth, async (req, res) => {
  const sessions = await Session.find({ userId: req.user._id, revokedAt: null })
    .sort({ createdAt: -1 });

  res.json(sessions.map((s) => ({
    id: s._id,
    authMethod: s.authMethod,
    credentialId: s.credentialId,
    createdAt: s.createdAt,
    lastSeenAt: s.lastSeenAt,
    current: s._id.equals(req.session._id),
  })));
});

router.delete('/sessions/:id', requireAuth, async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) {
    return res.status(404).json({ error: 'Session not found' });
  }

  const result = await Session.updateOne(
    { _id: req.params.id, userId: req.user._id, revokedAt: null },
    { revokedAt: new Date(), revokedReason: 'ended-by-user' },
  );
  if (result.matchedCount === 0) {
    return res.status(404).json({ error: 'Session not found' });
  }

  res.json({ ok: true });
});

router.post('/sessions/revoke-others', requireAuth, async (req, res) => {
  const result = await Session.updateMany(
    { userId: req.user._id, _id: { $ne: req.session._id }, revokedAt: null },
    { revokedAt: new Date(), revokedReason: 'logged-out-others' },
  );
  res.json({ ok: true, revoked: result.modifiedCount });
});

export default router;
