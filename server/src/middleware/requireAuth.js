import Session from '../models/Session.js';
import User from '../models/User.js';
import { COOKIE_NAME, hashToken } from '../sessions.js';

export default async function requireAuth(req, res, next) {
  const token = req.cookies[COOKIE_NAME];
  if (!token) {
    return res.status(401).json({ error: 'Not logged in' });
  }

  const session = await Session.findOne({ tokenHash: hashToken(token) });
  if (!session || session.revokedAt) {
    return res.status(401).json({ error: 'Session ended' });
  }

  const user = await User.findById(session.userId);
  if (!user) {
    return res.status(401).json({ error: 'Session ended' });
  }

  session.lastSeenAt = new Date();
  await session.save();

  req.user = user;
  req.session = session;
  next();
}
