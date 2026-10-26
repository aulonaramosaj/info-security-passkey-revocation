import mongoose from 'mongoose';

// One-time WebAuthn challenge, kept between the "options" and "verify" requests
const challengeSchema = new mongoose.Schema({
  challenge: { type: String, required: true },
  purpose: { type: String, enum: ['registration', 'authentication'], required: true },
  sessionId: { type: mongoose.Schema.Types.ObjectId, ref: 'Session' },
  // MongoDB deletes expired challenges automatically
  expiresAt: { type: Date, required: true, index: { expires: 0 } },
});

export default mongoose.model('Challenge', challengeSchema);
