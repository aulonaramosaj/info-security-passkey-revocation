import mongoose from 'mongoose';

// One row per security action, used for the evaluation (what was ended and how long it took)
const securityEventSchema = new mongoose.Schema({
  type: { type: String, enum: ['passkey-deleted', 'password-reset'], required: true },
  policy: { type: String, required: true },
  // Only set for password resets
  passkeyPolicy: { type: String },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  credentialId: { type: String },
  sessionsEnded: { type: Number, required: true },
  passkeysRemoved: { type: Number, default: 0 },
  durationMs: { type: Number, required: true },
  createdAt: { type: Date, default: Date.now },
});

export default mongoose.model('SecurityEvent', securityEventSchema);
