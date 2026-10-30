import mongoose from 'mongoose';

const sessionSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  tokenHash: { type: String, required: true, unique: true },
  authMethod: { type: String, enum: ['password', 'passkey'], required: true },
  credentialId: { type: String, index: true },
  createdAt: { type: Date, default: Date.now },
  lastSeenAt: { type: Date, default: Date.now },
  revokedAt: { type: Date },
  revokedReason: { type: String },
});

export default mongoose.model('Session', sessionSchema);
