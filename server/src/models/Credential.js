import mongoose from 'mongoose';

const credentialSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  credentialId: { type: String, required: true, unique: true },
  publicKey: { type: Buffer, required: true },
  counter: { type: Number, required: true },
  transports: [String],
  // The session that added this passkey, so we can trace an attacker's original session
  registeredBySessionId: { type: mongoose.Schema.Types.ObjectId, ref: 'Session' },
  createdAt: { type: Date, default: Date.now },
  lastUsedAt: { type: Date },
});

export default mongoose.model('Credential', credentialSchema);
