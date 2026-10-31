import Credential from './models/Credential.js';
import Session from './models/Session.js';
import SecurityEvent from './models/SecurityEvent.js';

export const POLICIES = ['none', 'all', 'credential'];
export const RESET_PASSKEY_POLICIES = ['keep', 'remove'];

export function currentPolicy() {
  const policy = process.env.REVOCATION_POLICY || 'none';
  if (!POLICIES.includes(policy)) {
    throw new Error(`Unknown REVOCATION_POLICY "${policy}". Use one of: ${POLICIES.join(', ')}`);
  }
  return policy;
}

// What happens to the account's passkeys after a password reset
export function currentResetPasskeyPolicy() {
  const policy = process.env.RESET_PASSKEY_POLICY || 'keep';
  if (!RESET_PASSKEY_POLICIES.includes(policy)) {
    throw new Error(`Unknown RESET_PASSKEY_POLICY "${policy}". Use one of: ${RESET_PASSKEY_POLICIES.join(', ')}`);
  }
  return policy;
}

// Which sessions each policy ends for each event. null means sessions are left alone.
const sessionFilters = {
  'passkey-deleted': {
    none: () => null,
    all: ({ userId, currentSessionId }) => ({ userId, _id: { $ne: currentSessionId } }),
    credential: ({ userId, credentialId }) => ({ userId, credentialId }),
  },
  'password-reset': {
    none: () => null,
    all: ({ userId }) => ({ userId }),
    // No passkey was removed, so end the sessions created with the old password
    credential: ({ userId }) => ({ userId, authMethod: 'password' }),
  },
};

async function handleEvent(type, context) {
  const policy = currentPolicy();
  const passkeyPolicy = type === 'password-reset' ? currentResetPasskeyPolicy() : undefined;
  const started = performance.now();

  let sessionsEnded = 0;
  const filter = sessionFilters[type][policy](context);
  if (filter) {
    const result = await Session.updateMany(
      { ...filter, revokedAt: null },
      { revokedAt: new Date(), revokedReason: type },
    );
    sessionsEnded = result.modifiedCount;
  }

  // Ending sessions alone lets an attacker sign straight back in with their passkey
  let passkeysRemoved = 0;
  if (passkeyPolicy === 'remove') {
    const result = await Credential.deleteMany({ userId: context.userId });
    passkeysRemoved = result.deletedCount;
  }

  const durationMs = performance.now() - started;
  await SecurityEvent.create({
    type,
    policy,
    passkeyPolicy,
    userId: context.userId,
    credentialId: context.credentialId,
    sessionsEnded,
    passkeysRemoved,
    durationMs,
  });
  return { policy, passkeyPolicy, sessionsEnded, passkeysRemoved };
}

export function onPasskeyDeleted({ userId, credentialId, currentSessionId }) {
  return handleEvent('passkey-deleted', { userId, credentialId, currentSessionId });
}

export function onPasswordReset({ userId }) {
  return handleEvent('password-reset', { userId });
}
