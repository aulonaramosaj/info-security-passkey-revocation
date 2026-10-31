import assert from 'node:assert/strict';
import test from 'node:test';
import mongoose from 'mongoose';
import Credential from '../src/models/Credential.js';
import Session from '../src/models/Session.js';
import SecurityEvent from '../src/models/SecurityEvent.js';
import {
  currentPolicy,
  currentResetPasskeyPolicy,
  onPasskeyDeleted,
  onPasswordReset,
} from '../src/policies.js';

// Checks which sessions each policy ends, with session storage and event logging as doubles.
test('revocation policies', async (t) => {
  const userId = new mongoose.Types.ObjectId();
  const currentSessionId = new mongoose.Types.ObjectId();
  const credentialId = 'attacker-credential';
  const updates = [];
  const events = [];
  t.mock.method(Session, 'updateMany', async (filter, update) => {
    updates.push({ filter, update });
    return { modifiedCount: 2 };
  });
  t.mock.method(SecurityEvent, 'create', async (data) => events.push(data));
  const deletions = [];
  t.mock.method(Credential, 'deleteMany', async (filter) => {
    deletions.push(filter);
    return { deletedCount: 3 };
  });

  const originalPolicy = process.env.REVOCATION_POLICY;
  const originalPasskeyPolicy = process.env.RESET_PASSKEY_POLICY;
  t.after(() => {
    process.env.REVOCATION_POLICY = originalPolicy;
    process.env.RESET_PASSKEY_POLICY = originalPasskeyPolicy;
  });
  function usePolicy(policy, passkeyPolicy = 'keep') {
    process.env.REVOCATION_POLICY = policy;
    process.env.RESET_PASSKEY_POLICY = passkeyPolicy;
    updates.length = 0;
    events.length = 0;
    deletions.length = 0;
  }

  await t.test('defaults to none and rejects unknown values', () => {
    delete process.env.REVOCATION_POLICY;
    assert.equal(currentPolicy(), 'none');
    process.env.REVOCATION_POLICY = 'everything';
    assert.throws(() => currentPolicy(), /Unknown REVOCATION_POLICY/);

    delete process.env.RESET_PASSKEY_POLICY;
    assert.equal(currentResetPasskeyPolicy(), 'keep');
    process.env.RESET_PASSKEY_POLICY = 'review';
    assert.throws(() => currentResetPasskeyPolicy(), /Unknown RESET_PASSKEY_POLICY/);
  });

  await t.test('none leaves sessions alone but still records the event', async () => {
    usePolicy('none');
    assert.deepEqual(
      await onPasskeyDeleted({ userId, credentialId, currentSessionId }),
      { policy: 'none', passkeyPolicy: undefined, sessionsEnded: 0, passkeysRemoved: 0 },
    );
    assert.deepEqual(
      await onPasswordReset({ userId }),
      { policy: 'none', passkeyPolicy: 'keep', sessionsEnded: 0, passkeysRemoved: 0 },
    );
    assert.equal(updates.length, 0);
    assert.equal(deletions.length, 0);
    assert.deepEqual(events.map((e) => e.type), ['passkey-deleted', 'password-reset']);
    assert.ok(events.every((e) => e.policy === 'none' && e.durationMs >= 0));
  });

  await t.test('all ends every other session on passkey deletion and every session on reset', async () => {
    usePolicy('all');
    assert.equal((await onPasskeyDeleted({ userId, credentialId, currentSessionId })).sessionsEnded, 2);
    assert.deepEqual(updates[0].filter, { userId, _id: { $ne: currentSessionId }, revokedAt: null });
    assert.equal(updates[0].update.revokedReason, 'passkey-deleted');

    await onPasswordReset({ userId });
    assert.deepEqual(updates[1].filter, { userId, revokedAt: null });
    assert.equal(updates[1].update.revokedReason, 'password-reset');
  });

  await t.test('credential ends sessions created with the deleted passkey, or with the password on reset', async () => {
    usePolicy('credential');
    await onPasskeyDeleted({ userId, credentialId, currentSessionId });
    assert.deepEqual(updates[0].filter, { userId, credentialId, revokedAt: null });
    assert.equal(events[0].credentialId, credentialId);

    await onPasswordReset({ userId });
    assert.deepEqual(updates[1].filter, { userId, authMethod: 'password', revokedAt: null });
  });

  await t.test('remove deletes every passkey on reset, together with any session policy', async () => {
    usePolicy('all', 'remove');
    assert.deepEqual(
      await onPasswordReset({ userId }),
      { policy: 'all', passkeyPolicy: 'remove', sessionsEnded: 2, passkeysRemoved: 3 },
    );
    assert.deepEqual(deletions, [{ userId }]);
    assert.equal(events[0].passkeysRemoved, 3);

    usePolicy('none', 'remove');
    await onPasswordReset({ userId });
    assert.equal(updates.length, 0);
    assert.deepEqual(deletions, [{ userId }]);
  });

  await t.test('the passkey option only applies to password resets', async () => {
    usePolicy('credential', 'remove');
    await onPasskeyDeleted({ userId, credentialId, currentSessionId });
    assert.equal(deletions.length, 0);
    assert.equal(events[0].passkeyPolicy, undefined);
  });
});
