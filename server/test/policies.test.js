import assert from 'node:assert/strict';
import test from 'node:test';
import mongoose from 'mongoose';
import Session from '../src/models/Session.js';
import SecurityEvent from '../src/models/SecurityEvent.js';
import { currentPolicy, onPasskeyDeleted, onPasswordReset } from '../src/policies.js';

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

  const originalPolicy = process.env.REVOCATION_POLICY;
  t.after(() => { process.env.REVOCATION_POLICY = originalPolicy; });
  function usePolicy(policy) {
    process.env.REVOCATION_POLICY = policy;
    updates.length = 0;
    events.length = 0;
  }

  await t.test('defaults to none and rejects unknown values', () => {
    delete process.env.REVOCATION_POLICY;
    assert.equal(currentPolicy(), 'none');
    process.env.REVOCATION_POLICY = 'everything';
    assert.throws(() => currentPolicy(), /Unknown REVOCATION_POLICY/);
  });

  await t.test('none leaves sessions alone but still records the event', async () => {
    usePolicy('none');
    assert.deepEqual(await onPasskeyDeleted({ userId, credentialId, currentSessionId }), { policy: 'none', sessionsEnded: 0 });
    assert.deepEqual(await onPasswordReset({ userId }), { policy: 'none', sessionsEnded: 0 });
    assert.equal(updates.length, 0);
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
});
