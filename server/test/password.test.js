import assert from 'node:assert/strict';
import test from 'node:test';
import express from 'express';
import mongoose from 'mongoose';
import argon2 from 'argon2';
import User from '../src/models/User.js';
import Session from '../src/models/Session.js';
import Credential from '../src/models/Credential.js';
import PasswordResetToken from '../src/models/PasswordResetToken.js';
import SecurityEvent from '../src/models/SecurityEvent.js';
import { hashToken } from '../src/sessions.js';
import passwordRoutes from '../src/routes/password.js';
import authRoutes from '../src/routes/auth.js';
import requireAuth from '../src/middleware/requireAuth.js';

// Real route handlers and hashing, with model storage and request/response doubles.
test('password reset lifecycle', async (t) => {
  const oldPassword = 'old-password';
  const newPassword = 'new-password';
  const user = {
    _id: new mongoose.Types.ObjectId(),
    email: 'student@example.com',
    passwordHash: await argon2.hash(oldPassword),
    async save() {},
  };
  const tokens = [];
  const sessions = [];
  const logs = [];
  t.mock.method(console, 'log', (message) => logs.push(message));
  t.mock.method(User, 'findOne', async ({ email }) => email === user.email ? user : null);
  t.mock.method(User, 'findById', async (id) => user._id.equals(id) ? user : null);
  t.mock.method(PasswordResetToken, 'create', async (data) => {
    const token = new PasswordResetToken(data);
    await token.validate();
    tokens.push(token);
    return token;
  });
  t.mock.method(PasswordResetToken, 'updateMany', async (filter, update) => {
    for (const token of tokens) {
      if (token.userId.equals(filter.userId) && !token.usedAt) {
        token.usedAt = update.$set.usedAt;
      }
    }
  });
  t.mock.method(PasswordResetToken, 'findOne', async ({ tokenHash }) => (
    tokens.find((token) => token.tokenHash === tokenHash) || null
  ));
  t.mock.method(PasswordResetToken, 'findOneAndUpdate', async (filter, update) => {
    const token = tokens.find((entry) => entry._id.equals(filter._id)
      && !entry.usedAt && entry.expiresAt > filter.expiresAt.$gt);
    if (!token) return null;
    token.usedAt = update.$set.usedAt;
    return token;
  });
  t.mock.method(Session, 'create', async (data) => {
    const session = { _id: new mongoose.Types.ObjectId(), ...data, async save() {} };
    sessions.push(session);
    return session;
  });
  t.mock.method(Session, 'findOne', async ({ tokenHash }) => (
    sessions.find((session) => session.tokenHash === tokenHash) || null
  ));
  t.mock.method(SecurityEvent, 'create', async () => {});
  // The reset's baseline handling must leave sessions and passkeys alone.
  for (const model of [Session, Credential]) {
    for (const method of ['updateOne', 'updateMany', 'deleteOne', 'deleteMany']) {
      t.mock.method(model, method, async () => assert.fail('Reset must not change sessions or passkeys'));
    }
  }

  const router = express.Router();
  router.use(passwordRoutes, authRoutes);
  router.get('/protected', requireAuth, (req, res) => res.json({ id: req.user._id }));
  function request(method, url, body, sid) {
    return new Promise((resolve, reject) => {
      const result = { status: 200, cookie: null };
      const res = {
        status(code) { result.status = code; return this; },
        cookie(name, value, options) { result.cookie = { name, value, options }; return this; },
        json(data) { result.body = JSON.parse(JSON.stringify(data)); resolve(result); return this; },
      };
      router.handle({ method, url, body, cookies: sid ? { sid } : {} }, res, (error) => {
        if (error) reject(error);
        else resolve({ status: 404 });
      });
    });
  }
  const post = (path, body) => request('POST', path, body);
  async function issueToken() {
    await post('/password/forgot', { email: user.email });
    const match = logs.at(-1).match(/http:\/\/localhost:5173\/reset\?token=([A-Za-z0-9_-]+)/);
    assert.ok(match);
    return match[1];
  }
  const reset = (token, password = newPassword) => post('/password/reset', { token, password });
  const invalidResponse = { error: 'Invalid or expired reset link' };

  await t.test('known and unknown emails receive identical responses', async () => {
    const missing = await post('/password/forgot', { email: 'missing@example.com' });
    assert.equal(tokens.length, 0);
    assert.equal(logs.length, 0);
    const known = await post('/password/forgot', { email: ' Student@Example.com ' });
    assert.deepEqual(known, missing);
    assert.equal(known.status, 200);
    assert.deepEqual(known.body, {
      ok: true,
      message: 'If an account exists for this email, a reset link has been sent.',
    });
    assert.equal(tokens.length, 1);
    assert.equal(logs.length, 1);
    for (const body of [undefined, {}, { email: {} }]) {
      assert.deepEqual(await post('/password/forgot', body), missing);
    }
  });

  await t.test('stores only a SHA-256 hash and sets a 15-minute expiry', async () => {
    const before = Date.now();
    const rawToken = await issueToken();
    const saved = tokens.at(-1);
    assert.equal(Buffer.from(rawToken, 'base64url').length, 32);
    assert.match(rawToken, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(saved.tokenHash, hashToken(rawToken));
    assert.equal(saved.token, undefined);
    assert.equal(JSON.stringify(saved).includes(rawToken), false);
    assert.ok(saved.expiresAt.getTime() >= before + 15 * 60 * 1000);
    assert.ok(saved.expiresAt.getTime() <= Date.now() + 15 * 60 * 1000);
  });

  await t.test('a new reset link invalidates earlier unused links', async () => {
    const first = await issueToken();
    const firstDoc = tokens.at(-1);
    const second = await issueToken();
    assert.notEqual(first, second);
    assert.ok(firstDoc.usedAt);
    assert.equal(tokens.at(-1).usedAt, undefined);
    const rejected = await reset(first);
    assert.equal(rejected.status, 400);
    assert.deepEqual(rejected.body, invalidResponse);
    assert.equal((await reset(second)).status, 200);
  });

  await t.test('missing, unknown, expired and used tokens have one generic error', async () => {
    const expired = await issueToken();
    tokens.at(-1).expiresAt = new Date(Date.now() - 1);
    const used = await issueToken();
    tokens.at(-1).usedAt = new Date();
    for (const token of [undefined, '', {}, 'unknown', expired, used]) {
      const response = await reset(token);
      assert.equal(response.status, 400);
      assert.deepEqual(response.body, invalidResponse);
      assert.equal(response.cookie, null);
    }
    const response = await post('/password/reset');
    assert.equal(response.status, 400);
    assert.deepEqual(response.body, invalidResponse);
  });

  await t.test('rejects short passwords without consuming the valid token', async () => {
    const token = await issueToken();
    for (const password of [undefined, null, {}, '', '1234567']) {
      const response = await reset(token, password === undefined ? null : password);
      assert.equal(response.status, 400);
      assert.deepEqual(response.body, { error: 'Password must be at least 8 characters' });
      assert.equal(tokens.at(-1).usedAt, undefined);
    }
    assert.equal((await reset(token, '12345678')).status, 200);
  });

  await t.test('resets once, changes login credentials, and keeps existing sessions active', async () => {
    user.passwordHash = await argon2.hash(oldPassword);
    const login = await post('/login', { email: user.email, password: oldPassword });
    assert.equal(login.status, 200);
    const sid = login.cookie.value;
    // Include a passkey-authenticated session in the invariant check.
    const passkeySid = 'existing-passkey-session';
    sessions.push({
      _id: new mongoose.Types.ObjectId(),
      userId: user._id,
      tokenHash: hashToken(passkeySid),
      authMethod: 'passkey',
      credentialId: 'existing-credential',
      async save() {},
    });
    const sessionCount = sessions.length;
    const token = await issueToken();
    const response = await reset(token);
    assert.equal(response.status, 200);
    assert.deepEqual(response.body, { ok: true });
    assert.equal(response.cookie, null);
    assert.ok(tokens.at(-1).usedAt);
    assert.equal(sessions.length, sessionCount);
    assert.equal(sessions.some((session) => session.revokedAt), false);
    for (const sessionToken of [sid, passkeySid]) {
      assert.equal((await request('GET', '/protected', undefined, sessionToken)).status, 200);
    }
    const anonymous = await request('GET', '/protected');
    assert.equal(anonymous.status, 401);
    assert.equal(await argon2.verify(user.passwordHash, newPassword), true);
    assert.equal((await reset(token)).status, 400);
    assert.equal((await post('/login', { email: user.email, password: oldPassword })).status, 401);
    assert.equal((await post('/login', { email: user.email, password: newPassword })).status, 200);
  });

  await t.test('concurrent submissions cannot use the same token twice', async () => {
    const token = await issueToken();
    const responses = await Promise.all([reset(token, 'first-password'), reset(token, 'second-password')]);
    assert.deepEqual(responses.map((response) => response.status).sort(), [200, 400]);
    const winningPassword = responses[0].status === 200 ? 'first-password' : 'second-password';
    assert.equal(await argon2.verify(user.passwordHash, winningPassword), true);
  });

  await t.test('rejects tokens that expire while the password is hashing', async (t) => {
    const token = await issueToken();
    const doc = tokens.at(-1);
    const realHash = argon2.hash;
    t.mock.method(argon2, 'hash', async (password) => {
      const hash = await realHash(password);
      doc.expiresAt = new Date(Date.now() - 1);
      return hash;
    });
    const previousHash = user.passwordHash;
    const response = await reset(token);
    assert.equal(response.status, 400);
    assert.deepEqual(response.body, invalidResponse);
    assert.equal(user.passwordHash, previousHash);
  });
});
