import assert from 'node:assert/strict';
import test from 'node:test';
import express from 'express';
import mongoose from 'mongoose';
import argon2 from 'argon2';
import User from '../src/models/User.js';
import Session from '../src/models/Session.js';
import authRoutes from '../src/routes/auth.js';
import sessionRoutes from '../src/routes/sessions.js';

// Run real route handlers and Argon2 without opening a port or requiring MongoDB.
// Request/response objects and model storage are test doubles.
test('password authentication and session lifecycle', async (t) => {
  const users = [];
  const sessions = [];
  t.mock.method(User, 'findOne', async ({ email }) => users.find((user) => user.email === email) || null);
  t.mock.method(User, 'findById', async (id) => users.find((user) => user._id.equals(id)) || null);
  const createUser = async (data) => {
    const user = { _id: new mongoose.Types.ObjectId(), ...data };
    users.push(user);
    return user;
  };
  t.mock.method(User, 'create', createUser);
  t.mock.method(Session, 'create', async (data) => {
    const session = { _id: new mongoose.Types.ObjectId(), ...data, async save() {} };
    sessions.push(session);
    return session;
  });
  t.mock.method(Session, 'findOne', async ({ tokenHash }) => sessions.find((s) => s.tokenHash === tokenHash) || null);

  const router = express.Router();
  router.use(authRoutes, sessionRoutes);
  function request(method, url, body, sid) {
    return new Promise((resolve, reject) => {
      const result = { status: 200, cookie: null, cleared: false };
      const res = {
        status(code) { result.status = code; return this; },
        cookie(name, value, options) { result.cookie = { name, value, options }; return this; },
        clearCookie(name) { result.cleared = name === 'sid'; return this; },
        json(data) { result.body = JSON.parse(JSON.stringify(data)); resolve(result); return this; },
      };
      router.handle({ method, url, body, cookies: sid ? { sid } : {} }, res, (error) => {
        if (error) reject(error);
        else resolve({ status: 404 });
      });
    });
  }
  const post = (path, body, sid) => request('POST', path, body, sid);
  const me = (sid) => request('GET', '/me', undefined, sid);
  const credentials = { email: 'student@example.com', password: 'research-password' };
  let registrationToken;
  let loginToken;

  await t.test('requires authentication and validates input', async () => {
    assert.equal((await me()).status, 401);
    for (const body of [undefined, {}, { email: {}, password: 'x' }, { email: 'bad', password: 'x' }, { ...credentials, password: '' }]) {
      assert.equal((await post('/register', body)).status, 400);
      assert.equal((await post('/login', body)).status, 400);
    }
  });

  await t.test('registers, hashes password, sets cookie, and returns safe user data', async () => {
    const response = await post('/register', { ...credentials, email: ' Student@Example.com ' });
    assert.equal(response.status, 201);
    assert.equal(response.cookie.name, 'sid');
    assert.equal(response.cookie.options.httpOnly, true);
    assert.equal(response.cookie.options.sameSite, 'lax');
    registrationToken = response.cookie.value;
    assert.deepEqual(Object.keys(response.body).sort(), ['email', 'id']);
    assert.equal(response.body.email, credentials.email);
    assert.notEqual(users[0].passwordHash, credentials.password);
    assert.equal(await argon2.verify(users[0].passwordHash, credentials.password), true);
    assert.equal(sessions[0].authMethod, 'password');
    assert.notEqual(sessions[0].tokenHash, registrationToken);
    const responseMe = await me(registrationToken);
    assert.equal(responseMe.status, 200);
    assert.deepEqual(responseMe.body, response.body);
  });

  await t.test('rejects passwords shorter than 8 characters on register', async () => {
    const userCount = users.length;
    const sessionCount = sessions.length;
    for (const password of ['x', '1234567']) {
      const response = await post('/register', { email: 'new@example.com', password });
      assert.equal(response.status, 400);
      assert.deepEqual(response.body, { error: 'Password must be at least 8 characters' });
      assert.equal(response.cookie, null);
    }
    assert.equal(users.length, userCount);
    assert.equal(sessions.length, sessionCount);
  });

  await t.test('rejects duplicate emails including a unique-index race', async () => {
    const duplicate = await post('/register', credentials);
    assert.equal(duplicate.status, 409);
    assert.deepEqual(duplicate.body, { error: 'Email is already used' });
    User.create.mock.mockImplementation(async () => {
      throw Object.assign(new Error('Duplicate key'), { code: 11000 });
    });
    try {
      assert.equal((await post('/register', { ...credentials, email: 'race@example.com' })).status, 409);
    } finally {
      User.create.mock.mockImplementation(createUser);
    }
  });

  await t.test('wrong email and wrong password have the same response', async () => {
    const missing = await post('/login', { ...credentials, email: 'missing@example.com' });
    const wrong = await post('/login', { ...credentials, password: 'wrong' });
    assert.equal(missing.status, 401);
    assert.equal(wrong.status, 401);
    assert.deepEqual(missing.body, wrong.body);
    users.push({ _id: new mongoose.Types.ObjectId(), email: 'legacy@example.com', passwordHash: 'dev-no-password' });
    assert.equal((await post('/login', { email: 'legacy@example.com', password: 'anything' })).status, 401);
  });

  await t.test('unknown emails verify against a reused Argon2 hash', async (t) => {
    const verify = t.mock.method(argon2, 'verify');
    const hash = t.mock.method(argon2, 'hash');
    const missing = await post('/login', { ...credentials, email: 'missing@example.com' });
    const another = await post('/login', { ...credentials, email: 'another@example.com' });
    const wrong = await post('/login', { ...credentials, password: 'wrong' });
    assert.equal(verify.mock.callCount(), 3);
    const [first, second, third] = verify.mock.calls;
    assert.match(first.arguments[0], /^\$argon2id\$/);
    assert.equal(first.arguments[1], credentials.password);
    assert.equal(second.arguments[0], first.arguments[0]);
    assert.equal(third.arguments[0], users[0].passwordHash);
    assert.equal(hash.mock.callCount(), 0);
    for (const response of [missing, another, wrong]) {
      assert.equal(response.status, 401);
      assert.deepEqual(response.body, { error: 'Invalid email or password' });
      assert.equal(response.cookie, null);
    }
  });

  await t.test('unknown emails cannot log in even if dummy verification succeeds', async (t) => {
    t.mock.method(argon2, 'verify', async () => true);
    const sessionCount = sessions.length;
    const response = await post('/login', { ...credentials, email: 'missing@example.com' });
    assert.equal(response.status, 401);
    assert.deepEqual(response.body, { error: 'Invalid email or password' });
    assert.equal(response.cookie, null);
    assert.equal(sessions.length, sessionCount);
  });

  await t.test('logs in with a fresh password session', async () => {
    const response = await post('/login', credentials);
    assert.equal(response.status, 200);
    loginToken = response.cookie.value;
    assert.notEqual(loginToken, registrationToken);
    assert.equal((await me(loginToken)).status, 200);
    assert.equal(sessions.length, 2);
  });

  await t.test('logout clears cookie and rejects reuse of the revoked session', async () => {
    const response = await post('/logout', {}, loginToken);
    assert.equal(response.status, 200);
    assert.equal(response.cleared, true);
    assert.equal((await me()).status, 401);
    assert.equal((await me(loginToken)).status, 401);
    assert.equal((await me(registrationToken)).status, 200);
    assert.equal((await post('/dev/login', credentials)).status, 404);
  });

  await t.test('register accepts exactly 8 characters and login still accepts shorter existing passwords', async () => {
    const registered = await post('/register', { email: 'eight@example.com', password: '12345678' });
    assert.equal(registered.status, 201);
    users.push({
      _id: new mongoose.Types.ObjectId(),
      email: 'short@example.com',
      passwordHash: await argon2.hash('short'),
    });
    const response = await post('/login', { email: 'short@example.com', password: 'short' });
    assert.equal(response.status, 200);
    assert.equal(response.body.email, 'short@example.com');
    assert.equal((await me(response.cookie.value)).status, 200);
  });
});
