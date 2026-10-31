// Runs the attacker scenario against every combination of REVOCATION_POLICY and
// RESET_PASSKEY_POLICY and records what each owner action does to the attacker.
//
// Usage (from server/): npm run experiment:attack
// Output: experiments/results/attack-scenarios.csv
import { spawn } from 'child_process';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import mongoose from 'mongoose';
import SoftAuthenticator from './softAuthenticator.js';

const SERVER_DIR = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const RESULTS_DIR = path.join(SERVER_DIR, 'experiments', 'results');
const PORT = process.env.EXPERIMENT_PORT || '3999';
const MONGO_URL = process.env.EXPERIMENT_MONGO_URL || 'mongodb://localhost:27017/passkey_revocation_experiments';
const BASE = `http://localhost:${PORT}/api`;
const ORIGIN = 'http://localhost:5173';
const RP_ID = 'localhost';

const SESSION_POLICIES = ['none', 'all', 'credential'];
const PASSKEY_POLICIES = ['keep', 'remove'];
const PASSWORD = 'owner-password-1';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// One browser: keeps its own cookies between requests
class Browser {
  cookies = {};

  async request(method, url, body) {
    const cookie = Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; ');
    const response = await fetch(BASE + url, {
      method,
      headers: { 'Content-Type': 'application/json', ...(cookie && { Cookie: cookie }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    for (const header of response.headers.getSetCookie()) {
      const [name, ...rest] = header.split(';')[0].split('=');
      const value = rest.join('=');
      if (!value || header.includes('Expires=Thu, 01 Jan 1970')) delete this.cookies[name];
      else this.cookies[name] = value;
    }
    const text = await response.text();
    let data;
    try { data = JSON.parse(text); } catch { data = text; }
    return { status: response.status, data };
  }

  async isLoggedIn() {
    return (await this.request('GET', '/me')).status === 200;
  }
}

async function signInWithPasskey(browser, device, credentialId) {
  const options = await browser.request('POST', '/passkeys/login/options');
  return browser.request('POST', '/passkeys/login/verify', device.get(options.data, credentialId));
}

function startServer(sessionPolicy, passkeyPolicy) {
  const output = [];
  const server = spawn(process.execPath, ['src/index.js'], {
    cwd: SERVER_DIR,
    env: {
      ...process.env,
      PORT,
      MONGO_URL,
      RP_ID,
      RP_NAME: 'Passkey Revocation Lab',
      ORIGIN,
      REVOCATION_POLICY: sessionPolicy,
      RESET_PASSKEY_POLICY: passkeyPolicy,
    },
  });
  server.stdout.on('data', (chunk) => output.push(chunk.toString()));
  server.stderr.on('data', (chunk) => output.push(chunk.toString()));
  return { server, output: () => output.join('') };
}

async function waitForServer(sessionPolicy, passkeyPolicy) {
  for (let i = 0; i < 50; i++) {
    try {
      const health = await (await fetch(`${BASE}/health`)).json();
      if (health.policy !== sessionPolicy || health.resetPasskeyPolicy !== passkeyPolicy) {
        throw new Error(`Port ${PORT} is running a different configuration. Stop it or set EXPERIMENT_PORT.`);
      }
      return;
    } catch (error) {
      if (error.message.startsWith('Port')) throw error;
      await sleep(200);
    }
  }
  throw new Error('Server did not start');
}

async function waitForResetToken(readOutput, before) {
  for (let i = 0; i < 25; i++) {
    const tokens = [...readOutput().matchAll(/reset\?token=([A-Za-z0-9_-]+)/g)];
    if (tokens.length > before) return tokens.at(-1)[1];
    await sleep(100);
  }
  throw new Error('Reset link was not printed by the server');
}

// Owner account + attacker with a password session and a passkey session
async function prepareAttack() {
  const email = `owner-${Date.now()}-${Math.random().toString(36).slice(2)}@test.com`;
  const owner = new Browser();
  await owner.request('POST', '/register', { email, password: PASSWORD });

  const attackerPassword = new Browser();
  await attackerPassword.request('POST', '/login', { email, password: PASSWORD });

  const device = new SoftAuthenticator({ origin: ORIGIN, rpID: RP_ID });
  const options = await attackerPassword.request('POST', '/passkeys/register/options');
  const registration = device.create(options.data);
  const added = await attackerPassword.request('POST', '/passkeys/register/verify', registration);
  if (added.status !== 201) throw new Error(`Attacker could not add a passkey: ${JSON.stringify(added.data)}`);

  const attackerPasskey = new Browser();
  const signedIn = await signInWithPasskey(attackerPasskey, device, registration.id);
  if (signedIn.status !== 200) throw new Error('Attacker could not sign in with the passkey');

  return { email, owner, attackerPassword, attackerPasskey, device, credentialId: registration.id };
}

const ACTIONS = {
  'delete passkey': async ({ owner }) => {
    const passkeys = await owner.request('GET', '/passkeys');
    await owner.request('DELETE', `/passkeys/${passkeys.data[0].id}`);
  },
  'reset password': async ({ owner, email }, readOutput) => {
    const before = [...readOutput().matchAll(/reset\?token=/g)].length;
    await owner.request('POST', '/password/forgot', { email });
    const token = await waitForResetToken(readOutput, before);
    await owner.request('POST', '/password/reset', { token, password: 'new-owner-password-1' });
  },
  'log out others': async ({ owner }) => {
    await owner.request('POST', '/sessions/revoke-others');
  },
};

const state = (loggedIn) => (loggedIn ? 'active' : 'ended');

async function runCombination(sessionPolicy, passkeyPolicy) {
  const { server, output } = startServer(sessionPolicy, passkeyPolicy);
  try {
    await waitForServer(sessionPolicy, passkeyPolicy);
    const rows = [];
    for (const [action, perform] of Object.entries(ACTIONS)) {
      const attack = await prepareAttack();
      await perform(attack, output);

      const passwordSession = state(await attack.attackerPassword.isLoggedIn());
      const passkeySession = state(await attack.attackerPasskey.isLoggedIn());
      const ownerSession = state(await attack.owner.isLoggedIn());
      const passkeyLogin = (await signInWithPasskey(new Browser(), attack.device, attack.credentialId)).status === 200
        ? 'works'
        : 'blocked';
      const evicted = passwordSession === 'ended' && passkeySession === 'ended' && passkeyLogin === 'blocked';

      rows.push({
        sessionPolicy,
        passkeyPolicy,
        action,
        attackerPasswordSession: passwordSession,
        attackerPasskeySession: passkeySession,
        attackerPasskeyLogin: passkeyLogin,
        ownerSession,
        attackerEvicted: evicted ? 'yes' : 'no',
      });
    }
    return rows;
  } finally {
    server.kill();
    await new Promise((resolve) => server.once('exit', resolve));
  }
}

async function resetDatabase() {
  const connection = await mongoose.createConnection(MONGO_URL).asPromise();
  await connection.dropDatabase();
  await connection.close();
}

const rows = [];
await resetDatabase();
try {
  for (const sessionPolicy of SESSION_POLICIES) {
    for (const passkeyPolicy of PASSKEY_POLICIES) {
      console.log(`Running ${sessionPolicy} + ${passkeyPolicy}...`);
      rows.push(...await runCombination(sessionPolicy, passkeyPolicy));
    }
  }
} finally {
  await resetDatabase();
}

const columns = Object.keys(rows[0]);
fs.mkdirSync(RESULTS_DIR, { recursive: true });
const csvPath = path.join(RESULTS_DIR, 'attack-scenarios.csv');
fs.writeFileSync(csvPath, [columns.join(','), ...rows.map((row) => columns.map((c) => row[c]).join(','))].join('\n') + '\n');

console.table(rows);
console.log(`Saved ${rows.length} rows to ${path.relative(process.cwd(), csvPath)}`);
