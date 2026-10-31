// Measures how long each policy takes when an account has many sessions.
// Calls the real policy functions against MongoDB and reads the durationMs they record.
//
// Usage (from server/): npm run experiment:speed
// Output: experiments/results/speed.csv
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import mongoose from 'mongoose';
import Credential from '../src/models/Credential.js';
import SecurityEvent from '../src/models/SecurityEvent.js';
import Session from '../src/models/Session.js';
import User from '../src/models/User.js';
import { onPasskeyDeleted, onPasswordReset } from '../src/policies.js';

const SERVER_DIR = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const RESULTS_DIR = path.join(SERVER_DIR, 'experiments', 'results');
const MONGO_URL = process.env.EXPERIMENT_MONGO_URL || 'mongodb://localhost:27017/passkey_revocation_experiments';

const SESSION_COUNTS = [10, 100, 1000];
const RUNS = Number(process.env.EXPERIMENT_RUNS || 30);
const PASSKEYS_PER_USER = 5;

// The passkey option only matters for password resets
const CASES = [
  ...['none', 'all', 'credential'].map((policy) => ({ event: 'passkey-deleted', policy, passkeyPolicy: '-' })),
  ...['none', 'all', 'credential'].flatMap((policy) => ['keep', 'remove'].map((passkeyPolicy) => (
    { event: 'password-reset', policy, passkeyPolicy }
  ))),
];

const median = (values) => percentile(values, 50);
function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
}

// A user with `count` sessions: half password, half passkey spread over 5 passkeys
async function createAccount(count) {
  const user = await User.create({ email: `speed-${new mongoose.Types.ObjectId()}@test.com`, passwordHash: 'unused' });
  const credentialIds = Array.from({ length: PASSKEYS_PER_USER }, (_, i) => `${user._id}-passkey-${i}`);
  await Credential.insertMany(credentialIds.map((credentialId) => ({
    userId: user._id,
    credentialId,
    publicKey: Buffer.alloc(77),
    counter: 0,
  })));
  const sessions = await Session.insertMany(Array.from({ length: count }, (_, i) => {
    const passkey = i % 2 === 1;
    return {
      userId: user._id,
      tokenHash: `${user._id}-${i}`,
      authMethod: passkey ? 'passkey' : 'password',
      credentialId: passkey ? credentialIds[i % PASSKEYS_PER_USER] : undefined,
    };
  }));
  return { user, credentialId: credentialIds[0], currentSessionId: sessions[0]._id };
}

async function measure({ event, policy, passkeyPolicy }, count) {
  process.env.REVOCATION_POLICY = policy;
  process.env.RESET_PASSKEY_POLICY = passkeyPolicy === '-' ? 'keep' : passkeyPolicy;

  const durations = [];
  const ended = [];
  for (let run = 0; run < RUNS; run++) {
    const { user, credentialId, currentSessionId } = await createAccount(count);
    if (event === 'passkey-deleted') {
      await onPasskeyDeleted({ userId: user._id, credentialId, currentSessionId });
    } else {
      await onPasswordReset({ userId: user._id });
    }
    const recorded = await SecurityEvent.findOne({ userId: user._id });
    durations.push(recorded.durationMs);
    ended.push(recorded.sessionsEnded);
  }

  return {
    event,
    sessionPolicy: policy,
    passkeyPolicy,
    sessions: count,
    runs: RUNS,
    sessionsEnded: median(ended),
    medianMs: median(durations).toFixed(3),
    p95Ms: percentile(durations, 95).toFixed(3),
  };
}

await mongoose.connect(MONGO_URL);
const { version: mongoVersion } = await mongoose.connection.db.admin().buildInfo();
await mongoose.connection.dropDatabase();
// Same indexes as the real app, so the timings are realistic
await Promise.all([User, Session, Credential, SecurityEvent].map((model) => model.syncIndexes()));

const rows = [];
try {
  // Warm-up so the first measured case isn't slowed by connection setup
  await measure(CASES[1], 10);
  await SecurityEvent.deleteMany({});

  for (const count of SESSION_COUNTS) {
    for (const testCase of CASES) {
      console.log(`Measuring ${testCase.event} / ${testCase.policy} / ${testCase.passkeyPolicy} with ${count} sessions...`);
      rows.push(await measure(testCase, count));
    }
  }
} finally {
  await mongoose.connection.dropDatabase();
  await mongoose.disconnect();
}

const columns = Object.keys(rows[0]);
fs.mkdirSync(RESULTS_DIR, { recursive: true });
const csvPath = path.join(RESULTS_DIR, 'speed.csv');
fs.writeFileSync(csvPath, [columns.join(','), ...rows.map((row) => columns.map((c) => row[c]).join(','))].join('\n') + '\n');

console.table(rows);
console.log(`Saved ${rows.length} rows to ${path.relative(process.cwd(), csvPath)}`);
console.log(`Node ${process.version}, MongoDB ${mongoVersion}, ${RUNS} runs per case`);
