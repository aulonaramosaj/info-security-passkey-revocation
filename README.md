# Recovered but Not Secured

**Do Passkey Removal and Account Recovery Evict Attackers?**

Research project for the Information Security course at the Faculty of Electrical and Computer Engineering, University of Prishtina.

Authors: Aulona Ramosaj, Elma Shabani

## Overview

An attacker who briefly gets into an account can add their own passkey and stay logged in. This project checks whether the owner's usual recovery steps (deleting the passkey, resetting the password, or logging out other sessions) actually remove the attacker.

The project has two parts:

- **Website testing:** manual tests on real websites that support passkeys, using our own test accounts. Results are in [`website-testing.md`](website-testing.md).
- **Test application:** a web app with password and passkey login, sessions and password reset, where the handling of each security action can be switched between several versions and compared.

## Stack

- **Backend:** Node.js, Express, MongoDB (Mongoose), SimpleWebAuthn, Argon2
- **Frontend:** React, Vite, React Router

## Project structure

```text
client/                  React app (login, account, security settings, password reset)
server/
  src/
    models/              User, Session, Credential, PasswordResetToken, SecurityEvent
    routes/              auth, sessions, passkeys, password reset
    policies.js          the handling versions compared in the study
  test/                  automated tests
  experiments/           attacker scenario and speed experiments
    results/             experiment results (CSV)
website-testing.md       results from testing real websites
```

## Running locally

Requirements: Node.js 20.19+ or 22.13+ and a running MongoDB instance.

```bash
# backend
cd server
cp .env.example .env
npm install
npm run dev

# frontend (in a second terminal, from the project root)
cd client
npm install
npm run dev
```

Open [http://localhost:5173](http://localhost:5173). The Vite dev server forwards `/api` requests to the backend on port 3000.

Password reset links are printed in the backend terminal; the test application does not send real reset emails.

## Configuration

The handling version is set in `server/.env`. Restart the server after changing it. The active settings are printed at startup and shown at `/api/health`.

**`REVOCATION_POLICY`**: what happens to existing sessions

| Value | Passkey deleted | Password reset |
|-------|-----------------|----------------|
| `none` | Sessions are left alone | Sessions are left alone |
| `all` | All other sessions are ended | All sessions are ended |
| `credential` | Sessions created with that passkey are ended | Sessions created with a password are ended |

**`RESET_PASSKEY_POLICY`**: what happens to passkeys after a password reset

| Value | Effect |
|-------|--------|
| `keep` | Passkeys stay on the account |
| `remove` | All passkeys on the account are deleted |

Every passkey deletion and password reset is recorded in the `securityevents` collection with the active settings, the number of sessions and passkeys removed by the policy, and the time taken by the policy operations. The timing excludes writing the event log and the rest of the request.

## Tests

```bash
cd server
npm test
```

## Experiments

By default, both experiments use a separate database (`passkey_revocation_experiments`), which is deleted before and after each run, and do not affect the development data. If setting `EXPERIMENT_MONGO_URL`, use a dedicated experiment database: its contents will be deleted.

```bash
cd server
npm run experiment:attack   # attacker scenarios for every combination of settings
npm run experiment:speed    # time taken by each version with 10, 100 and 1,000 sessions
```

- **Attacker scenarios:** an attacker with a password session and a passkey session, while the owner deletes the passkey, resets the password, or logs out other sessions. Passkeys are created with a software authenticator, so no browser is needed. The server is started automatically on port 3999 (change with `EXPERIMENT_PORT`).
- **Speed:** each version is run 30 times per session count (change with `EXPERIMENT_RUNS`). Median and 95th percentile times are reported.

Results are written to `server/experiments/results/`.

## Ethics

All website tests were carried out on accounts we created ourselves. We did not attempt to bypass any security checks.
