# Recovered but Not Secured

Do passkey removal and account recovery evict attackers? Research project for Information Security course.


## Stack

- **Backend:** Node.js, Express, MongoDB
- **Frontend:** React (Vite)

## Running it locally

Use Node.js 20.19+ (or 22.13+) and a running MongoDB instance. The default
MongoDB URL and server port are in `server/.env.example`.

```bash
# backend
cd server
cp .env.example .env
npm install
npm run dev

# frontend (in a second terminal)
cd client
npm install
npm run dev
```

Open http://localhost:5173. Vite forwards relative `/api` requests to port 3000.
Keep `PORT=3000` in `server/.env` when using this proxy configuration.

## Password login, step by step

1. `argon2` in the server hashes and verifies passwords. `react-router-dom` in
   the client handles navigation and protected pages.
2. `POST /api/register` validates email/password, trims and lowercases the email,
   stores an Argon2 hash, and starts a password session using `createSession`.
   An already used email returns `409` with `Email is already used`.
3. `POST /api/login` verifies the hash and starts a new password session.
   A wrong email or password returns `401` with `Invalid email or password`.
4. `GET /api/me` uses `requireAuth` and returns only `{ id, email }`. Without an
   active session it returns `401`.
5. The client checks `/api/me` before showing `/account`, `/security`, or
   `/reset`, including navigation between those pages. A `401` redirects to
   `/login`. Other failures show an error and a retry link.
6. `/login` has a shared login/register form. The passkey button is disabled
   until passkey authentication is implemented.
7. `/account` shows the email. Its logout button calls `POST /api/logout`, which
   revokes the current session and clears its cookie.
8. The temporary `/api/dev/login` route has been removed. `/security` and
   `/reset` are placeholders; password reset is not implemented yet.

## Manual test

1. Start MongoDB, the server, and the client as shown above.
2. Visit `/login`, choose **Need an account? Register**, and submit a new email
   and a password. You should land on `/account` and see your email.
3. Open the browser's developer console on this site and run:

   ```js
   await fetch('/api/me').then(async (res) => ({ status: res.status, body: await res.json() }))
   ```

   Expect `200` with `id` and `email`, without `passwordHash`.
4. Click **Log out**. You should return to `/login`. Repeat the console request:
   expect `401`. Opening `/account`, `/security`, or `/reset` should redirect to
   `/login` as well.
5. Log in with the same credentials. You should see `/account` again. Log out
   and verify that a wrong password and an unknown email both show
   `Invalid email or password`. Registering the same email again should show
   `Email is already used`.

Use a fresh email if your database contains users from the removed dev login:
those users have `dev-no-password` instead of an Argon2 password hash and cannot
sign in with a password.

For the session research: logging out ends only the current session. A session
in a different browser stays active, matching the existing logout behavior.

## Checks

```bash
cd server
npm test

cd ../client
npm run lint
npm run build
```

The server tests run real route handlers, password hashing, and session logic
with mocked model storage and request/response objects. They check input
validation, duplicate registration, login errors, safe user responses, and
rejection of a revoked session token. They do not require a port or MongoDB;
use the manual test above to check the full browser/database flow.
