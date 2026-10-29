# Website Testing

Results from testing real websites with our own test accounts. The owner uses one browser, and the attacker uses another browser with their own passkey. Before each test, the attacker logs in with their passkey.

## GitHub

| Case | Session ended? | Passkey stopped working? | What happened |
|------|:--------------:|:------------------------:|---------------|
| Log out attacker's session | ✅ | ❌ | Logged out, but the attacker just logged back in with their passkey |
| Delete attacker's passkey | ❌ | ✅ | The passkey stopped working, but the attacker was still logged in 24 hours later |
| Reset password | ✅ | ❌ | Logged out, but the attacker's passkey kept working |

Notes:

- Email alert when a passkey is added.
- Sessions list shows both sessions with the same city and IP, so the attacker's session is hard to recognize.

## Amazon

| Case | Session ended? | Passkey stopped working? | What happened |
|------|:--------------:|:------------------------:|---------------|
| Delete attacker's passkey | ✅ | ✅ | The attacker was logged out at the next page refresh, and the passkey no longer worked |
| Reset password | ✅ | ❌ | Logged out, but the attacker logged back in with their passkey without the new password |
| "Sign-out everything" | ❌ | ❌ | Still logged in after ~24 hours (Amazon says up to 15 minutes), with orders and addresses still visible. Only Login & Security was blocked behind a forced password reset. After the owner completed that reset, the attacker was logged out but logged straight back in with their passkey |

Notes:

- No list of active sessions is visible to the owner.
- Passkeys are labeled only by where they are stored (e.g. "Bitwarden") and the setup date.
- Email alert when a passkey is added, but none when one is removed.
- The password-change email does not mention passkeys.
- The owner is logged in automatically after a password reset.
- The "Compromised account?" wizard does not mention passkeys and showed "0 apps signed in" while the attacker was logged in.
- The forced password reset after "Sign-out everything" uses the same flow as a normal reset and does not mention passkeys.
- Sensitive pages (Login & Security) require a login within the last 15 minutes, so session checks were done on Returns & Orders.
- After deletion, the passkey stays in Bitwarden but Amazon no longer accepts it.

## Google

The attacker could not add a passkey, so the three tests could not be run.

| Case | Session ended? | Passkey stopped working? | What happened |
|------|:--------------:|:------------------------:|---------------|
| Delete attacker's passkey | – | – | Not applicable: the attacker could not add a passkey |
| Reset password | – | – | Not applicable |
| Sign out attacker's session | – | – | Not applicable |

Notes:

- The owner used Safari (passkey saved in iCloud Keychain) instead of Chrome.
- The attacker signed in from a new browser (Firefox) with the correct password.
- When the attacker opened the passkey settings, Google asked to verify with the existing passkey only. There was no option to use the password, even after "Skip password when possible" was turned off.
- After the owner deleted their own passkey, Google blocked the attacker with "We couldn't verify it's you" and asked them to use a familiar device or Wi-Fi network.
- We did not try to get around the check.
- An attacker who only knows the password could not add their own passkey from a new browser.

## Microsoft

| Case | Session ended? | Passkey stopped working? | What happened |
|------|:--------------:|:------------------------:|---------------|
| Delete attacker's passkey | ✅ | ✅ | Logged out at the next refresh, and the deleted passkey was no longer accepted |
| Reset password | ✅ | ❌ | Logged out right away, but the attacker logged back in with their passkey without the new password |
| "Sign out everywhere" | ✅ | ❌ | Logged out right away (Microsoft says it can take up to 24 hours), but the attacker logged straight back in with their passkey |

Notes:

- Email alert when a passkey is added and when it is removed.
- Sign-in activity shows the browser and OS (Firefox vs Chrome) and there is no list of active sessions with a button to end one.
- Security pages ask for an email code ("you're accessing sensitive info") even while logged in.
- After deletion, the passkey stays in Bitwarden but Microsoft no longer accepts it.
- After the password reset, the attacker's passkey is still listed.
- The password-change email does not mention passkeys.
- After "Sign out everywhere", the page briefly showed the account (cached), then redirected to sign-in.
- The "Sign out everywhere" description says it is for when "someone might have unauthorized access to your account" and that it signs you out "within 24 hours". It does not mention passkeys or suggest checking them.
- After "Sign out everywhere", the attacker's passkey is still listed.
- No email was sent after "Sign out everywhere".