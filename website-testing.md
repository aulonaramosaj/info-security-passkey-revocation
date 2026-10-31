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

## eBay


| Case                        | Session ended? | Passkey stopped working? | What happened                                                                                                                       |
| --------------------------- | :------------: | :----------------------: | ----------------------------------------------------------------------------------------------------------------------------------- |
| Delete attacker's passkey   | ❌              | ✅                        | Still logged in about 24 hours; the deleted passkey no longer worked                                                                |
| Reset password              | ✅              | ✅                        | Logged out right away, and all passkeys were removed from the account (the owner's too), so the attacker's passkey no longer worked |
| Sign out attacker's session | –              | –                        | Not available: no way to sign out a single session; eBay's advice is to change the password (see Reset password)                    |


Notes:


- Both passkeys were listed and could be told apart.
- Email alert when a passkey is added and when a new device signs in, but none when a passkey is removed.
- The "Sign-in activity" page shows the owner's own session as "Device: Unknown" and the attacker's as "OS X (Firefox)", both with the same location, so the attacker's session can look like the more familiar one.
- The page says: "Devices or activity look unfamiliar? Change your password, which will sign out all devices".
- The owner is logged in automatically after a password reset.
- After the reset, no passkey option was shown at sign-in, and no passkeys were listed.
- The password-change email does not mention passkeys, so the owner is not told that their own passkey was also removed.


## Adobe


| Case                      | Session ended? | Passkey stopped working? | What happened                                                                                                                                              |
| ------------------------- | :------------: | :----------------------: | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Delete attacker's passkey | ❌              | ⏳                        | Still logged in about 24 hour check after the removal.                                                                                                     |
| Reset password            | ✅              | ❌                        | Logged out right away ("sign out of all sessions" checkbox ticked by default), but the attacker logged back in with their passkey without the new password |
| End attacker's session    | ✅              | ❌                        | Logged out right away, but the attacker logged straight back in with their passkey                                                                         |


Notes:


- Adobe asked for an email verification code before adding the passkey.
- Passkeys are named by device and browser (e.g. "Mac_Mac OS X_Firefox") and show "Last used", so the owner can tell them apart.
- Email alert from Adobe when a passkey is added. Not removal email.
- The active sessions list shows browser, OS, date and location, with "End session" for each session and "End all sessions".
- The "End active session" popup and the password-change email do not mention passkeys.
- After the password reset and after ending the session, the attacker's passkey was still listed.


## Dropbox


| Case                        | Session ended? | Passkey stopped working? | What happened                                                                                                                               |
| --------------------------- | :------------: | :----------------------: | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Delete attacker's passkey   | ❌              | ✅                        | Still logged in at 10 h 48 min after removal. The 24-hour check was missed. At 32 h 13 min, Dropbox showed "Your session has expired"; the exact expiry time and cause are unknown. A sign-in attempt with the deleted passkey did not succeed |
| Reset password              | ✅              | ❌                        | Logged out at the first refresh, but the attacker signed back in with their passkey without the new password                                |
| Sign out attacker's session | ✅              | ❌                        | Logged out at the first refresh, but the attacker signed straight back in with their passkey, without a password or email code              |


Notes:


- Passkeys are labeled by where they are stored ("Chrome on Mac", "Bitwarden"), so the owner can tell them apart.
- After deletion, the passkey stays in Bitwarden, but a sign-in attempt shows "No passkeys found for this application" in Bitwarden. No successful sign-in occurred; this does not establish that Dropbox received and rejected a cryptographic assertion. Only the owner's passkey was listed.
- The session list (Security → Web browsers) lets the owner sign out a single session. Dropbox confirmed "Successfully logged out of remote web session", and the session disappeared from the list.

## Shopify

The attacker could not add a passkey, so the three tests could not be run.

| Case | Session ended? | Passkey stopped working? | What happened |
|------|:--------------:|:------------------------:|---------------|
| Delete attacker's passkey | – | – | Not applicable: the attacker could not add a passkey |
| Reset password | – | – | Not applicable |
| Sign out attacker's session | – | – | Not applicable |

Notes:

- Tested with a new account.
- Shopify requires a verified email before a passkey can be created.
- After the email was verified, Shopify asked both browsers (owner and attacker) to log in again.
- The attacker could log in with the password from a new browser (Firefox).
- When the attacker tried to create a passkey, Shopify asked to "Verify your account to continue" with the existing passkey (the owner's). "Can't use your passkey?" only led back to the password login, and the same prompt appeared again, so the attacker could not add a passkey.
- An attacker who only knows the password could not add their own passkey.

## LinkedIn

| Case                      | Session ended? | Passkey stopped working? | What happened                                                                                                                                                             |
| ------------------------- | :------------: | :----------------------: | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Delete attacker's passkey | ❌              | ✅                        | Still logged in right after the removal; the deleted passkey no longer worked                                                                                             |
| Reset password            | ✅              | ❌                        | Logged out right away ("Require all devices to sign in with new password" ticked by default), but the attacker signed back in with their passkey without the new password |
| End attacker's session    | ✅              | ❌                        | Logged out right away, but the attacker signed straight back in with their passkey                                                                                        |

Notes:

- Adding a passkey requires the password and an email code. The attacker knew the password and could read the code, so this did not stop them.
- Removing a passkey and ending a session both require the password.
- Passkeys are named "Passkey 1", "Passkey 2", with the browser and OS where they were created, an approximate location and the date.
- The approximate location was wrong, so it does not help the owner.
- LinkedIn has a "Remove all passkeys" button, the only site so far with one.
- When removing a passkey, LinkedIn warns that it must also be removed manually from the password manager.
- The sessions list shows browser, OS, IP address, internet provider, approximate location and last access.
- The owner is logged in automatically after a password reset.
- The option "Require all devices to sign in with new password" ended the session, but the passkey still let the attacker in without the new password.
- After the password reset and after ending the session, the attacker's passkey was still listed.
- The password-change email does not mention passkeys.
- Email alerts just for Remember me feature.

## Atlassian

| Case                      | Session ended? | Passkey stopped working? | What happened                                                                                      |
| ------------------------- | :------------: | :----------------------: | -------------------------------------------------------------------------------------------------- |
| Delete attacker's passkey | ❌              | ✅                        | Still logged in right after the removal; the deleted passkey no longer worked                      |
| Reset password            | ✅              | ❌                        | Logged out right away, but the attacker logged back in with their passkey without the new password |
| Log out attacker's device | ✅              | ❌                        | Logged out right away, but the attacker logged straight back in with their passkey                 |

Notes:

- Adding a passkey requires an email code. 
- Email alert when a passkey is added and when one is removed.
- No "log out of other sessions" option was shown during the password reset, but the attacker's session ended anyway.
- The "Recent devices" list shows device, browser and version, IP address and last active, with "Log out" for each device and "Log out of all other devices".
- Atlassian's help page for suspicious activity recommends logging out of devices, but does not mention passkeys.
- After the password reset, the attacker's passkey is still listed.
- The password-change email doesn't mention passkeys.