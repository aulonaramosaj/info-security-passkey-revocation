# Website Testing

Results from testing real websites with our own test accounts. The owner uses one browser, and the attacker uses another browser with their own passkey.

## GitHub

| Case | Session ended? | Passkey stopped working? | What happened |
|------|:--------------:|:------------------------:|---------------|
| Log out attacker's session | ✅ | ❌ | Logged out, but the attacker just logged back in with their passkey |
| Delete attacker's passkey | ❌ | ✅ | The passkey stopped working, but the attacker was still logged in 24 hours later |
| Reset password | ✅ | ❌ | Logged out, but the attacker's passkey kept working |
