import { redirect } from 'react-router-dom'

export async function loadSecurity() {
  const [passkeys, sessions] = await Promise.all([
    fetch('/api/passkeys'),
    fetch('/api/sessions'),
  ])
  if (passkeys.status === 401 || sessions.status === 401) throw redirect('/login')
  if (!passkeys.ok || !sessions.ok) throw new Error('Could not load security settings')
  return { passkeys: await passkeys.json(), sessions: await sessions.json() }
}

// Turns browser WebAuthn errors into messages a user can act on
export function passkeyError(error) {
  let message = error?.message || 'Passkey request failed.'
  if (error?.name === 'NotAllowedError') message = 'The passkey prompt was cancelled or timed out.'
  if (error?.name === 'InvalidStateError') message = 'This device already has a passkey for this account.'
  return new Error(message, { cause: error })
}
