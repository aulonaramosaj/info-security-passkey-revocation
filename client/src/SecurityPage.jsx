import { useState } from 'react'
import { useLoaderData, useNavigate, useRevalidator } from 'react-router-dom'
import { startRegistration } from '@simplewebauthn/browser'
import { passkeyError } from './security.js'

const shortId = (id) => `…${id.slice(-6)}`
const formatDate = (date) => (date ? new Date(date).toLocaleString() : 'Never')

export default function SecurityPage() {
  const { passkeys, sessions } = useLoaderData()
  const revalidator = useRevalidator()
  const navigate = useNavigate()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function run(action) {
    setError('')
    setBusy(true)
    try {
      await action()
      revalidator.revalidate()
    } catch (error) {
      setError(error.message)
    } finally {
      setBusy(false)
    }
  }

  async function request(url, options) {
    const response = await fetch(url, options)
    if (response.status === 401) {
      navigate('/login', { replace: true })
      throw new Error('Your session has ended')
    }
    const data = await response.json()
    if (!response.ok) throw new Error(data.error || 'Something went wrong')
    return data
  }

  const addPasskey = () => run(async () => {
    const optionsJSON = await request('/api/passkeys/register/options', { method: 'POST' })
    let credential
    try {
      credential = await startRegistration({ optionsJSON })
    } catch (error) {
      throw passkeyError(error)
    }
    await request('/api/passkeys/register/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(credential),
    })
  })

  const deletePasskey = (id) => run(() => request(`/api/passkeys/${id}`, { method: 'DELETE' }))
  const endSession = (id) => run(() => request(`/api/sessions/${id}`, { method: 'DELETE' }))
  const endOtherSessions = () => run(() => request('/api/sessions/revoke-others', { method: 'POST' }))

  return (
    <>
      <h1>Security</h1>
      {error && <p className="error" role="alert">{error}</p>}

      <section>
        <h2>Passkeys</h2>
        {passkeys.length === 0 && <p className="muted">No passkeys yet.</p>}
        <ul className="list">
          {passkeys.map((passkey) => (
            <li key={passkey.id}>
              <div>
                <strong>Passkey {shortId(passkey.credentialId)}</strong>
                {passkey.current && <span className="badge">Used for this session</span>}
                <p className="muted">
                  Added {formatDate(passkey.createdAt)} · Last used {formatDate(passkey.lastUsedAt)}
                </p>
              </div>
              <button type="button" className="danger" disabled={busy}
                onClick={() => deletePasskey(passkey.id)}>
                Delete
              </button>
            </li>
          ))}
        </ul>
        <button type="button" disabled={busy} onClick={addPasskey}>Add a passkey</button>
      </section>

      <section>
        <h2>Active sessions</h2>
        <ul className="list">
          {sessions.map((session) => (
            <li key={session.id}>
              <div>
                <strong>
                  {session.authMethod === 'passkey'
                    ? `Passkey ${shortId(session.credentialId)}`
                    : 'Password'}
                </strong>
                {session.current && <span className="badge">This session</span>}
                <p className="muted">
                  Signed in {formatDate(session.createdAt)} · Last seen {formatDate(session.lastSeenAt)}
                </p>
              </div>
              {!session.current && (
                <button type="button" className="danger" disabled={busy}
                  onClick={() => endSession(session.id)}>
                  End
                </button>
              )}
            </li>
          ))}
        </ul>
        {sessions.length > 1 && (
          <button type="button" className="secondary" disabled={busy} onClick={endOtherSessions}>
            Log out all other sessions
          </button>
        )}
      </section>
    </>
  )
}
