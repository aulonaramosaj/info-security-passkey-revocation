import { useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'

export default function ResetPage() {
  const [searchParams] = useSearchParams()
  const token = searchParams.get('token')
  const resetting = token !== null
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const navigate = useNavigate()

  async function handleSubmit(event) {
    event.preventDefault()
    setError('')
    setMessage('')
    if (resetting && password !== confirmPassword) {
      setError('Passwords do not match')
      return
    }

    setBusy(true)
    try {
      const response = await fetch(resetting ? '/api/password/reset' : '/api/password/forgot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(resetting ? { token, password } : { email }),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error || 'Could not reset your password. Please try again.')
      if (resetting) {
        navigate('/login', {
          replace: true,
          state: { message: 'Password changed, please log in' },
        })
      } else {
        setMessage('If an account exists for this email, a reset link has been sent. (For this prototype, the link is printed in the server console.)')
      }
    } catch (error) {
      setError(error.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="card">
      <h1>{resetting ? 'Choose a new password' : 'Reset password'}</h1>
      <form onSubmit={handleSubmit}>
        {resetting ? (
          <>
            <label htmlFor="new-password">New password</label>
            <input id="new-password" type="password" autoComplete="new-password" required minLength={8}
              value={password} onChange={(event) => setPassword(event.target.value)} />
            <label htmlFor="confirm-password">Confirm password</label>
            <input id="confirm-password" type="password" autoComplete="new-password" required minLength={8}
              value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} />
          </>
        ) : (
          <>
            <label htmlFor="reset-email">Email</label>
            <input id="reset-email" type="email" autoComplete="email" required
              value={email} onChange={(event) => setEmail(event.target.value)} />
          </>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        {message && <p role="status">{message}</p>}
        <button type="submit" disabled={busy}>
          {busy ? 'Please wait…' : resetting ? 'Change password' : 'Send reset link'}
        </button>
      </form>
      <p><Link to="/login">Back to login</Link></p>
    </main>
  )
}
