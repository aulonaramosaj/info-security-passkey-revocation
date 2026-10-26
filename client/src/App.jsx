import { useState } from 'react'
import {
  createBrowserRouter,
  Link,
  Navigate,
  Outlet,
  redirect,
  RouterProvider,
  useLoaderData,
  useNavigate,
  useOutletContext,
} from 'react-router-dom'
import { startAuthentication } from '@simplewebauthn/browser'
import SecurityPage from './SecurityPage.jsx'
import { loadSecurity, passkeyError } from './security.js'
import './App.css'

async function loadUser() {
  const response = await fetch('/api/me')
  if (response.status === 401) throw redirect('/login')
  if (!response.ok) throw new Error('Could not load your account')
  return response.json()
}

function LoginPage() {
  const [register, setRegister] = useState(false)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const navigate = useNavigate()

  async function handleSubmit(event) {
    event.preventDefault()
    setError('')
    setBusy(true)
    try {
      const response = await fetch(register ? '/api/register' : '/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password }),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error || 'Sign in failed')
      navigate('/account', { replace: true })
    } catch (error) {
      setError(error.message)
    } finally {
      setBusy(false)
    }
  }

  async function signInWithPasskey() {
    setError('')
    setBusy(true)
    try {
      const optionsResponse = await fetch('/api/passkeys/login/options', { method: 'POST' })
      const optionsJSON = await optionsResponse.json()
      if (!optionsResponse.ok) throw new Error(optionsJSON.error || 'Passkey sign-in failed')

      let credential
      try {
        credential = await startAuthentication({ optionsJSON })
      } catch (error) {
        throw passkeyError(error)
      }

      const response = await fetch('/api/passkeys/login/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(credential),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error || 'Passkey sign-in failed')
      navigate('/account', { replace: true })
    } catch (error) {
      setError(error.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="card">
      <p className="muted">Information Security research prototype</p>
      <h1>{register ? 'Create an account' : 'Sign in'}</h1>
      <form onSubmit={handleSubmit}>
        <label htmlFor="email">Email</label>
        <input id="email" type="email" autoComplete="email" required
          value={email} onChange={(event) => setEmail(event.target.value)} />
        <label htmlFor="password">Password</label>
        <input id="password" type="password" required
          minLength={register ? 8 : undefined}
          autoComplete={register ? 'new-password' : 'current-password'}
          value={password} onChange={(event) => setPassword(event.target.value)} />
        {error && <p className="error" role="alert">{error}</p>}
        <button disabled={busy} type="submit">
          {busy ? 'Please wait…' : register ? 'Register' : 'Log in'}
        </button>
      </form>
      <p><Link to="/reset">Forgot password?</Link></p>
      <button className="secondary" type="button" disabled={busy} onClick={() => {
        setRegister(!register)
        setError('')
        setPassword('')
      }}>
        {register ? 'Already have an account? Log in' : 'Need an account? Register'}
      </button>
      <div className="passkey">
        <button type="button" disabled={busy} onClick={signInWithPasskey}>
          Sign in with passkey
        </button>
      </div>
    </main>
  )
}

function AccountLayout() {
  const user = useLoaderData()
  return (
    <main className="card">
      <nav aria-label="Account navigation">
        <Link to="/account">Account</Link>
        <Link to="/security">Security</Link>
      </nav>
      <Outlet context={user} />
    </main>
  )
}

function AccountPage() {
  const user = useOutletContext()
  const navigate = useNavigate()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function logout() {
    setError('')
    setBusy(true)
    try {
      const response = await fetch('/api/logout', { method: 'POST' })
      if (!response.ok && response.status !== 401) {
        throw new Error('Could not log out. Please try again.')
      }
      navigate('/login', { replace: true })
    } catch (error) {
      setError(error.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <h1>Your account</h1>
      <p>Signed in as <strong>{user.email}</strong></p>
      {error && <p className="error" role="alert">{error}</p>}
      <button type="button" disabled={busy} onClick={logout}>
        {busy ? 'Logging out…' : 'Log out'}
      </button>
    </>
  )
}

function PlaceholderPage({ title }) {
  return <><h1>{title}</h1><p>This page is coming later.</p></>
}

function AccountError() {
  return (
    <main className="card">
      <h1>Account unavailable</h1>
      <p>Could not load your account. Check that the server is running and try again.</p>
      <a href="/account">Try again</a>
    </main>
  )
}

const router = createBrowserRouter([
  { path: '/login', element: <LoginPage /> },
  {
    path: '/reset',
    element: (
      <main className="card">
        <PlaceholderPage title="Reset password" />
        <Link to="/login">Back to login</Link>
      </main>
    ),
  },
  {
    loader: loadUser,
    // Recheck the session on every navigation between protected pages.
    shouldRevalidate: () => true,
    element: <AccountLayout />,
    errorElement: <AccountError />,
    children: [
      { path: '/account', element: <AccountPage /> },
      {
        path: '/security',
        loader: loadSecurity,
        shouldRevalidate: () => true,
        element: <SecurityPage />,
      },
    ],
  },
  { path: '*', element: <Navigate to="/account" replace /> },
])

export default function App() {
  return <RouterProvider router={router} />
}
