import { ArrowRight, Eye, EyeOff, FileSearch, GitPullRequest, Moon, ShieldCheck, Sun } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { signIn, signUp, type User } from '../data/auth'

interface AuthPageProps {
  onSignedIn: (user: User) => void
  message?: string
  darkMode: boolean
  onToggleTheme: () => void
}

export function AuthPage({ onSignedIn, message, darkMode, onToggleTheme }: AuthPageProps) {
  const [registering, setRegistering] = useState(false)
  const [name, setName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')

  function switchMode() {
    setRegistering((current) => !current)
    setPassword('')
    setShowPassword(false)
    setError('')
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (pending) return
    setError('')
    setPending(true)
    try {
      const credentials = { email: email.trim(), password }
      const user = registering ? await signUp({ ...credentials, name: name.trim() }) : await signIn(credentials)
      onSignedIn(user)
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'Something went wrong. Try again.')
    } finally {
      setPending(false)
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-intro" aria-label="About VulnTriage">
        <div className="auth-header">
          <a className="auth-brand" href={import.meta.env.VITE_SHOWCASE_URL || '/'} aria-label="About VulnTriage"><span className="auth-mark"><ShieldCheck size={23} /></span>VulnTriage Agent</a>
          <button className="theme-toggle auth-theme-toggle" type="button" onClick={onToggleTheme} aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}>
            {darkMode ? <Sun size={16} /> : <Moon size={16} />}
          </button>
        </div>
        <div className="auth-intro-content">
          <h1>Python security<br />review workspace</h1>
          <p>Scan a local repository, understand what the scanner found, and review fixes before applying them.</p>
          <ul className="auth-capabilities">
            <li><FileSearch size={18} /> Scan Python source files</li>
            <li><ShieldCheck size={18} /> Follow findings and taint traces</li>
            <li><GitPullRequest size={18} /> Validate and export supported patches</li>
          </ul>
        </div>
        <span className="auth-local-label">LOCAL DEVSECOPS WORKSPACE</span>
      </section>

      <section className="auth-main" aria-labelledby="auth-heading">
        <div className="auth-panel">
          <h2 id="auth-heading">{registering ? 'Create your account' : 'Sign in to VulnTriage'}</h2>
          <p>{registering ? 'Set up your account on this device.' : 'Access your scans and patch reviews.'}</p>
          {message && <p className="auth-notice" role="status">{message}</p>}
          <form className="auth-form" onSubmit={submit} aria-busy={pending}>
            {registering && (
              <label>
                Display name
                <input name="name" autoComplete="name" value={name} onChange={(event) => setName(event.target.value)} required maxLength={80} />
              </label>
            )}
            <label>
              Email address
              <input name="email" type="email" autoComplete="username" value={email} onChange={(event) => setEmail(event.target.value)} required maxLength={254} />
            </label>
            <div className="auth-password-field">
              <label htmlFor="account-password">Password</label>
              <div className="auth-password-input">
                <input
                  id="account-password" name="password" type={showPassword ? 'text' : 'password'}
                  autoComplete={registering ? 'new-password' : 'current-password'} required
                  minLength={registering ? 15 : undefined} maxLength={128}
                  aria-describedby={registering ? 'password-hint' : undefined}
                  value={password} onChange={(event) => setPassword(event.target.value)}
                />
                <button className="auth-visibility" type="button" onClick={() => setShowPassword((current) => !current)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}>
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
              {registering && <small id="password-hint">Use at least 15 characters.</small>}
            </div>
            {error && <p className="auth-error" role="alert">{error}</p>}
            <button type="submit" className="auth-submit vt-primary-action" disabled={pending}>
              {pending ? (registering ? 'Creating account…' : 'Signing in…') : (registering ? 'Create account' : 'Sign in')}
              <ArrowRight size={17} aria-hidden="true" />
            </button>
          </form>
          <p className="auth-switch">
            {registering ? 'Already have an account?' : 'New to VulnTriage?'}{' '}
            <button type="button" onClick={switchMode} disabled={pending}>{registering ? 'Sign in' : 'Create an account'}</button>
          </p>
        </div>
      </section>
    </main>
  )
}
