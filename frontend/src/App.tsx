import { ShieldCheck } from 'lucide-react'
import { useEffect, useState, useSyncExternalStore } from 'react'
import { currentTheme, subscribeToTheme, toggleTheme } from '../../shared/theme'
import { sessionExpiredEvent } from './data/api-client'
import { getSession, type User } from './data/auth'
import { AuthPage } from './pages/AuthPage'
import { Workspace } from './workspace/Workspace'

function App() {
  const [user, setUser] = useState<User | null>()
  const [startupError, setStartupError] = useState('')
  const [sessionNote, setSessionNote] = useState('')
  const [retries, setRetries] = useState(0)
  const darkMode = useSyncExternalStore(subscribeToTheme, currentTheme) === 'dark'

  useEffect(() => {
    const controller = new AbortController()
    void getSession(controller.signal).then(setUser).catch((error: unknown) => {
      if (!controller.signal.aborted) setStartupError(error instanceof Error ? error.message : 'Could not check your session.')
    })
    return () => controller.abort()
  }, [retries])

  useEffect(() => {
    function expireSession() {
      setSessionNote('Your session ended. Sign in again to continue.')
      setUser(null)
    }
    window.addEventListener(sessionExpiredEvent, expireSession)
    return () => window.removeEventListener(sessionExpiredEvent, expireSession)
  }, [])

  if (user === undefined) {
    return (
      <main className="startup-screen">
        <span className="auth-mark"><ShieldCheck size={23} /></span>
        <h1>VulnTriage</h1>
        <p role={startupError ? 'alert' : 'status'}>{startupError || 'Checking your session…'}</p>
        {startupError && <button className="review-button" type="button" onClick={() => {
          setStartupError('')
          setRetries((current) => current + 1)
        }}>Try again</button>}
      </main>
    )
  }

  if (!user) {
    return <AuthPage message={sessionNote} darkMode={darkMode} onToggleTheme={toggleTheme} onSignedIn={(signedInUser) => {
      setSessionNote('')
      setUser(signedInUser)
    }} />
  }

  return <Workspace key={user.id} user={user} darkMode={darkMode} onToggleTheme={toggleTheme} onSignedOut={() => setUser(null)} />
}

export default App
