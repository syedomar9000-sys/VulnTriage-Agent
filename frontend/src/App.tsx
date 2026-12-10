import { ShieldCheck } from 'lucide-react'
import { useEffect, useState, useSyncExternalStore } from 'react'
import { currentTheme, subscribeToTheme, toggleTheme } from '../../shared/theme'
import { AppShell, type PageKey } from './components/AppShell'
import { sessionExpiredEvent } from './data/api-client'
import { getSession, signOut, type User } from './data/auth'
import { listScans, loadSampleReport, loadScanSettings, openSavedScan, scanRepository, type SavedScan, type ScanSettings } from './data/load-report'
import { ArchitecturePage } from './pages/ArchitecturePage'
import { AuthPage } from './pages/AuthPage'
import { FindingDetailPage } from './pages/FindingDetailPage'
import { FindingsPage } from './pages/FindingsPage'
import { OverviewPage } from './pages/OverviewPage'
import { RoadmapPage } from './pages/RoadmapPage'
import type { Finding, ScanResult } from './types/report'

const sampleReport = loadSampleReport()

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

interface WorkspaceProps {
  user: User
  darkMode: boolean
  onToggleTheme: () => void
  onSignedOut: () => void
}

function Workspace({ user, darkMode, onToggleTheme, onSignedOut }: WorkspaceProps) {
  const [page, setPage] = useState<PageKey>('overview')
  const [selectedId, setSelectedId] = useState<string>()
  const [liveScan, setLiveScan] = useState<ScanResult>()
  const [showExample, setShowExample] = useState(false)
  const [repository, setRepository] = useState('')
  const [scanError, setScanError] = useState('')
  const [scanning, setScanning] = useState(false)
  const [loadingReport, setLoadingReport] = useState(false)
  const [history, setHistory] = useState<SavedScan[]>()
  const [historyError, setHistoryError] = useState('')
  const [scanSettings, setScanSettings] = useState<ScanSettings>()
  const [signingOut, setSigningOut] = useState(false)
  const [signOutError, setSignOutError] = useState('')
  const report = liveScan?.report ?? (showExample ? sampleReport : undefined)
  const findings = report?.findings ?? []
  const selectedFinding = findings.find((finding) => finding.id === selectedId)

  useEffect(() => {
    const controller = new AbortController()
    void loadScanSettings(controller.signal).then(setScanSettings).catch(() => {})
    void listScans(controller.signal).then((scans) => {
      setHistory((existing) => [...(existing ?? []), ...scans.filter((scan) => !existing?.some((item) => item.id === scan.id))].slice(0, 20))
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) setHistoryError(error instanceof Error ? error.message : 'Could not load scan history.')
    })
    return () => controller.abort()
  }, [])

  function selectReport(scan: ScanResult) {
    setLiveScan(scan)
    setShowExample(false)
    setSelectedId(undefined)
    setPage('overview')
  }

  async function startScan() {
    setScanning(true)
    setScanError('')
    try {
      const scan = await scanRepository(repository.trim() || '.')
      selectReport(scan)
      setHistoryError('')
      const { generated_at, project } = scan.report
      setHistory((current) => [{ id: scan.id, title: project.title, generated_at }, ...(current ?? [])].slice(0, 20))
    } catch (error) {
      setScanError(error instanceof Error ? error.message : 'Scan failed.')
    } finally {
      setScanning(false)
    }
  }

  async function loadReport(id: string) {
    setLoadingReport(true)
    setHistoryError('')
    try {
      selectReport(await openSavedScan(id))
      setScanError('')
    } catch (error) {
      setHistoryError(error instanceof Error ? error.message : 'Could not open this report.')
    } finally {
      setLoadingReport(false)
    }
  }

  async function logout() {
    setSigningOut(true)
    setSignOutError('')
    try {
      await signOut()
      onSignedOut()
    } catch (error) {
      setSignOutError(error instanceof Error ? error.message : 'Could not sign out.')
    } finally {
      setSigningOut(false)
    }
  }

  function openFinding(finding: Finding) {
    setSelectedId(finding.id)
    setPage('detail')
  }

  function updateFinding(updated: Finding) {
    setLiveScan((current) => current && current.id === liveScan?.id ? {
      ...current,
      report: { ...current.report, findings: current.report.findings.map((finding) => finding.id === updated.id ? updated : finding) },
    } : current)
  }

  return (
    <AppShell
      user={user}
      currentPage={page}
      onNavigate={(next) => {
        setSelectedId(undefined)
        setPage(next)
      }}
      darkMode={darkMode}
      onToggleTheme={onToggleTheme}
      onSignOut={logout}
      signingOut={signingOut}
      selectedFinding={selectedFinding}
      findingCount={report ? findings.length : undefined}
      repositoryTitle={liveScan?.report.project.title}
      reportState={liveScan ? 'live' : showExample ? 'example' : 'empty'}
      scanning={scanning}
      scanFailed={Boolean(scanError)}
    >
      {signOutError && <p className="workspace-alert" role="alert">{signOutError}</p>}
      {page === 'overview' && (
        <OverviewPage
          report={report}
          reportId={liveScan?.id}
          scanning={scanning}
          scanError={scanError}
          repository={repository}
          scanSettings={scanSettings}
          history={history}
          historyError={historyError}
          loadingReport={loadingReport}
          onRepositoryChange={(path) => {
            setRepository(path)
            setScanError('')
          }}
          onScan={startScan}
          onSelectFinding={openFinding}
          onOpenReport={loadReport}
          onShowExample={() => setShowExample(true)}
        />
      )}
      {page === 'roadmap' && <RoadmapPage />}
      {page === 'findings' && (
        report ? <FindingsPage findings={findings} onSelectFinding={openFinding} />
          : <section className="panel empty-state"><ShieldCheck size={22} /><h1>No scan report yet</h1><button type="button" className="review-button" onClick={() => setPage('overview')}>Go to overview</button></section>
      )}
      {page === 'architecture' && <ArchitecturePage />}
      {page === 'detail' && selectedFinding && (
        <FindingDetailPage
          finding={selectedFinding}
          sample={!liveScan}
          endpoint={liveScan && `/api/scan/${liveScan.id}/findings/${selectedFinding.id}`}
          aiEnabled={liveScan?.ai_enabled}
          onUpdate={updateFinding}
          onBack={() => setPage('findings')}
        />
      )}
    </AppShell>
  )
}

export default App
