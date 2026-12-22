import { ShieldCheck } from 'lucide-react'
import { useEffect, useState } from 'react'
import { AppShell, type PageKey } from '../components/AppShell'
import { ApiError } from '../data/api-client'
import { signOut, type User } from '../data/auth'
import { listScans, loadSampleReport, loadScanSettings, openSavedScan, scanRepository, type SavedScan, type ScanSettings, type ReviewFocus } from '../data/load-report'
import { ArchitecturePage } from '../pages/ArchitecturePage'
import { FindingDetailPage } from '../pages/FindingDetailPage'
import { FindingsPage } from '../pages/FindingsPage'
import { OverviewPage } from '../pages/OverviewPage'
import { RoadmapPage } from '../pages/RoadmapPage'
import type { Finding, ScanResult } from '../types/report'

const sampleReport = loadSampleReport()

interface WorkspaceProps {
  user: User
  darkMode: boolean
  onToggleTheme: () => void
  onSignedOut: () => void
}

export function Workspace({ user, darkMode, onToggleTheme, onSignedOut }: WorkspaceProps) {
  const [page, setPage] = useState<PageKey>('overview')
  const [selectedId, setSelectedId] = useState<string>()
  const [liveScan, setLiveScan] = useState<ScanResult>()
  const [showExample, setShowExample] = useState(false)
  const [repository, setRepository] = useState('')
  const [focus, setFocus] = useState<ReviewFocus>('security')
  const [scanError, setScanError] = useState('')
  const [scanRetryUntil, setScanRetryUntil] = useState<number>()
  const [savedChunks, setSavedChunks] = useState<number>()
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

  useEffect(() => {
    if (!scanRetryUntil) return
    const timer = window.setTimeout(() => setScanRetryUntil(undefined), Math.max(0, scanRetryUntil - Date.now()))
    return () => window.clearTimeout(timer)
  }, [scanRetryUntil])

  function selectReport(scan: ScanResult) {
    setLiveScan(scan)
    setShowExample(false)
    setSelectedId(undefined)
    setPage('overview')
  }

  async function startScan() {
    if (scanning || loadingReport || (scanRetryUntil && Date.now() < scanRetryUntil)) return
    setScanRetryUntil(undefined)
    setScanning(true)
    setSavedChunks(undefined)
    setScanError('')
    try {
      const scan = await scanRepository(repository.trim() || '.', focus)
      selectReport(scan)
      setHistoryError('')
      const { generated_at, project } = scan.report
      setHistory((current) => [{ id: scan.id, title: project.title, generated_at }, ...(current ?? [])].slice(0, 20))
    } catch (error) {
      if (error instanceof ApiError && error.status === 429) {
        if (error.retryAfterSeconds) setScanRetryUntil(Date.now() + error.retryAfterSeconds * 1000)
        setSavedChunks(error.savedChunks)
        setScanError(error.savedChunks ? 'Groq paused the scan. Completed chunks can be reused while the server stays on.' : error.message)
      } else {
        setScanError(error instanceof Error ? error.message : 'Scan failed.')
      }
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
          scanRetryUntil={scanRetryUntil}
          savedChunks={savedChunks}
          repository={repository}
          focus={focus}
          onFocusChange={(mode) => { setFocus(mode); setSavedChunks(undefined); setScanError('') }}
          scanSettings={scanSettings}
          history={history}
          historyError={historyError}
          loadingReport={loadingReport}
          onRepositoryChange={(path) => {
            setRepository(path)
            setSavedChunks(undefined)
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
        report ? <FindingsPage findings={findings} manualCount={report.summary.manual_review_count} onOpenManual={() => setPage("overview")} onSelectFinding={openFinding} />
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
