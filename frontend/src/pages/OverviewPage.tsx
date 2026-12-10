import { AlertOctagon, AlertTriangle, ArrowDownRight, ArrowRight, ArrowUpRight, FileCode2, FolderSearch, History, ShieldCheck } from 'lucide-react'
import { SeverityBadge } from '../components/SeverityBadge'
import { StatCard } from '../components/StatCard'
import type { SavedScan, ScanSettings } from '../data/load-report'
import type { Finding, SecurityReport, Severity } from '../types/report'

interface OverviewPageProps {
  report?: SecurityReport
  reportId?: string
  scanning: boolean
  scanError: string
  scanSettings?: ScanSettings
  repository: string
  history?: SavedScan[]
  historyError: string
  loadingReport: boolean
  onRepositoryChange: (repository: string) => void
  onScan: () => void
  onSelectFinding: (finding: Finding) => void
  onOpenReport: (id: string) => void
  onShowExample: () => void
}

const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low']

function formatTimestamp(value: string) {
  return new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

export function OverviewPage({
  report, reportId, scanning, scanError, scanSettings, repository, history, historyError, loadingReport,
  onRepositoryChange, onScan, onSelectFinding, onOpenReport, onShowExample,
}: OverviewPageProps) {
  return (
    <div className="page-stack">
      <section className="page-heading overview-heading">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" /> Security workspace</div>
          <h1>{report?.project.title ?? 'Scan a repository'}</h1>
          <p className="page-subtitle">{report?.project.description ?? 'Select a local repository to scan its source files.'}</p>
        </div>
        {report && (
          <div className="report-meta">
            <span className="meta-label">{reportId ? 'Report generated' : 'Example report'}</span>
            <strong>{formatTimestamp(report.generated_at)}</strong>
            {reportId && <>
              <span className="meta-state"><span className="live-dot" /> {scanError || scanning ? 'Previous report' : 'Scan complete'}</span>
              <a className="review-button" href={`/api/report/${reportId}`} download="vulntriage-report.json">Download report</a>
            </>}
          </div>
        )}
      </section>

      <form className="panel scan-form" aria-busy={scanning} onSubmit={(event) => {
        event.preventDefault()
        if (!scanning && !loadingReport) onScan()
      }}>
        <label htmlFor="repository-path">Repository path</label>
        <div className="scan-controls">
          <input
            id="repository-path"
            value={repository}
            onChange={(event) => onRepositoryChange(event.target.value)}
            placeholder="/path/to/repository"
            autoComplete="off"
            spellCheck={false}
            maxLength={4096}
            aria-invalid={Boolean(scanError)}
            aria-describedby={scanError ? 'repository-help scan-error' : 'repository-help'}
            disabled={scanning || loadingReport}
          />
          <button className="vt-primary-action" type="submit" disabled={scanning || loadingReport}>
            <FolderSearch size={16} aria-hidden="true" /> {scanning ? 'Scanning…' : 'Run scan'}
          </button>
        </div>
        <p id="repository-help">
          {scanSettings?.local_paths === false ? 'Paste a path within the configured scan root. ' : 'Paste the full path to any local repository. '}
          {scanSettings?.scan_root_name ? <>Leave blank to scan <strong>{scanSettings.scan_root_name}</strong>.</> : 'Leave blank to scan the default folder.'}
        </p>
        {scanError && <p id="scan-error" className="scan-error" role="alert">{scanError}</p>}
        {scanning && <p role="status">Scanning source files…</p>}
      </form>

      {report && <ReportResults report={report} onSelectFinding={onSelectFinding} />}
      {report?.coverage && <section className="panel" aria-label="Scan coverage">
        <h2>Scan coverage</h2>
        {Object.entries(report.coverage.detected).map(([language, count]) =>
          <p key={language}>{language}: {count} discovered</p>)}
        {report.coverage.javascript.eligible > 0 && <p>
          JavaScript/TypeScript baseline: {report.coverage.javascript.scanned} of {report.coverage.javascript.eligible} checked
          {report.coverage.javascript.unavailable ? ' (parser unavailable)' : ''}
        </p>}
        <p>C# and C++ have no rule scanner in this build.</p>
      </section>}
      {report?.ai_scan && <section className="panel" aria-label="AI suggestions">
        <h2>AI suggestions</h2>
        {report.ai_scan.status === 'sampled' ?
          <p>Local AI sampled {report.ai_scan.reviewed} file(s). Suggestions are not confirmed findings.</p> :
          <p>AI review not run: {report.ai_scan.status.replaceAll('_', ' ')}. Static findings are still available.</p>}
        {report.ai_scan.suggestions.map((suggestion, index) =>
          <article key={index}>
            <h3>{suggestion.title}</h3><p>{suggestion.file}:{suggestion.line}</p>
            <p>{suggestion.rationale}</p><p>{suggestion.fix}</p>
          </article>)}
      </section>}


      <section className="panel scan-history" aria-busy={loadingReport}>
        <div className="panel-heading">
          <div><h2>Scan history</h2></div>
          <span className="panel-icon"><History size={17} /></span>
        </div>
        {historyError && <p className="scan-error" role="alert">{historyError}</p>}
        {loadingReport && <p role="status">Opening report…</p>}
        {!history && !historyError && <p role="status">Loading scan history…</p>}
        {history?.length === 0 && <p>Your completed scans will appear here.</p>}
        {history && history.length > 0 && (
          <ul className="history-list">
            {history.map((scan) => (
              <li key={scan.id}>
                <button type="button" className="history-row" onClick={() => onOpenReport(scan.id)} disabled={scanning || loadingReport || scan.id === reportId}>
                  <span><strong>{scan.title}</strong><small>{formatTimestamp(scan.generated_at)}</small></span>
                  {scan.id === reportId ? <small>Open report</small> : <ArrowRight size={16} aria-hidden="true" />}
                </button>
              </li>
            ))}
          </ul>
        )}
        {!report && <button className="text-button" type="button" onClick={onShowExample} disabled={scanning || loadingReport}>View an example report <ArrowRight size={14} /></button>}
      </section>
    </div>
  )
}

function ReportResults({ report, onSelectFinding }: { report: SecurityReport; onSelectFinding: (finding: Finding) => void }) {
  const { summary, findings } = report
  const cards = [
    { label: 'Total findings', value: summary.total_findings, icon: <ShieldCheck size={17} />, tone: 'neutral' as const },
    { label: 'Critical', value: summary.critical, icon: <AlertOctagon size={17} />, tone: 'critical' as const },
    { label: 'High', value: summary.high, icon: <AlertTriangle size={17} />, tone: 'high' as const },
    { label: 'Medium', value: summary.medium, icon: <ArrowUpRight size={17} />, tone: 'medium' as const },
    { label: 'Low', value: summary.low, icon: <ArrowDownRight size={17} />, tone: 'low' as const },
    { label: 'Files scanned', value: summary.files_scanned, icon: <FileCode2 size={17} />, tone: 'neutral' as const },
  ]
  const maxCount = Math.max(...severityOrder.map((severity) => summary[severity]), 1)

  return (
    <>
      <section className="stat-grid" aria-label="Finding summary">
        {cards.map((card) => <StatCard key={card.label} {...card} />)}
      </section>
      <section className="overview-grid">
        <article className="panel severity-panel">
          <div className="panel-heading">
            <div><h2>Findings by severity</h2></div>
            <span className="panel-icon"><ShieldCheck size={17} /></span>
          </div>
          <div className="severity-chart">
            <div className="severity-bars">
              {severityOrder.map((severity) => {
                const count = summary[severity]
                return (
                  <div className="severity-bar-row" key={severity}>
                    <SeverityBadge severity={severity} />
                    <div className="bar-track" aria-label={`${count} ${severity} findings`}>
                      <div className={`bar-fill fill-${severity}`} style={{ width: `${(count / maxCount) * 100}%` }} />
                    </div>
                    <strong className="bar-count">{count}</strong>
                  </div>
                )
              })}
            </div>
          </div>
        </article>

        <article className="panel recent-panel">
          <div className="panel-heading"><div><h2>Top findings</h2></div></div>
          {findings.length === 0 ? (
            <div className="empty-state compact-empty">
              <ShieldCheck size={22} />
              <strong>{summary.files_scanned === 0 ? 'No Python files scanned' : 'No findings under the current rules'}</strong>
              {summary.files_scanned === 0 && <span>Choose a folder with readable Python files.</span>}
            </div>
          ) : (
            <div className="recent-list">
              {findings.slice(0, 4).map((finding) => (
                <button type="button" className="recent-row" key={finding.id} onClick={() => onSelectFinding(finding)}>
                  <span className={`recent-indicator severity-${finding.severity}`} />
                  <span className="recent-copy">
                    <strong>{finding.title}</strong>
                    <span className="mono">{finding.file}:{finding.line}</span>
                  </span>
                  <SeverityBadge severity={finding.severity} />
                </button>
              ))}
            </div>
          )}
        </article>
      </section>
    </>
  )
}
