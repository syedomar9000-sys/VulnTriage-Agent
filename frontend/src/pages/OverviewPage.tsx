import { AiSuggestions } from '../components/overview/AiSuggestions'
import { ReportResults } from '../components/overview/ReportResults'
import { ScanCoverage } from '../components/overview/ScanCoverage'
import { ScanForm } from '../components/overview/ScanForm'
import { ScanHistory } from '../components/overview/ScanHistory'
import { formatTimestamp } from '../components/overview/formatTimestamp'
import type { SavedScan, ScanSettings, ReviewFocus } from '../data/load-report'
import type { Finding, SecurityReport } from '../types/report'

interface OverviewPageProps {
  report?: SecurityReport
  reportId?: string
  scanning: boolean
  scanError: string
  scanRetryUntil?: number
  savedChunks?: number
  scanSettings?: ScanSettings
  repository: string
  focus: ReviewFocus
  onFocusChange: (focus: ReviewFocus) => void
  history?: SavedScan[]
  historyError: string
  loadingReport: boolean
  onRepositoryChange: (repository: string) => void
  onScan: () => void
  onSelectFinding: (finding: Finding) => void
  onOpenReport: (id: string) => void
  onShowExample: () => void
}

export function OverviewPage({
  report, reportId, scanning, scanError, scanRetryUntil, savedChunks, scanSettings, repository, focus, onFocusChange, history, historyError, loadingReport,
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

      <ScanForm
        scanning={scanning}
        loadingReport={loadingReport}
        scanError={scanError}
        scanRetryUntil={scanRetryUntil}
        savedChunks={savedChunks}
        scanSettings={scanSettings}
        repository={repository}
        focus={focus}
        onFocusChange={onFocusChange}
        onRepositoryChange={onRepositoryChange}
        onScan={onScan}
      />
      {report && <ReportResults report={report} onSelectFinding={onSelectFinding} />}
      {report?.policy_review && (
        <article className="panel recent-panel" aria-label="Report permissions results">
          <div className="panel-heading"><h2>Report permissions</h2></div>
          <p className="mono">{report.policy_review.file} · {report.policy_review.function}</p>
          {report.policy_review.status !== 'checked' && <p>Could not establish the returned fields. No permission decision made.</p>}
          {report.policy_review.rows.map((row, idx) => <p key={idx}>
            <code>{row.field}</code> (line {row.line}): <strong>{row.decision === 'not_allowed' ? 'Not allowed' : row.decision === 'allowed' ? 'Allowed' : 'Unknown — no policy'}</strong>
          </p>)}
        </article>
      )}
      {report?.review_coverage && (
        <article className="panel recent-panel" aria-label="Source review coverage">
          <div className="panel-heading"><h2>Source review coverage</h2></div>
          <p>{report.review_coverage.files_reviewed.length} of {report.review_coverage.files_eligible} eligible files reviewed, across {report.review_coverage.chunks_reviewed} chunks.</p>
          {Boolean(report.review_coverage.chunks_at_finding_limit) && <p>{report.review_coverage.chunks_at_finding_limit} chunks reached the findings limit. More findings may exist.</p>}
          {Boolean(report.review_coverage.short_retries) && <p>Resumed {report.review_coverage.short_retries} interrupted chunk after a short provider cooldown.</p>}
          {report.review_coverage.files_skipped.length > 0 && <details>
            <summary>Skipped files ({report.review_coverage.files_skipped.length})</summary>
            <ul>{report.review_coverage.files_skipped.map((file) => <li key={file}><code>{file}</code></li>)}</ul>
          </details>}
        </article>
      )}
      {report?.coverage && <ScanCoverage coverage={report.coverage} />}
      {report?.ai_scan && <AiSuggestions ai_scan={report.ai_scan} />}
      <ScanHistory
        loadingReport={loadingReport}
        scanning={scanning}
        history={history}
        historyError={historyError}
        reportId={reportId}
        hasReport={Boolean(report)}
        onOpenReport={onOpenReport}
        onShowExample={onShowExample}
      />
    </div>
  )
}
