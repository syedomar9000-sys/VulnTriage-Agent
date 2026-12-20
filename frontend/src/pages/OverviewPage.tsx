import { AiSuggestions } from '../components/overview/AiSuggestions'
import { ReportResults } from '../components/overview/ReportResults'
import { ScanCoverage } from '../components/overview/ScanCoverage'
import { ScanForm } from '../components/overview/ScanForm'
import { ScanHistory } from '../components/overview/ScanHistory'
import { formatTimestamp } from '../components/overview/formatTimestamp'
import type { SavedScan, ScanSettings } from '../data/load-report'
import type { Finding, SecurityReport } from '../types/report'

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

      <ScanForm
        scanning={scanning}
        loadingReport={loadingReport}
        scanError={scanError}
        scanSettings={scanSettings}
        repository={repository}
        onRepositoryChange={onRepositoryChange}
        onScan={onScan}
      />
      {report && <ReportResults report={report} onSelectFinding={onSelectFinding} />}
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
