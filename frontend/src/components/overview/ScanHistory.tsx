import { ArrowRight, History } from 'lucide-react'
import type { SavedScan } from '../../data/load-report'
import { formatTimestamp } from './formatTimestamp'

export function ScanHistory({ loadingReport, scanning, history, historyError, reportId, hasReport, onOpenReport, onShowExample }: { loadingReport: boolean; scanning: boolean; history?: SavedScan[]; historyError: string; reportId?: string; hasReport: boolean; onOpenReport: (id: string) => void; onShowExample: () => void }) {
  return (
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
      {!hasReport && <button className="text-button" type="button" onClick={onShowExample} disabled={scanning || loadingReport}>View an example report <ArrowRight size={14} /></button>}
    </section>
  )
}
