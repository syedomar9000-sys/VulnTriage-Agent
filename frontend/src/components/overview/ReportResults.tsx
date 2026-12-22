import { AlertOctagon, AlertTriangle, ArrowDownRight, ArrowUpRight, FileCode2, ShieldCheck } from 'lucide-react'
import { SeverityBadge } from '../SeverityBadge'
import { StatCard } from '../StatCard'
import type { Finding, SecurityReport, Severity } from '../../types/report'

const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low']

export function ReportResults({ report, onSelectFinding }: { report: SecurityReport; onSelectFinding: (finding: Finding) => void }) {
  const { summary, findings } = report
  const cards = [
    { label: report.manual_review ? 'Supported findings' : 'Total findings', value: summary.total_findings, icon: <ShieldCheck size={17} />, tone: 'neutral' as const },
    { label: 'Critical', value: summary.critical, icon: <AlertOctagon size={17} />, tone: 'critical' as const },
    { label: 'High', value: summary.high, icon: <AlertTriangle size={17} />, tone: 'high' as const },
    { label: 'Medium', value: summary.medium, icon: <ArrowUpRight size={17} />, tone: 'medium' as const },
    { label: 'Low', value: summary.low, icon: <ArrowDownRight size={17} />, tone: 'low' as const },
    { label: 'Files scanned', value: summary.files_scanned, icon: <FileCode2 size={17} />, tone: 'neutral' as const },
  ]
  const maxCount = Math.max(...severityOrder.map((severity) => summary[severity]), 1)

  return (
    <>
      {report.privacy_protected && <p>Raw source and personal values are hidden. Use the file and line to review locally.</p>}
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
              <strong>{summary.files_scanned === 0 ? 'No supported files scanned' : report.manual_review ? 'No supported findings. Check Manual review below.' : 'No findings under the current rules'}</strong>
              {summary.files_scanned === 0 && <span>Choose a folder with readable supported source files.</span>}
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
      {report.manual_review && (
        <article className="panel recent-panel" aria-label="Manual review">
          <div className="panel-heading"><div><h2>Manual review ({report.manual_review.length})</h2></div></div>
          <p>These candidates are not included in supported findings.</p>
          <div className="recent-list">
            {report.manual_review.map((item) => (
              <details key={item.id}>
                <summary>{item.title} <span className="mono">{item.file}:{item.line}</span></summary>
                <p>{item.evidence_status === 'unsupported' ? 'Evidence did not support this finding' :
                  item.evidence_status === 'uncertain' ? 'More context needed' :
                    item.review_reason === 'rate_limited' ? 'Second check paused by provider rate limit' :
                    item.review_reason === 'missing_verdict' ? 'Second check did not return a verdict' :
                    item.review_reason === 'source_unavailable' ? 'Cited source changed or could not be read' :
                    item.review_reason === 'verification_limit' ? 'Not checked: candidate limit reached' :
                    'Second check unavailable or not run'}</p>
                <p>{item.explanation}</p>
                {item.code.length > 0 && <pre className="mono" style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{item.code.join('\n')}</pre>}
              </details>
            ))}
          </div>
        </article>
      )}
    </>
  )
}
