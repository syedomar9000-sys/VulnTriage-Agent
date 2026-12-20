import { ArrowDownUp, ChevronDown } from 'lucide-react'
import { SeverityBadge } from './SeverityBadge'
import type { Finding } from '../types/report'

export type SortKey = 'severity' | 'rule' | 'file' | 'cwe'

export function FindingsTable({ visibleFindings, chooseSort, onSelectFinding }: { visibleFindings: Finding[]; chooseSort: (key: SortKey) => void; onSelectFinding: (finding: Finding) => void }) {
  return (
    <div className="table-scroll">
      <table className="findings-table">
        <thead>
          <tr>
            <th>
              <button type="button" className="sort-button" onClick={() => chooseSort('severity')}>
                Severity <ArrowDownUp size={12} />
              </button>
            </th>
            <th><span>Finding</span></th>
            <th>
              <button type="button" className="sort-button" onClick={() => chooseSort('rule')}>
                Rule <ArrowDownUp size={12} />
              </button>
            </th>
            <th>
              <button type="button" className="sort-button" onClick={() => chooseSort('file')}>
                Location <ArrowDownUp size={12} />
              </button>
            </th>
            <th>
              <button type="button" className="sort-button" onClick={() => chooseSort('cwe')}>
                CWE <ArrowDownUp size={12} />
              </button>
            </th>
            <th aria-label="Open finding details"><ChevronDown className="table-chevron" size={14} /></th>
          </tr>
        </thead>
        <tbody>
          {visibleFindings.map((finding) => (
            <tr
              className="finding-row"
              key={finding.id}
              tabIndex={0}
              onClick={() => onSelectFinding(finding)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault()
                  onSelectFinding(finding)
                }
              }}
              aria-label={`Open ${finding.title}`}
            >
              <td><SeverityBadge severity={finding.severity} /></td>
              <td>
                <div className="finding-cell-title">{finding.title}</div>
                <div className="finding-id mono">{finding.id}{finding.triage && ` · Risk ${finding.triage.score}/100`}</div>
              </td>
              <td><span className="rule-code mono">{finding.rule}</span></td>
              <td><span className="file-location mono">{finding.file}:{finding.line}</span></td>
              <td><span className="cwe-code mono">{finding.cwe}</span></td>
              <td><ChevronDown className="row-chevron" size={15} aria-hidden="true" /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
