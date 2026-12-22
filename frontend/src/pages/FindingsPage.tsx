import { Search, ShieldCheck, X } from 'lucide-react'
import { useMemo, useState } from 'react'
import { FindingsTable, type SortKey } from '../components/FindingsTable'
import type { Finding, Severity } from '../types/report'

interface FindingsPageProps {
  findings: Finding[]
  manualCount?: number
  onOpenManual: () => void
  onSelectFinding: (finding: Finding) => void
}

const severityOrder: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
}

const severityFilters: (Severity | 'all')[] = ['all', 'critical', 'high', 'medium', 'low']

export function FindingsPage({ findings, manualCount, onOpenManual, onSelectFinding }: FindingsPageProps) {
  const [query, setQuery] = useState('')
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all')
  const [sortKey, setSortKey] = useState<SortKey>('severity')
  const [ascending, setAscending] = useState(true)

  const visibleFindings = useMemo(() => {
    const normalizedQuery = query.trim().toLowerCase()
    return findings
      .filter((finding) => severityFilter === 'all' || finding.severity === severityFilter)
      .filter((finding) => !normalizedQuery || [
        finding.title,
        finding.id,
        finding.rule,
        finding.file,
        finding.cwe,
      ].some((value) => value.toLowerCase().includes(normalizedQuery)))
      .sort((left, right) => {
        const comparison = sortKey === 'severity'
          ? severityOrder[left.severity] - severityOrder[right.severity]
          : left[sortKey].localeCompare(right[sortKey])
        return ascending ? comparison : -comparison
      })
  }, [findings, query, severityFilter, sortKey, ascending])

  function chooseSort(nextSortKey: SortKey) {
    if (sortKey === nextSortKey) {
      setAscending((current) => !current)
      return
    }
    setSortKey(nextSortKey)
    setAscending(true)
  }

  return (
    <div className="page-stack">
      <section className="page-heading findings-heading">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" /> Triage queue</div>
          <h1>Findings</h1>
          <p className="page-subtitle">Review detected issues, trace untrusted values, and inspect remediation context.</p>
        </div>
        <span className="findings-total"><strong>{findings.length}</strong> findings</span>
      </section>

      <section className="panel findings-panel">
        <div className="findings-toolbar">
          <label className="search-field">
            <Search size={16} aria-hidden="true" />
            <span className="sr-only">Search findings</span>
            <input
              type="search"
              placeholder="Search title, rule, file, CWE..."
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
            {query && (
              <button type="button" className="clear-search" onClick={() => setQuery('')} aria-label="Clear search">
                <X size={14} />
              </button>
            )}
          </label>
          <div className="filter-label">Severity</div>
          <div className="filter-chips" aria-label="Filter findings by severity">
            {severityFilters.map((severity) => (
              <button
                type="button"
                key={severity}
                className={`filter-chip ${severityFilter === severity ? 'selected' : ''} ${severity !== 'all' ? `chip-${severity}` : ''}`}
                aria-pressed={severityFilter === severity}
                onClick={() => setSeverityFilter(severity)}
              >
                {severity === 'all' ? 'All' : severity[0].toUpperCase() + severity.slice(1)}
              </button>
            ))}
          </div>
        </div>

        {Boolean(manualCount) && <p role="status">
          {manualCount} awaiting Manual review. <button className="text-button" type="button" onClick={onOpenManual}>Open overview</button>
        </p>}
        {visibleFindings.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">{findings.length === 0 ? <ShieldCheck size={23} /> : <Search size={22} />}</span>
            <strong>{findings.length === 0 ? (manualCount !== undefined ? 'No supported findings' : 'No findings in this report') : 'No findings match these filters'}</strong>
            <span>{findings.length === 0 ? (manualCount !== undefined ? 'This count excludes candidates awaiting review.' : 'This report contains no findings.') : 'Try a different search term or severity filter.'}</span>
            {(query || severityFilter !== 'all') && (
              <button
                type="button"
                className="text-button"
                onClick={() => {
                  setQuery('')
                  setSeverityFilter('all')
                }}
              >
                Clear filters <X size={14} />
              </button>
            )}
          </div>
        ) : (
          <FindingsTable visibleFindings={visibleFindings} chooseSort={chooseSort} onSelectFinding={onSelectFinding} />
        )}
        {visibleFindings.length > 0 && (
          <div className="table-footer">
            <span>Showing <strong>{visibleFindings.length}</strong> of <strong>{findings.length}</strong> findings</span>
            <span className="table-footer-hint">Select a row to inspect details</span>
          </div>
        )}
      </section>
    </div>
  )
}
