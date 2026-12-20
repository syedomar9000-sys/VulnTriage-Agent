import type { SecurityReport } from '../../types/report'

export function ScanCoverage({ coverage }: { coverage: NonNullable<SecurityReport['coverage']> }) {
  return (
    <section className="panel" aria-label="Scan coverage">
      <h2>Scan coverage</h2>
      {Object.entries(coverage.detected).map(([language, count]) =>
        <p key={language}>{language}: {count} discovered</p>)}
      {coverage.javascript.eligible > 0 && <p>
        JavaScript/TypeScript baseline: {coverage.javascript.scanned} of {coverage.javascript.eligible} checked
        {coverage.javascript.unavailable ? ' (parser unavailable)' : ''}
      </p>}
      {coverage.native ? Object.entries(coverage.native).map(([language, status]) =>
        status.eligible > 0 && <p key={language}>{language} baseline: {status.scanned} of {status.eligible} checked</p>
      ) : <p>C# and C++ were not checked in this saved report.</p>}
    </section>
  )
}
