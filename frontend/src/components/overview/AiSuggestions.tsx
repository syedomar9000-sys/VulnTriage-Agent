import type { SecurityReport } from '../../types/report'

export function AiSuggestions({ ai_scan }: { ai_scan: NonNullable<SecurityReport['ai_scan']> }) {
  return (
    <section className="panel" aria-label="AI suggestions">
      <h2>AI suggestions</h2>
      {ai_scan.status === 'sampled' ?
        <p>Local AI sampled {ai_scan.reviewed} file(s). Suggestions are not confirmed findings.</p> :
        <p>AI review not run: {ai_scan.status.replaceAll('_', ' ')}. Static findings are still available.</p>}
      {ai_scan.suggestions.map((suggestion, index) =>
        <article key={index}>
          <h3>{suggestion.title}</h3><p>{suggestion.file}:{suggestion.line}</p>
          <p>{suggestion.rationale}</p><p>{suggestion.fix}</p>
        </article>)}
    </section>
  )
}
