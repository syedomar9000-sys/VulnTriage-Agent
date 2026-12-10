import { useState } from 'react'
import { approvePatch, previewPatch, reviewFinding } from '../data/load-report'
import type { Finding, PatchPreview, PatchStrategy } from '../types/report'

const strategyLabels: Record<PatchStrategy, string> = {
  literal_eval: 'Replace with literal parsing',
  yaml_safe_load: 'Use the safe YAML loader',
}

interface FindingReviewProps {
  finding: Finding
  endpoint: string
  aiEnabled: boolean
  onUpdate: (finding: Finding) => void
}

export function FindingReview({ finding, endpoint, aiEnabled, onUpdate }: FindingReviewProps) {
  const [preview, setPreview] = useState<PatchPreview>()
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const [literalInput, setLiteralInput] = useState(false)
  const triage = finding.triage
  const model = finding.ai_review
  const options = finding.patch_strategies ?? []
  const approved = finding.patch_status === 'approved' || preview?.status === 'approved'

  async function run(action: () => Promise<void>) {
    setError('')
    setPending(true)
    try {
      await action()
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : 'The request failed.')
    } finally {
      setPending(false)
    }
  }

  return (
    <>
      <section className="panel detail-section review-section">
        <div className="panel-heading">
          <div><span className="section-kicker">Triage</span><h2>Risk and remediation</h2></div>
          {triage && <strong>{triage.score}/100</strong>}
        </div>
        {triage && <p className="explanation-text">Evidence: {triage.confidence}. {triage.recommendation}</p>}
        {model && (
          <div className="model-review">
            <h3>AI assessment · {model.priority}</h3>
            <p>{model.assessment}</p>
            <p><strong>Verify</strong> {model.verification}</p>
            <p><strong>Suggested approach</strong> {model.patch_strategy === 'manual' ? 'Manual review' : strategyLabels[model.patch_strategy]}</p>
          </div>
        )}
        {aiEnabled && (
          <>
            <p className="review-note">AI review shares rule metadata and evidence level with the configured provider.</p>
            <button className="review-button" type="button" disabled={pending} onClick={() => void run(async () => {
              onUpdate(await reviewFinding(endpoint))
            })}>Request AI review</button>
          </>
        )}
      </section>

      <section className="panel detail-section review-section" aria-busy={pending}>
        <div className="panel-heading">
          <div><span className="section-kicker">Remediation</span><h2>Patch review</h2></div>
          {approved && <strong>Approved</strong>}
        </div>
        {!options.length && <p className="explanation-text">This finding needs a manual code change. Use the remediation guidance above.</p>}
        {options.includes('literal_eval') && !approved && (
          <label className="review-confirmation">
            <input type="checkbox" checked={literalInput} onChange={(event) => setLiteralInput(event.target.checked)} />
            I verified that this call expects Python literals.
          </label>
        )}
        {options.length > 0 && (
          <div className="review-actions">
            {options.map((strategy) => (
              <button key={strategy} className="review-button" type="button"
                disabled={pending || (strategy === 'literal_eval' && !literalInput && !approved)}
                onClick={() => void run(async () => {
                  setPreview(await previewPatch(endpoint, strategy))
                })}>{approved ? 'Show validated diff' : strategyLabels[strategy]}</button>
            ))}
          </div>
        )}
        {preview && (
          <>
            <ul className="review-checks">{preview.checks.map((check) => <li key={check}>{check}</li>)}</ul>
            <pre className="review-diff" aria-label="Proposed unified diff">{preview.diff}</pre>
            {!approved && (
              <button className="review-button" type="button" disabled={pending} onClick={() => void run(async () => {
                onUpdate(await approvePatch(endpoint, preview.checksum))
              })}>Approve patch for download</button>
            )}
          </>
        )}
        {approved && (
          <>
            <a className="review-button" href={`${endpoint}/patch`} download={`${finding.id}.patch`}>Download patch</a>
            <p className="review-note">Run your repository tests before applying the downloaded diff.</p>
          </>
        )}
        {pending && <p className="review-note" role="status">Working…</p>}
        {error && <p className="review-note" role="alert">{error}</p>}
      </section>
    </>
  )
}
