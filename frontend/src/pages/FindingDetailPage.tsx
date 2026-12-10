import { ArrowLeft, ArrowRight, Braces, Check, CircleHelp, GitCompareArrows, MapPin, ShieldAlert } from 'lucide-react'
import { SeverityBadge } from '../components/SeverityBadge'
import { FindingReview } from '../components/FindingReview'
import type { Finding } from '../types/report'

interface FindingDetailPageProps {
  finding: Finding
  sample: boolean
  onBack: () => void
  endpoint?: string
  aiEnabled?: boolean
  onUpdate: (finding: Finding) => void
}

export function FindingDetailPage({ finding, sample, onBack, endpoint, aiEnabled = false, onUpdate }: FindingDetailPageProps) {
  const trace = finding.taint_trace ?? []
  const patch = finding.patch

  return (
    <div className="page-stack detail-page">
      <button type="button" className="back-button" onClick={onBack}>
        <ArrowLeft size={15} /> Back to findings
      </button>

      <section className="page-heading detail-heading">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" /> Finding detail <span className="eyebrow-id mono">{finding.id}</span></div>
          <h1>{finding.title}</h1>
          <p className="page-subtitle">{finding.rule} <span className="subtitle-dot">·</span> {finding.file}:{finding.line}</p>
        </div>
        <SeverityBadge severity={finding.severity} />
      </section>

      <div className="detail-grid">
        <div className="detail-main">
          <section className="panel detail-section">
            <div className="panel-heading">
              <div><span className="section-kicker">Source context</span><h2>Vulnerable code</h2></div>
              <span className="code-file-tag"><Braces size={13} /> {finding.file}</span>
            </div>
            <div className="code-window">
              <div className="code-window-bar">
                <span className="code-dots"><i /><i /><i /></span>
                <span className="mono">{finding.file}</span>
                <span className="code-line-label">Line {finding.line}</span>
              </div>
              <pre className="code-content" aria-label="Code snippet">
                {finding.code.map((line, index) => (
                  <code className={`code-line ${index + 1 === finding.vulnerable_line ? 'vulnerable-line' : ''}`} key={`${index}-${line}`}>
                    <span className="line-number">{finding.line - finding.vulnerable_line + index + 1}</span>
                    <span>{line || ' '}</span>
                  </code>
                ))}
              </pre>
            </div>
          </section>

          <section className="panel detail-section">
            <div className="panel-heading">
              <div><span className="section-kicker">Data flow</span><h2>Taint trace</h2></div>
              <span className="trace-caption">{trace.length} {trace.length === 1 ? 'step' : 'steps'}</span>
            </div>
            {trace.length === 0 ? (
              <div className="inline-empty"><CircleHelp size={17} /><span>No taint trace is available for this finding.</span></div>
            ) : (
              <ol className="trace-flow">
                {trace.map((step, index) => (
                  <li className={`trace-step trace-${step.kind}`} key={`${step.kind}-${step.location}-${index}`}>
                    <span className="trace-marker">
                      {step.kind === 'source' ? <MapPin size={14} /> : step.kind === 'sink' ? <ShieldAlert size={14} /> : <GitCompareArrows size={14} />}
                    </span>
                    <div className="trace-step-content">
                      <span className="trace-kind">{step.kind}</span>
                      <strong>{step.label}</strong>
                      <span className="trace-location mono">{step.location}</span>
                    </div>
                    {index < trace.length - 1 && <ArrowRight className="trace-arrow" size={14} aria-hidden="true" />}
                  </li>
                ))}
              </ol>
            )}
          </section>

          <section className="panel detail-section">
            <div className="panel-heading">
              <div><span className="section-kicker">Why it matters</span><h2>Explanation</h2></div>
              <span className="panel-icon warning-icon"><ShieldAlert size={17} /></span>
            </div>
            <p className="explanation-text">{finding.explanation}</p>
          </section>

          {endpoint ? (
            <FindingReview key={endpoint} finding={finding} endpoint={endpoint} aiEnabled={aiEnabled} onUpdate={onUpdate} />
          ) : patch && <section className="panel detail-section patch-section">
            <div className="panel-heading">
              <div><span className="section-kicker">Remediation</span><h2>Suggested patch</h2></div>
              <span className="patch-suggestion-label"><Check size={13} /> Example</span>
            </div>
            <div className="diff-view">
                <div className="diff-column diff-before">
                  <div className="diff-label"><span>−</span> Before</div>
                  <pre><code>{patch.before}</code></pre>
                </div>
                <div className="diff-column diff-after">
                  <div className="diff-label"><span>+</span> After</div>
                  <pre><code>{patch.after}</code></pre>
                </div>
            </div>
          </section>}
        </div>

        <aside className="detail-aside">
          <section className="panel metadata-panel">
            <div className="panel-heading"><div><span className="section-kicker">Reference</span><h2>Metadata</h2></div></div>
            <dl className="metadata-list">
              <div><dt>Severity</dt><dd><SeverityBadge severity={finding.severity} /></dd></div>
              <div><dt>Rule</dt><dd className="mono">{finding.rule}</dd></div>
              <div><dt>Location</dt><dd className="mono">{finding.file}:{finding.line}</dd></div>
              <div><dt>CWE</dt><dd><span className="cwe-code mono">{finding.cwe}</span></dd></div>
              <div><dt>Finding ID</dt><dd className="mono">{finding.id}</dd></div>
            </dl>
          </section>
          {sample && <div className="sample-note">
            <span className="sample-note-icon"><CircleHelp size={15} /></span>
            <p>This finding is part of the static sample report. Validate context before applying any suggested change.</p>
          </div>}
        </aside>
      </div>
    </div>
  )
}
