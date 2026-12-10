import { ArrowRight, GitBranch, ShieldAlert } from 'lucide-react'
import { siteContent } from '../content'
import { Reveal } from './Reveal'
import { SectionHeading } from './SectionHeading'

export function PreviewSection() {
  const { preview } = siteContent
  return (
    <section className="section preview-section" id="preview">
      <div className="section-shell">
        <Reveal>
          <div className="preview-heading-row">
            <SectionHeading eyebrow={preview.eyebrow} title={preview.title} intro={preview.description} />
            <span className="preview-label"><span />{preview.label}</span>
          </div>
        </Reveal>
        <Reveal className="preview-reveal">
          <div className="mock-dashboard">
            <div className="mock-sidebar">
              <div className="mock-brand"><span className="mock-brand-icon"><ShieldAlert size={15} /></span><strong>{siteContent.projectName}</strong></div>
              <div className="mock-nav-active"><span />{siteContent.navigation[2].label}</div>
              <div className="mock-nav-line" />
              <div className="mock-nav-line short" />
              <div className="mock-sidebar-bottom"><span />{preview.conceptIndicator}</div>
            </div>
            <div className="mock-content">
              <div className="mock-topbar"><span>{siteContent.projectName}<i>/</i>{preview.conceptIndicator}</span><span className="mock-sample-pill">{preview.sampleIndicator}</span></div>
              <div className="mock-page-head"><div><strong>{siteContent.navigation[2].label}</strong><small>{siteContent.hero.riskExplanation}</small></div><span className="mock-run-date">{preview.conceptIndicator}</span></div>
              <div className="mock-summary">
                {preview.summary.map((item) => (
                  <div className="mock-summary-card" key={item.label}>
                    <span>{item.label}</span><strong className={`mock-severity-${item.severity}`}>{item.value}</strong>
                  </div>
                ))}
              </div>
              <div className="mock-finding-layout">
                <div className="mock-findings">
                  <div className="mock-panel-label">{preview.findingListLabel}</div>
                  <div className="mock-finding-row selected"><span className="mock-severity-dot critical" /><span><b>{preview.findingTitle}</b><small>{preview.findingFile}</small></span></div>
                  {preview.findings.map((finding) => (
                    <div className="mock-finding-row" key={finding.title}>
                      <span className={`mock-severity-dot ${finding.severity}`} />
                      <span><b>{finding.title}</b><small>{finding.location}</small></span>
                    </div>
                  ))}
                </div>
                <div className="mock-detail">
                  <div className="mock-detail-heading"><span><small>{preview.findingRule}</small><b>{preview.findingTitle}</b></span><span className="mock-critical-tag">{preview.selectedSeverityLabel}</span></div>
                  <div className="mock-code">
                    {preview.codeLines.map((line) => (
                      <div className={`mock-code-line ${line.kind === 'risk' ? 'mock-code-risk' : ''}`} key={line.number}>
                        <span>{line.number}</span><code>{line.text}</code>
                      </div>
                    ))}
                  </div>
                  <div className="mock-trace-title"><GitBranch size={13} /> {preview.dataFlowLabel}</div>
                  <div className="mock-trace">
                    {preview.trace.map((step, index) => (
                      <div className="mock-trace-step" key={step.title}>
                        <span className="mock-trace-num">{index + 1}</span><span><b>{step.title}</b><small>{step.location}</small></span>
                        {index < preview.trace.length - 1 && <ArrowRight size={12} />}
                      </div>
                    ))}
                  </div>
                  <div className="mock-patch">
                    <span><i>+</i> {preview.saferFixLabel}</span>
                    <code>{preview.patch.after}</code>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </Reveal>
        <p className="preview-disclaimer">{preview.disclaimer}</p>
      </div>
    </section>
  )
}
