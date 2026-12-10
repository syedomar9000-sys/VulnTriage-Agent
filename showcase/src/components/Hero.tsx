import { ArrowDown, ArrowRight, ShieldCheck } from 'lucide-react'
import { siteContent } from '../content'

export function Hero() {
  const { hero, statusLabel, ui } = siteContent

  return (
    <section className="hero-section" id="top">
      <div className="hero-grid">
        <div className="hero-copy">
          <span className="status-pill"><span className="status-pulse" />{statusLabel}</span>
          <p className="hero-eyebrow">{hero.eyebrow}</p>
          <h1>{hero.headline}</h1>
          <p className="hero-description">{hero.body}</p>
          <div className="hero-buttons">
            <a className="button vt-primary-action" href={import.meta.env.VITE_DASHBOARD_URL || '/app/'}>
              {ui.openDashboard} <ArrowRight size={16} aria-hidden="true" />
            </a>
            <a className="button button-secondary" href="#how-it-works">
              {hero.workflowButton}
            </a>
          </div>
          <a className="hero-scroll" href="#problem"><span>{hero.scrollLabel}</span><ArrowDown size={14} /></a>
        </div>

        <div className="scan-visual-wrap" role="img" aria-label={hero.codeVisualDescription}>
          <div className="visual-orbit orbit-one" />
          <div className="visual-orbit orbit-two" />
          <div className="scan-glow" />
          <div className="scan-window">
            <div className="scan-window-top">
              <div className="window-lights" aria-hidden="true"><i /><i /><i /></div>
              <span>{hero.codeFilename}</span>
              <span className="scan-state"><ShieldCheck size={12} /> {siteContent.ui.codeScanLabel}</span>
            </div>
            <div className="scan-code">
              {hero.codeLines.map((line) => (
                <div className={`scan-line ${line.kind === 'risk' ? 'scan-line-risk' : ''}`} key={line.number}>
                  <span>{line.number}</span><code>{line.text}</code>
                  {line.kind === 'risk' && <span className="scan-alert-marker" role="img" aria-label={siteContent.ui.riskyLineLabel}>!</span>}
                </div>
              ))}
            </div>
            <div className="scan-window-bottom">
              <span><i className="scan-dot" /> {siteContent.ui.codeScanDescription}</span>
              <span>{siteContent.ui.linePrefix} {hero.riskLineNumber}</span>
            </div>
          </div>
          <div className="risk-toast">
            <span className="risk-toast-icon"><ShieldCheck size={16} /></span>
            <span><strong>{hero.riskTag}</strong><small>{hero.riskExplanation}</small></span>
            <span className="risk-toast-line">03</span>
          </div>
          <div className="scan-caption"><span className="caption-line" /> {hero.caption}</div>
        </div>
      </div>
      <div className="hero-bottom-rule"><span>{hero.sectionIndex}</span><span>{hero.bottomCaption}</span></div>
    </section>
  )
}
