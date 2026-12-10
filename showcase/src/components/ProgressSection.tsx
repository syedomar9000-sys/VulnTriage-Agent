import { Check, Circle, Clock3 } from 'lucide-react'
import { siteContent } from '../content'
import { Reveal } from './Reveal'
import { SectionHeading } from './SectionHeading'

export function ProgressSection() {
  const { progress } = siteContent
  const completeCount = progress.phases.filter((phase) => phase.status === 'done').length
  const percent = Math.round((completeCount / progress.phases.length) * 100)

  return (
    <section className="section section-muted" id="progress">
      <div className="section-shell progress-layout">
        <Reveal className="progress-intro">
          <SectionHeading eyebrow={progress.eyebrow} title={progress.title} intro={progress.intro} />
          <div className="progress-summary">
            <div className="progress-summary-top">
              <span>{progress.progressLabel}</span>
              <strong>{percent}%</strong>
            </div>
            <div className="progress-track" role="progressbar" aria-label={`${progress.progressLabel}: ${percent}%`} aria-valuenow={percent} aria-valuemin={0} aria-valuemax={100}>
              <div className="progress-fill" style={{ width: `${percent}%` }} />
            </div>
            <p>{completeCount} / {progress.phases.length} phases complete</p>
          </div>
        </Reveal>

        <ol className="phase-list">
          {progress.phases.map((phase, index) => (
            <Reveal key={phase.title} delay={index * 35}>
              <li className={`phase-item phase-${phase.status}`}>
                <span className="phase-marker">
                  {phase.status === 'done' ? <Check size={13} /> : phase.status === 'in-progress' ? <Clock3 size={13} /> : <Circle size={10} />}
                </span>
                <span className="phase-name"><small>0{index + 1}</small>{phase.title}</span>
                <span className={`phase-status status-${phase.status}`}>{siteContent.ui.phaseStatus[phase.status]}</span>
              </li>
            </Reveal>
          ))}
        </ol>
      </div>
    </section>
  )
}
