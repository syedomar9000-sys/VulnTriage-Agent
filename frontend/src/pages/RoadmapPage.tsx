import { Check, Circle, Clock3, Layers3 } from 'lucide-react'
import type { RoadmapStatus } from '../types/report'

const phases: { name: string; status: RoadmapStatus; note: string }[] = [
  { name: 'Repository analysis', status: 'done', note: 'Repository traversal and file discovery' },
  { name: 'Vulnerability detection', status: 'done', note: 'Scan for code and shell injection, deserialization, weak hashing, and dynamic SQL' },
  { name: 'Taint analysis', status: 'done', note: 'Trace supported sources through local functions and project imports' },
  { name: 'Risk scoring and AI triage', status: 'done', note: 'Rank findings and request optional AI assessment' },
  { name: 'Patch review', status: 'done', note: 'Generate, validate, approve, and export supported fixes' },
  { name: 'Security reporting', status: 'done', note: 'Download reports with findings, evidence, and review status' },
  { name: 'Dashboard and API', status: 'done', note: 'Run the complete review workflow from a local dashboard' },
  { name: 'Testing and packaging', status: 'done', note: 'Regression tests, CI, and a Docker build definition' },
]

const statusLabels: Record<RoadmapStatus, string> = {
  done: 'Done',
  'in-progress': 'In progress',
  planned: 'Planned',
}

export function RoadmapPage() {
  const completed = phases.filter((phase) => phase.status === 'done').length
  const percent = Math.round((completed / phases.length) * 100)

  return (
    <div className="page-stack">
      <section className="page-heading">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" /> Delivery plan</div>
          <h1>Project roadmap</h1>
          <p className="page-subtitle">A phased plan from repository analysis to release-ready DevSecOps workflows.</p>
        </div>
      </section>

      <section className="panel progress-panel">
        <div className="progress-top">
          <div className="progress-title">
            <span className="progress-icon"><Layers3 size={18} /></span>
            <div><span className="section-kicker">Overall progress</span><strong>{completed} of {phases.length} phases complete</strong></div>
          </div>
          <strong className="progress-percent">{percent}%</strong>
        </div>
        <div className="progress-track" role="progressbar" aria-valuenow={percent} aria-valuemin={0} aria-valuemax={100} aria-label="Roadmap completion">
          <div className="progress-fill" style={{ width: `${percent}%` }} />
        </div>
        <p className="progress-note">The local Python MVP is ready for testing.</p>
      </section>

      <section className="panel roadmap-panel">
        <div className="panel-heading">
          <div><span className="section-kicker">Build sequence</span><h2>Implementation phases</h2></div>
          <span className="roadmap-count">8 phases</span>
        </div>
        <ol className="timeline">
          {phases.map((phase, index) => (
            <li className={`timeline-item status-${phase.status}`} key={phase.name}>
              <div className="timeline-marker" aria-hidden="true">
                {phase.status === 'done' ? <Check size={14} /> : phase.status === 'in-progress' ? <Clock3 size={14} /> : <Circle size={12} />}
              </div>
              <div className="timeline-body">
                <div className="timeline-title-row">
                  <div className="timeline-title-wrap">
                    <span className="phase-number">0{index + 1}</span>
                    <h3>{phase.name}</h3>
                  </div>
                  <span className={`status-badge badge-${phase.status}`}>{statusLabels[phase.status]}</span>
                </div>
                <p>{phase.note}</p>
              </div>
            </li>
          ))}
        </ol>
      </section>
    </div>
  )
}
