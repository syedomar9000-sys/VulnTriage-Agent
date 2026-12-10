import { ArrowRight, Bot, Braces, FileSearch, FileText, Gauge, ScanSearch } from 'lucide-react'
import type { ReactNode } from 'react'
import type { RoadmapStatus } from '../types/report'

const components: { name: string; description: string; icon: ReactNode; status: RoadmapStatus }[] = [
  { name: 'Repository analyzer', description: 'Discovers Python files and scan scope.', icon: <FileSearch />, status: 'done' },
  { name: 'AST scanner', description: 'Parses code and applies vulnerability rules.', icon: <Braces />, status: 'done' },
  { name: 'Taint analyzer', description: 'Tracks untrusted values through local code and project imports.', icon: <ScanSearch />, status: 'done' },
  { name: 'Risk triage', description: 'Ranks findings using severity and observed data-flow evidence.', icon: <Gauge />, status: 'done' },
  { name: 'Remediation review', description: 'Offers optional AI review and validates supported fixes before approval.', icon: <Bot />, status: 'done' },
  { name: 'Report', description: 'Exports findings, traces, and review decisions as JSON.', icon: <FileText />, status: 'done' },
]

const statusLabels: Record<RoadmapStatus, string> = {
  done: 'Done',
  'in-progress': 'In progress',
  planned: 'Planned',
}

export function ArchitecturePage() {
  return (
    <div className="page-stack">
      <section className="page-heading">
        <div>
          <div className="eyebrow"><span className="eyebrow-line" /> System map</div>
          <h1>Architecture</h1>
          <p className="page-subtitle">Follow a repository from static analysis through patch review and report export.</p>
        </div>
      </section>

      <section className="panel architecture-panel">
        <div className="panel-heading architecture-heading">
          <div><span className="section-kicker">Analysis flow</span><h2>From repository to report</h2></div>
          <span className="architecture-note"><span className="live-dot" /> Status from roadmap</span>
        </div>
        <div className="pipeline">
          {components.map((component, index) => (
            <div className="pipeline-step-wrap" key={component.name}>
              <article className={`pipeline-card status-${component.status}`}>
                <div className="pipeline-card-top">
                  <span className="pipeline-icon">{component.icon}</span>
                  <span className={`status-badge badge-${component.status}`}>{statusLabels[component.status]}</span>
                </div>
                <h3>{component.name}</h3>
                <p>{component.description}</p>
              </article>
              {index < components.length - 1 && <ArrowRight className="pipeline-arrow" size={18} aria-hidden="true" />}
            </div>
          ))}
        </div>
        <div className="architecture-footer">
          <span className="architecture-key"><i className="key-dot key-done" /> Completed</span>
          <span className="architecture-key"><i className="key-dot key-progress" /> In progress</span>
          <span className="architecture-key"><i className="key-dot key-planned" /> Planned</span>
        </div>
      </section>
    </div>
  )
}
