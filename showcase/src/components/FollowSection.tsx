import { ArrowRight } from 'lucide-react'
import { siteContent } from '../content'
import { Reveal } from './Reveal'

export function FollowSection() {
  const { follow, ui } = siteContent
  return (
    <section className="follow-section" id="follow">
      <div className="section-shell">
        <Reveal className="follow-card">
          <div className="follow-orb" aria-hidden="true" />
          <div className="follow-copy">
            <h2>{follow.title}</h2>
            <p>{follow.description}</p>
          </div>
          <div className="follow-actions">
            <a className="button vt-primary-action" href={import.meta.env.VITE_DASHBOARD_URL || '/app/'}>{ui.openDashboard}<ArrowRight size={16} aria-hidden="true" /></a>
          </div>
        </Reveal>
      </div>
    </section>
  )
}
