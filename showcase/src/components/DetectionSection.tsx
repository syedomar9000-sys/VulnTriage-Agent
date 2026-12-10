import { ArrowUpRight } from 'lucide-react'
import { siteContent } from '../content'
import { IconMark } from './IconMark'
import { Reveal } from './Reveal'
import { SectionHeading } from './SectionHeading'

export function DetectionSection() {
  const { detects } = siteContent
  return (
    <section className="section section-muted" id="detects">
      <div className="section-shell">
        <Reveal><SectionHeading eyebrow={detects.eyebrow} title={detects.title} intro={detects.intro} /></Reveal>
        <div className="detection-grid">
          {detects.items.map((item, index) => (
            <Reveal key={item.title} delay={index * 55}>
              <article className="detection-card">
                <div className="detection-icon"><IconMark name={item.icon} size={19} /></div>
                <span className="detection-number">0{index + 1}</span>
                <h3>{item.title}</h3>
                <p>{item.detail}</p>
                <ArrowUpRight className="detection-arrow" size={15} aria-hidden="true" />
              </article>
            </Reveal>
          ))}
        </div>
      </div>
    </section>
  )
}
