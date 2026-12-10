import { siteContent } from '../content'
import { IconMark } from './IconMark'
import { Reveal } from './Reveal'
import { SectionHeading } from './SectionHeading'

export function DifferenceSection() {
  const { difference } = siteContent
  return (
    <section className="section section-difference" id="difference">
      <div className="section-shell difference-layout">
        <Reveal className="difference-heading">
          <SectionHeading eyebrow={difference.eyebrow} title={difference.title} intro={difference.intro} />
          <div className="engine-statement">
            <span className="engine-bracket" aria-hidden="true">“</span>
            <p>{difference.engineStatement}</p>
          </div>
        </Reveal>
        <div className="difference-list">
          {difference.points.map((point, index) => (
            <Reveal key={point.title} delay={index * 80}>
              <article className="difference-item">
                <span className="difference-icon"><IconMark name={point.icon} size={19} /></span>
                <div><h3>{point.title}</h3><p>{point.detail}</p></div>
                <span className="difference-number">0{index + 1}</span>
              </article>
            </Reveal>
          ))}
        </div>
      </div>
    </section>
  )
}
