import { AlertCircle, Clock3, EyeOff } from 'lucide-react'
import { siteContent } from '../content'
import { Reveal } from './Reveal'
import { SectionHeading } from './SectionHeading'

const icons = [Clock3, AlertCircle, EyeOff]

export function ProblemSection() {
  const { problem } = siteContent
  return (
    <section className="section section-problem" id="problem">
      <div className="section-shell problem-layout">
        <Reveal className="problem-intro">
          <SectionHeading eyebrow={problem.eyebrow} title={problem.title} intro={problem.intro} />
        </Reveal>
        <div className="problem-list">
          {problem.points.map((point, index) => {
            const Icon = icons[index]
            return (
              <Reveal key={point} delay={index * 70}>
                <article className="problem-point">
                  <span className="problem-index">0{index + 1}</span>
                  <span className="problem-icon"><Icon size={18} strokeWidth={1.7} /></span>
                  <p>{point}</p>
                </article>
              </Reveal>
            )
          })}
        </div>
      </div>
    </section>
  )
}
