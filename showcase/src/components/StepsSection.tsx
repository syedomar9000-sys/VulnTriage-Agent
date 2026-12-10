import { ArrowDown, ArrowRight } from 'lucide-react'
import { siteContent } from '../content'
import { IconMark } from './IconMark'
import { Reveal } from './Reveal'
import { SectionHeading } from './SectionHeading'

export function StepsSection() {
  const { howItWorks } = siteContent
  return (
    <section className="section" id="how-it-works">
      <div className="section-shell">
        <Reveal><SectionHeading eyebrow={howItWorks.eyebrow} title={howItWorks.title} intro={howItWorks.intro} /></Reveal>
        <div className="steps-grid">
          {howItWorks.steps.map((step, index) => (
            <Reveal className="step-wrap" key={step.title} delay={index * 65}>
              <article className="step-card">
                <div className="step-top"><span className="step-number">0{index + 1}</span><IconMark name={step.icon} /></div>
                <h3>{step.title}</h3>
                <p>{step.description}</p>
              </article>
              {index < howItWorks.steps.length - 1 && <ArrowRight className="step-connector" size={16} aria-hidden="true" />}
              {index < howItWorks.steps.length - 1 && <ArrowDown className="step-connector-mobile" size={16} aria-hidden="true" />}
            </Reveal>
          ))}
        </div>
      </div>
    </section>
  )
}
