import { siteContent } from '../content'
import { IconMark } from './IconMark'
import { Reveal } from './Reveal'
import { SectionHeading } from './SectionHeading'

const icons = ['code', 'braces', 'scan', 'sparkles', 'database', 'git']

export function StackSection() {
  const { stack } = siteContent
  return (
    <section className="section section-stack" id="stack">
      <div className="section-shell">
        <Reveal><SectionHeading eyebrow={stack.eyebrow} title={stack.title} centered /></Reveal>
        <div className="stack-badges">
          {stack.items.map((item, index) => (
            <Reveal key={item} delay={index * 45}>
              <span className="stack-badge"><IconMark name={icons[index]} size={16} />{item}</span>
            </Reveal>
          ))}
        </div>
      </div>
    </section>
  )
}
