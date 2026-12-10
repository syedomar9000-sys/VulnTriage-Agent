interface SectionHeadingProps {
  eyebrow: string
  title: string
  intro?: string
  centered?: boolean
}

export function SectionHeading({ eyebrow, title, intro, centered = false }: SectionHeadingProps) {
  return (
    <div className={`section-heading ${centered ? 'is-centered' : ''}`}>
      <span className="section-eyebrow">{eyebrow}</span>
      <h2>{title}</h2>
      {intro && <p>{intro}</p>}
    </div>
  )
}
