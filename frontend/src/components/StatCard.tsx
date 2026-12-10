import type { ReactNode } from 'react'

interface StatCardProps {
  label: string
  value: number
  icon: ReactNode
  tone?: 'critical' | 'high' | 'medium' | 'low' | 'neutral'
}

export function StatCard({ label, value, icon, tone = 'neutral' }: StatCardProps) {
  return (
    <article className={`stat-card stat-${tone}`}>
      <div className="stat-top">
        <span className="stat-label">{label}</span>
        <span className="stat-icon" aria-hidden="true">{icon}</span>
      </div>
      <strong className="stat-value">{value.toLocaleString()}</strong>
    </article>
  )
}
