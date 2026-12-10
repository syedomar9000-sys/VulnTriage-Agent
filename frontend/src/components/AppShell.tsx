import {
  Activity,
  Boxes,
  Bug,
  ChartNoAxesCombined,
  ClipboardList,
  LogOut,
  Moon,
  ShieldCheck,
  Sun,
} from 'lucide-react'
import type { ReactNode } from 'react'
import type { User } from '../data/auth'
import type { Finding } from '../types/report'

export type PageKey = 'overview' | 'roadmap' | 'findings' | 'architecture' | 'detail'

interface AppShellProps {
  children: ReactNode
  user: User
  currentPage: PageKey
  onNavigate: (page: Exclude<PageKey, 'detail'>) => void
  darkMode: boolean
  onToggleTheme: () => void
  onSignOut: () => void
  signingOut: boolean
  selectedFinding?: Finding
  findingCount?: number
  repositoryTitle?: string
  reportState: 'empty' | 'example' | 'live'
  scanning: boolean
  scanFailed: boolean
}

const navigation = [
  { key: 'overview', label: 'Overview', icon: ChartNoAxesCombined },
  { key: 'roadmap', label: 'Roadmap', icon: ClipboardList },
  { key: 'findings', label: 'Findings', icon: Bug },
  { key: 'architecture', label: 'Architecture', icon: Boxes },
] as const

export function AppShell({
  children,
  user,
  currentPage,
  onNavigate,
  darkMode,
  onToggleTheme,
  onSignOut,
  signingOut,
  selectedFinding,
  findingCount,
  repositoryTitle,
  reportState,
  scanning,
  scanFailed,
}: AppShellProps) {
  const scanStatus = scanning ? 'Scanning' : scanFailed ? 'Scan failed' : reportState === 'live' ? 'Report ready' : 'Ready to scan'
  return (
    <div className={`app-shell ${darkMode ? 'theme-dark' : 'theme-light'}`}>
      <aside className="sidebar">
        <a
          className="brand"
          href="#overview"
          onClick={(event) => {
            event.preventDefault()
            onNavigate('overview')
          }}
        >
          <span className="brand-mark"><ShieldCheck size={19} strokeWidth={2} /></span>
          <span className="brand-name">VulnTriage Agent</span>
        </a>

        <div className="workspace-switcher">
          <span className="workspace-avatar" aria-hidden="true">{repositoryTitle?.[0]?.toUpperCase() ?? 'VT'}</span>
          <span className="workspace-copy">
            <strong>{repositoryTitle ?? 'Repository scans'}</strong>
            <small>Python security workspace</small>
          </span>
        </div>

        <div className="nav-label">Workspace</div>
        <nav className="primary-nav" aria-label="Main navigation">
          {navigation.map(({ key, label, icon: Icon }) => {
            const active = currentPage === key || (currentPage === 'detail' && key === 'findings')
            return (
              <button
                type="button"
                key={key}
                className={`nav-item ${active ? 'active' : ''}`}
                aria-label={label}
                aria-current={active ? 'page' : undefined}
                onClick={() => onNavigate(key)}
              >
                <Icon size={17} strokeWidth={1.8} aria-hidden="true" />
                <span>{label}</span>
                {key === 'findings' && findingCount !== undefined && <span className="nav-count">{findingCount}</span>}
              </button>
            )
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="pipeline-status">
            <span className="live-dot" aria-hidden="true" />
            <span><strong>Scanner status</strong><small>{scanStatus}</small></span>
          </div>
          <div className="sidebar-footer">
            <span className="version-mark"><Activity size={14} /> Local workspace</span>
            <span className="muted-mono">v1.0</span>
          </div>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <div className="breadcrumb">
            <span>Workspace</span>
            <span className="breadcrumb-separator">/</span>
            <strong>{currentPage === 'detail' ? selectedFinding?.id ?? 'Finding detail' : navigation.find((item) => item.key === currentPage)?.label}</strong>
          </div>
          <div className="topbar-actions">
            {reportState !== 'empty' && <span className="sample-badge"><span aria-hidden="true" /> {reportState === 'example' ? 'Example report' : scanFailed || scanning ? 'Previous report' : 'Scan results'}</span>}
            <button
              type="button"
              className="theme-toggle"
              onClick={onToggleTheme}
              aria-label={`Switch to ${darkMode ? 'light' : 'dark'} mode`}
              title={`Switch to ${darkMode ? 'light' : 'dark'} mode`}
            >
              {darkMode ? <Sun size={16} /> : <Moon size={16} />}
              <span>{darkMode ? 'Light' : 'Dark'}</span>
            </button>
            <div className="signed-in-account" title={user.email}>
              <div className="avatar" aria-hidden="true">{Array.from(user.name)[0].toUpperCase()}</div>
              <span>{user.name}</span>
            </div>
            <button className="theme-toggle account-signout" type="button" onClick={onSignOut} disabled={signingOut} aria-label="Sign out">
              <LogOut size={16} /> <span>{signingOut ? 'Signing out…' : 'Sign out'}</span>
            </button>
          </div>
        </header>
        <main className="page-content">{children}</main>
      </div>
    </div>
  )
}
