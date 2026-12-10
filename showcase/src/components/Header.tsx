import { Menu, Moon, ShieldCheck, Sun, X } from 'lucide-react'
import { useState } from 'react'
import { siteContent } from '../content'

interface HeaderProps {
  lightMode: boolean
  onToggleTheme: () => void
}

export function Header({ lightMode, onToggleTheme }: HeaderProps) {
  const [menuOpen, setMenuOpen] = useState(false)

  return (
    <header className="site-header">
      <div className="header-inner">
        <a className="brand-lockup" href="#top" onClick={() => setMenuOpen(false)}>
          <span className="brand-icon"><ShieldCheck size={19} strokeWidth={2} /></span>
          <span>{siteContent.projectName}</span>
        </a>

        <nav className={`header-nav ${menuOpen ? 'menu-open' : ''}`} aria-label={siteContent.ui.mainNavigationLabel}>
          {siteContent.navigation.map((item) => (
            <a key={item.href} href={item.href} onClick={() => setMenuOpen(false)}>{item.label}</a>
          ))}
          <button type="button" className="theme-toggle mobile-theme" onClick={onToggleTheme}>
            {lightMode ? <Moon size={16} /> : <Sun size={16} />}
            {lightMode ? siteContent.ui.darkTheme : siteContent.ui.lightTheme}
          </button>
        </nav>

        <div className="header-actions">
          <a className="header-cta" href={import.meta.env.VITE_DASHBOARD_URL || '/app/'}>
            {siteContent.ui.openDashboard} <span aria-hidden="true">→</span>
          </a>
          <button
            type="button"
            className="theme-toggle desktop-theme"
            onClick={onToggleTheme}
            aria-label={lightMode ? siteContent.ui.darkTheme : siteContent.ui.lightTheme}
            title={lightMode ? siteContent.ui.darkTheme : siteContent.ui.lightTheme}
          >
            {lightMode ? <Moon size={16} /> : <Sun size={16} />}
          </button>
          <button
            type="button"
            className="menu-toggle"
            aria-label={menuOpen ? siteContent.ui.closeMenu : siteContent.ui.openMenu}
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((open) => !open)}
          >
            {menuOpen ? <X size={20} /> : <Menu size={20} />}
          </button>
        </div>
      </div>
    </header>
  )
}
