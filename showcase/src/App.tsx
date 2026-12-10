import { useSyncExternalStore } from 'react'
import { currentTheme, subscribeToTheme, toggleTheme } from '../../shared/theme'
import { DetectionSection } from './components/DetectionSection'
import { DifferenceSection } from './components/DifferenceSection'
import { FollowSection } from './components/FollowSection'
import { Footer } from './components/Footer'
import { Header } from './components/Header'
import { Hero } from './components/Hero'
import { PreviewSection } from './components/PreviewSection'
import { ProblemSection } from './components/ProblemSection'
import { ProgressSection } from './components/ProgressSection'
import { StackSection } from './components/StackSection'
import { StepsSection } from './components/StepsSection'
import { siteContent } from './content'

function App() {
  const lightMode = useSyncExternalStore(subscribeToTheme, currentTheme) === 'light'

  return (
    <div className={`site ${lightMode ? 'theme-light' : 'theme-dark'}`}>
      <a className="skip-link" href="#main-content">{siteContent.ui.skipToContent}</a>
      <Header lightMode={lightMode} onToggleTheme={toggleTheme} />
      <main id="main-content">
        <Hero />
        <ProblemSection />
        <StepsSection />
        <DetectionSection />
        <DifferenceSection />
        <ProgressSection />
        <PreviewSection />
        <StackSection />
        <FollowSection />
      </main>
      <Footer />
    </div>
  )
}

export default App
