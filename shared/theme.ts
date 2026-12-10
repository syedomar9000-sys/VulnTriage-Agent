type Theme = 'dark' | 'light'

const preferenceKey = 'vulntriage-theme'
const themeChanged = 'vulntriage:theme'

function preferredTheme(): Theme {
  try {
    return localStorage.getItem(preferenceKey) === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme
  const canvas = getComputedStyle(document.documentElement).getPropertyValue('--vt-canvas').trim()
  if (canvas) document.querySelector('meta[name="theme-color"]')?.setAttribute('content', canvas)
}

export function initializeTheme() {
  applyTheme(preferredTheme())
}

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'
}

export function toggleTheme() {
  const theme = currentTheme() === 'dark' ? 'light' : 'dark'
  try {
    localStorage.setItem(preferenceKey, theme)
  } catch {
    // The theme still changes for this page when storage is unavailable.
  }
  applyTheme(theme)
  window.dispatchEvent(new Event(themeChanged))
}

export function subscribeToTheme(listener: () => void) {
  function sync(event: StorageEvent) {
    if (event.key === preferenceKey || event.key === null) {
      applyTheme(preferredTheme())
      listener()
    }
  }
  window.addEventListener(themeChanged, listener)
  window.addEventListener('storage', sync)
  return () => {
    window.removeEventListener(themeChanged, listener)
    window.removeEventListener('storage', sync)
  }
}
