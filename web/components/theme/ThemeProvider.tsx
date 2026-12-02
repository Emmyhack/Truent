'use client'

import { createContext, useCallback, useContext, useSyncExternalStore } from 'react'
import { THEME_STORAGE_KEY } from './constants'

export type Theme = 'light' | 'dark'

interface ThemeContextValue {
  theme: Theme
  setTheme: (theme: Theme) => void
  toggle: () => void
}

const ThemeContext = createContext<ThemeContextValue | null>(null)

function readCurrent(): Theme {
  if (typeof document === 'undefined') return 'light'
  return document.documentElement.classList.contains('dark') ? 'dark' : 'light'
}

function apply(theme: Theme) {
  const cls = document.documentElement.classList
  if (theme === 'dark') cls.add('dark')
  else cls.remove('dark')
}

/**
 * The theme lives in the `dark` class on <html>: the init script sets it
 * before first paint, and `apply` changes it. React reads it from there
 * rather than keeping a copy, re-rendering whenever the class changes.
 *
 * While subscribed, this also follows the OS preference until the user
 * chooses explicitly.
 */
function subscribe(onChange: () => void): () => void {
  const observer = new MutationObserver(onChange)
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })

  const media = window.matchMedia('(prefers-color-scheme: dark)')
  const onOsChange = (e: MediaQueryListEvent) => {
    let saved: string | null = null
    try { saved = localStorage.getItem(THEME_STORAGE_KEY) } catch { /* private mode */ }
    if (!saved) apply(e.matches ? 'dark' : 'light')
  }
  media.addEventListener('change', onOsChange)

  return () => {
    observer.disconnect()
    media.removeEventListener('change', onOsChange)
  }
}

// The server cannot know the theme. Rendering 'light' there, and during
// hydration, keeps server and client markup identical; React then re-renders
// with the real value.
const serverTheme = (): Theme => 'light'

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const theme = useSyncExternalStore(subscribe, readCurrent, serverTheme)

  const setTheme = useCallback((next: Theme) => {
    apply(next)
    try { localStorage.setItem(THEME_STORAGE_KEY, next) } catch { /* private mode */ }
  }, [])

  const toggle = useCallback(() => {
    setTheme(readCurrent() === 'dark' ? 'light' : 'dark')
  }, [setTheme])

  return (
    <ThemeContext.Provider value={{ theme, setTheme, toggle }}>
      {children}
    </ThemeContext.Provider>
  )
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext)
  if (!ctx) throw new Error('useTheme must be used inside <ThemeProvider>')
  return ctx
}
