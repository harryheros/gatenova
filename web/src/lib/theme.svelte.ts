// Appearance: per-browser choices of dark (the default, also set in
// index.html so the page never starts white), light or following the system,
// and of a menu down the side or across the top (desktop only; narrow
// screens always use the drawer and the bottom bar).
export type ThemePref = 'system' | 'light' | 'dark'
export type LayoutPref = 'side' | 'top'

const KEY = 'gatenova.theme'
const dark = window.matchMedia('(prefers-color-scheme: dark)')

function stored(): ThemePref {
  try {
    const v = localStorage.getItem(KEY)
    if (v === 'light' || v === 'dark' || v === 'system') return v
  } catch { /* storage blocked */ }
  return 'dark'
}

const LAYOUT_KEY = 'gatenova.layout'

function storedLayout(): LayoutPref {
  try {
    if (localStorage.getItem(LAYOUT_KEY) === 'top') return 'top'
  } catch { /* storage blocked */ }
  return 'side'
}

function storedGlass() {
  try { return localStorage.getItem('gatenova.glass') !== 'off' } catch { return true }
}

export function setGlass(value: boolean) {
  theme.glass = value
  document.documentElement.dataset.glass = value ? 'on' : 'off'
  try { localStorage.setItem('gatenova.glass', value ? 'on' : 'off') } catch { /* session only */ }
}

export const theme = $state({ glass: storedGlass(), pref: stored() as ThemePref, resolved: 'dark' as 'light' | 'dark', layout: storedLayout() as LayoutPref })

function apply() {
  document.documentElement.dataset.glass = theme.glass ? 'on' : 'off'
  const r = theme.pref === 'system' ? (dark.matches ? 'dark' : 'light') : theme.pref
  theme.resolved = r
  document.documentElement.dataset.theme = r
  const color = r === 'dark' ? '#071735' : '#eef8ff'
  document.querySelectorAll('meta[name="theme-color"]').forEach(m => m.setAttribute('content', color))
}

export function setTheme(p: ThemePref) {
  theme.pref = p
  try { localStorage.setItem(KEY, p) } catch { /* storage blocked */ }
  apply()
}

export function setLayout(l: LayoutPref) {
  theme.layout = l
  try { localStorage.setItem(LAYOUT_KEY, l) } catch { /* storage blocked */ }
  document.documentElement.dataset.layout = l
}

export function initTheme() {
  apply()
  document.documentElement.dataset.layout = theme.layout
  dark.addEventListener('change', () => { if (theme.pref === 'system') apply() })
}
