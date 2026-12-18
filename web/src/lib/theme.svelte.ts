// Appearance: per-browser choices of light, dark or following the system,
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
  return 'system'
}

const LAYOUT_KEY = 'gatenova.layout'

function storedLayout(): LayoutPref {
  try {
    if (localStorage.getItem(LAYOUT_KEY) === 'top') return 'top'
  } catch { /* storage blocked */ }
  return 'side'
}

export const theme = $state({ pref: stored() as ThemePref, resolved: 'light' as 'light' | 'dark', layout: storedLayout() as LayoutPref })

function apply() {
  const r = theme.pref === 'system' ? (dark.matches ? 'dark' : 'light') : theme.pref
  theme.resolved = r
  document.documentElement.dataset.theme = r
  const meta = document.querySelector('meta[name="theme-color"]')
  if (meta) meta.setAttribute('content', r === 'dark' ? '#070e1b' : '#ffffff')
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
