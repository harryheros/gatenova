// Touch light: tells a control where the pointer or finger is on it, so its
// light (app.css, --gx/--gy) sits there. Only while over a control.
const lit = '.btn, .seg button, .mnav a, .hb-chips a.chip, .svc, .rail-item, .drow, .tabs button, aside .item, .tmenu .tm, .tmenu .drop a, .hits button, .appear button, header.top .wan, header.top .user'

function place(e: PointerEvent) {
  const el = (e.target as Element | null)?.closest?.(lit) as HTMLElement | null
  if (!el) return
  const r = el.getBoundingClientRect()
  el.style.setProperty('--gx', `${Math.round(e.clientX - r.left)}px`)
  el.style.setProperty('--gy', `${Math.round(e.clientY - r.top)}px`)
}

export function initGlow() {
  document.addEventListener('pointermove', place, { passive: true })
  document.addEventListener('pointerdown', place, { passive: true })
  // Safari on iPhone shows :active (the light while pressed) only on pages
  // that listen for touches.
  document.addEventListener('touchstart', () => {}, { passive: true })
}
