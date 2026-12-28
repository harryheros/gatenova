// What the page holds that is not saved yet. While an editor is open or a
// form has been touched, the page keeps the settings it was opened with;
// otherwise it follows GateNova, whoever makes the change.
const touched = new Set<Element>()
let working: Element | null = null // the part of the page used last

const part = (t: EventTarget | null) => {
  const e = t as Element | null
  if (!e?.closest?.('.main .page') || e.closest('.modal, .pending')) return null
  return e.closest('.card') ?? e.closest('.page')
}
const editorOpen = () => !!document.querySelector('.modal[role="dialog"]')

document.addEventListener('input', e => {
  if ((e.target as HTMLInputElement).type === 'search') return
  working = part(e.target)
  if (working) touched.add(working)
}, true)
// Buttons change forms too: a choice, a removed entry. One that opens an
// editor does not.
document.addEventListener('click', e => {
  const b = (e.target as Element).closest?.('button')
  if (!b) return
  const p = part(b)
  if (!p && b.closest('.modal')) return // the page behind it is still the one worked in
  working = p
  if (!p || touched.has(p) || b.getAttribute('role') === 'tab' || b.hasAttribute('aria-expanded')) return
  touched.add(p)
  setTimeout(() => { if (editorOpen()) touched.delete(p) })
}, true)

export function editing() {
  for (const e of touched) if (!e.isConnected) touched.delete(e)
  return touched.size > 0 || editorOpen()
}
/** The part worked in was saved; a button outside every card saves the page. */
export function saved() {
  if (working?.matches('.card')) touched.delete(working)
  else touched.clear()
}
export function startOver() { touched.clear(); working = null }
