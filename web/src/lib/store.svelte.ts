import { api, get, poll, post, ApiError } from './api'
import { rebase } from './draft'
import { editing, saved as formSaved, startOver } from './editing'
import type { Config, RouterState, Status, ApplyResult, FieldError, Me } from './types'

export const app = $state({
  auth: { checked: false, setup_required: false, authenticated: false },
  me: null as Me | null,
  /** What GateNova has now. */
  latest: null as RouterState | null,
  /** What the page shows: the same, except while something is being edited. */
  rs: null as RouterState | null,
  /** The changes shown before they are applied. */
  review: null as RouterState | null,
  status: null as Status | null,
  statusFailed: false,
  route: location.hash.slice(1) || '/',
  toast: null as { kind: 'ok' | 'err' | 'info'; text: string; id: number } | null,
  applying: false,
  /** Bumped when open forms take the draft's values again. */
  rev: 0,
  wizard: false,
  navOpen: false,
  /** Set by the top-bar search to open Devices filtered. */
  deviceQuery: '',
  dialog: null as { title: string; text: string; ok: string; danger: boolean; resolve: (v: boolean) => void } | null,
})

/** In-app confirmation (native confirm() is blocked in sandboxed frames). */
export function ask(title: string, text: string, ok = 'Confirm', danger = true): Promise<boolean> {
  if (app.dialog) {
    app.dialog.resolve(false)
    app.dialog = null
  }
  return new Promise(resolve => { app.dialog = { title, text, ok, danger, resolve } })
}

let toastTimer = 0
let toastSeq = 0
export function toast(kind: 'ok' | 'err' | 'info', text: string) {
  app.toast = { kind, text, id: ++toastSeq }
  clearTimeout(toastTimer)
  toastTimer = window.setTimeout(() => (app.toast = null), kind === 'err' ? 6000 : 3500)
}
export function dismissToast() {
  clearTimeout(toastTimer)
  app.toast = null
}
export function pauseToast() { clearTimeout(toastTimer) }
export function resumeToast() {
  if (!app.toast) return
  clearTimeout(toastTimer)
  toastTimer = window.setTimeout(() => (app.toast = null), app.toast.kind === 'err' ? 4000 : 2000)
}

window.addEventListener('hashchange', () => {
  startOver()
  if (app.latest && !app.wizard) app.rs = app.latest
  app.route = location.hash.slice(1) || '/'
  app.navOpen = false
})
export function go(path: string) { location.hash = path }

export async function checkAuth() {
  try {
    const a = await get<{ setup_required: boolean; authenticated: boolean; user: Me | null }>('/auth')
    app.auth = { checked: true, setup_required: a.setup_required, authenticated: a.authenticated }
    app.me = a.user
  } catch {
    app.auth = { checked: true, setup_required: false, authenticated: false }
  }
}

// The draft whose changes the user has made or read here. Applying another
// one shows them first.
const seenKey = 'gn-draft'
let lastSeen = ''
function seen(id?: string) {
  try {
    if (id) sessionStorage.setItem(seenKey, id)
    return sessionStorage.getItem(seenKey) ?? ''
  } catch { return lastSeen = id ?? lastSeen } // storage is blocked
}

let reads = 0
function publish(next: RouterState, replace = false) {
  reads++
  const previous = app.latest
  app.latest = next
  if (replace || !app.rs || app.rs.draft_id === next.draft_id) app.rs = next
  else if (!app.wizard && !editing()) {
    app.rs = next
    app.rev++
  } else {
    if (previous && previous.draft_id !== next.draft_id && !next.confirm && !app.applying)
      toast('info', 'Settings changed. Your form is still open.')
    app.rs = { ...next, candidate: app.rs.candidate, draft_id: app.rs.draft_id }
  }
}
/** The draft was replaced on purpose: forms take its values. */
function reload(next: RouterState) {
  startOver()
  seen(next.draft_id)
  publish(next, true)
  app.rev++
}

export async function refreshState() {
  const n = ++reads
  const next = await get<RouterState>('/v1/state')
  if (n === reads) publish(next)
}

export async function refreshStatus() {
  try {
    app.status = await poll<Status>('/v1/status')
    app.statusFailed = false
  } catch { app.statusFailed = app.auth.authenticated } // signed out is no outage
}

export const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v))
export const readOnly = () => app.me?.role === 'viewer'

// Only legacy clients omit the header. A missing ID here must fail closed.
function versioned<T>(method: string, path: string, id: string, body: unknown = {}) {
  if (!id) throw new Error('Refresh settings before continuing.')
  return api<T>(method, path, body, id)
}

let saveQueue: Promise<unknown> = Promise.resolve()

/** Edit the candidate config. Returns field errors (empty on success). */
export function saveCandidate(mutate: (c: Config) => void, okText = 'Saved. Apply when ready.'): Promise<FieldError[]> {
  const start = app.rs
  const route = app.route
  const run = async (): Promise<FieldError[]> => {
    try {
      if (readOnly()) throw new Error('Your account can view settings but not change them.')
      if (!app.rs) await refreshState()
      const base = start ?? app.rs!
      const local = clone(base.candidate)
      mutate(local)
      let latest = app.latest ?? base
      for (let attempt = 0; attempt < 4; attempt++) {
        const { candidate, conflict } = rebase(base.candidate, local, latest.candidate, mutate)
        if (conflict && !await ask('Settings changed', 'Someone changed the same item. Replace their edit with yours?', 'Use my edit'))
          throw new Error('Nothing saved. Your form is still open.')
        try {
          const saved = await versioned<RouterState>('PUT', '/v1/candidate', latest.draft_id, candidate)
          const here = route === app.route
          if (!latest.changes.length || latest.draft_id === seen()) seen(saved.draft_id)
          if (here) formSaved()
          publish(saved, here && base.draft_id === latest.draft_id)
          if (here && app.rs!.draft_id !== saved.draft_id) {
            // Advance only our edit on this page. Other open forms still
            // refer to their original rows, even after a successful retry.
            const page = rebase(latest.candidate, saved.candidate, base.candidate)
            app.rs = { ...saved, candidate: page.candidate, draft_id: base.draft_id }
          }
          if (okText) toast('ok', okText)
          return []
        } catch (e) {
          if (!(e instanceof ApiError) || e.status !== 409) throw e
          latest = await get<RouterState>('/v1/state')
          publish(latest)
          if (latest.confirm) throw new Error('A change is waiting for confirmation.')
        }
      }
      throw new Error('The draft keeps changing. Try saving again.')
    } catch (e) {
      const err = e as ApiError
      toast('err', err.fields?.[0]?.message ?? err.message)
      return err.fields?.length ? err.fields : [{ path: '', message: err.message }]
    }
  }
  const p = saveQueue.then(run, run)
  saveQueue = p.catch(() => {})
  return p
}

export async function applyChanges(id: string) {
  app.applying = true
  try {
    const res = await versioned<ApplyResult>('POST', '/v1/apply', id)
    // The router may have moved before the next request.
    if (res.confirm && app.latest) publish({ ...app.latest, confirm: res.confirm })
    await refreshState().catch(() => {})
    if (!res.confirm) toast('ok', 'Applied in ' + res.duration)
    return true
  } catch (e) {
    await refreshState().catch(() => {})
    toast('err', (e as Error).message)
    if ((e as ApiError).status === 409 && app.latest?.changes.length && !app.latest.confirm) reviewChanges()
    return false
  } finally {
    app.applying = false
  }
}

/** Shows the pending changes; applying them needs no second look. */
export function reviewChanges() {
  app.review = app.latest
  if (app.latest) seen(app.latest.draft_id)
}

export async function applyPending() {
  const s = app.latest
  if (!s) return
  if (s.draft_id === seen()) await applyChanges(s.draft_id)
  else reviewChanges()
}

export async function restoreDraft(path: string, id: string, body?: unknown) {
  try {
    reload(await versioned<RouterState>('POST', path, id, body))
  } catch (e) {
    await refreshState().catch(() => {})
    throw e
  }
}

export async function discardChanges() {
  const id = app.latest!.draft_id
  if (id !== seen() && !await ask('Discard changes', 'Some of these changes were made elsewhere. Discard all of them?', 'Discard')) return
  try {
    reload(await versioned<RouterState>('POST', '/v1/discard', id))
    toast('info', 'Changes discarded')
  } catch (e) {
    await refreshState().catch(() => {})
    toast('err', (e as Error).message)
  }
}

async function decide(path: string, id: string, text: string) {
  try {
    const next = await versioned<RouterState>('POST', path, id)
    seen(next.draft_id)
    publish(next)
    toast(next.recovery_warning || path === '/v1/revert' ? 'info' : 'ok', next.recovery_warning || text)
  } catch (e) {
    await refreshState().catch(() => {})
    toast('err', (e as Error).message)
  }
}
export const confirmChanges = (id: string) => decide('/v1/confirm', id, 'Changes kept')
export const revertChanges = (id: string) => decide('/v1/revert', id, 'Changes reverted')

/** Load the saved settings onto the system again (after a failed rollback). */
export async function reapplySettings() {
  app.applying = true
  try {
    const next = await post<RouterState>('/v1/reapply')
    publish(next)
    if (next.recovery_warning) toast('info', next.recovery_warning)
    else toast('ok', 'Saved settings loaded')
  } catch (e) {
    toast('err', (e as Error).message)
    await refreshState().catch(() => {})
  } finally {
    app.applying = false
  }
}

export function clearSession() {
  if (app.dialog) {
    app.dialog.resolve(false)
    app.dialog = null
  }
  app.auth.authenticated = false
  app.me = null
  reads++
  app.latest = app.review = null
  app.rs = null
  app.status = null
  app.statusFailed = false
  app.wizard = false
  app.navOpen = false
  app.deviceQuery = ''
}

export async function logout() {
  try {
    await api('POST', '/auth/logout', {})
  } catch {
    // Clear local session state even if the network dropped or the session already expired.
  } finally {
    clearSession()
  }
}

/** Find an error message for a field path. */
export function fieldErr(errs: FieldError[], path: string): string {
  return errs.find(e => e.path === path)?.message ?? ''
}

export function uid(prefix: string) {
  return prefix + '-' + Math.random().toString(36).slice(2, 8)
}
