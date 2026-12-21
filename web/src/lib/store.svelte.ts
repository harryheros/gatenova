import { api, get, poll, post, put, ApiError } from './api'
import type { Config, RouterState, Status, ApplyResult, FieldError, Me } from './types'

export const app = $state({
  auth: { checked: false, setup_required: false, authenticated: false },
  me: null as Me | null,
  rs: null as RouterState | null,
  status: null as Status | null,
  statusFailed: false,
  route: location.hash.slice(1) || '/',
  toast: null as { kind: 'ok' | 'err' | 'info'; text: string; id: number } | null,
  applying: false,
  /** Bumped when the candidate is replaced wholesale (discard, revert, restore): open forms reload. */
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

export async function refreshState() {
  app.rs = await get<RouterState>('/v1/state')
}

export async function refreshStatus() {
  try {
    app.status = await poll<Status>('/v1/status')
    app.statusFailed = false
  } catch { app.statusFailed = app.auth.authenticated } // signed out is no outage
}

export const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v))

/** Edit the candidate config. Returns field errors (empty on success). */
export const readOnly = () => app.me?.role === 'viewer'

let saveQueue: Promise<unknown> = Promise.resolve()

export function saveCandidate(mutate: (c: Config) => void, okText = 'Saved. Apply when ready.'): Promise<FieldError[]> {
  const run = async (): Promise<FieldError[]> => {
    if (readOnly()) { toast('err', 'Your account can view settings but not change them.'); return [] }
    if (!app.rs) await refreshState()
    const c = clone(app.rs!.candidate)
    mutate(c)
    try {
      app.rs = await put<RouterState>('/v1/candidate', c)
      if (okText) toast('ok', okText)
      return []
    } catch (e) {
      const err = e as ApiError
      if (err.fields?.length) {
        toast('err', err.fields[0].message)
        return err.fields
      }
      toast('err', err.message)
      return [{ path: '', message: err.message }]
    }
  }
  const p = saveQueue.then(run, run)
  saveQueue = p.catch(() => {})
  return p
}

export async function applyChanges() {
  app.applying = true
  try {
    const res = await post<ApplyResult>('/v1/apply')
    // Show the confirm dialog from the reply itself: if the change moved the
    // router (new LAN address) the next request may not get through.
    if (res.confirm && app.rs) app.rs = { ...app.rs, confirm: res.confirm }
    await refreshState().catch(() => {})
    if (!res.confirm) toast('ok', `Applied in ${res.duration}`)
  } catch (e) {
    toast('err', (e as Error).message)
    // A failed change is reverted; the state says whether that worked.
    await refreshState().catch(() => {})
  } finally {
    app.applying = false
  }
}

export async function discardChanges() {
  try {
    app.rs = await post<RouterState>('/v1/discard')
    app.rev++
    toast('info', 'Changes discarded')
  } catch (e) {
    toast('err', (e as Error).message)
    await refreshState().catch(() => {})
  }
}

export async function confirmChanges() {
  try {
    app.rs = await post<RouterState>('/v1/confirm')
    toast('ok', 'Changes kept')
  } catch (e) { toast('err', (e as Error).message); await refreshState().catch(() => {}) }
}

export async function revertChanges() {
  try {
    app.rs = await post<RouterState>('/v1/revert')
    app.rev++
    toast('info', 'Changes reverted')
  } catch (e) { toast('err', (e as Error).message); await refreshState().catch(() => {}) }
}

/** Load the saved settings onto the system again (after a failed rollback). */
export async function reapplySettings() {
  app.applying = true
  try {
    app.rs = await post<RouterState>('/v1/reapply')
    app.rev++
    toast('ok', 'Saved settings loaded')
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
