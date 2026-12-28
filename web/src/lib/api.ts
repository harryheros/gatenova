import type { FieldError } from './types'
import { patient } from './retry'

export const DEMO = import.meta.env.VITE_DEMO === '1'

export class ApiError extends Error {
  status: number
  fields: FieldError[]
  constructor(status: number, message: string, fields: FieldError[] = []) {
    super(message)
    this.status = status
    this.fields = fields
  }
}

let onUnauthorized: () => void = () => {}
export function setUnauthorizedHandler(fn: () => void) { onUnauthorized = fn }

export async function api<T = unknown>(method: string, path: string, body?: unknown, version?: string): Promise<T> {
  const init: RequestInit = {
    method,
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', 'X-GateNova': '1', ...(version === undefined ? {} : { 'X-GateNova-Version': version }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  }
  let res: Response
  try {
    res = DEMO ? await (await import('./mock')).mockFetch(method, path, body, version) : await fetch('/api' + path, init)
  } catch {
    throw new ApiError(0, 'Cannot reach GateNova.')
  }
  const text = await res.text()
  let data: any = null
  try { data = text ? JSON.parse(text) : null } catch { data = null }
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/auth')) onUnauthorized()
    throw new ApiError(res.status, data?.error ?? `Request failed (${res.status})`, data?.fields ?? [])
  }
  return data as T
}

export const get = <T>(p: string) => api<T>('GET', p)
/** For values a page keeps refreshing: one lost request is no outage. */
export const poll = <T>(p: string) => patient(() => get<T>(p))
export const post = <T>(p: string, b?: unknown) => api<T>('POST', p, b ?? {})
export const put = <T>(p: string, b: unknown) => api<T>('PUT', p, b)

/**
 * Send a file as the request body, reporting how much has been sent (0 to
 * 1). fetch() cannot report upload progress, XMLHttpRequest can.
 */
export function upload<T>(path: string, file: Blob, progress: (f: number) => void): Promise<T> {
  if (DEMO) {
    return (async () => {
      for (let i = 1; i <= 20; i++) { await new Promise(r => setTimeout(r, 60)); progress(i / 20) }
      const res = await (await import('./mock')).mockFetch('POST', path, { name: (file as File).name ?? '', size: file.size })
      const data = await res.json()
      if (!res.ok) throw new ApiError(res.status, data?.error ?? `Request failed (${res.status})`)
      return data as T
    })()
  }
  return new Promise((resolve, reject) => {
    const x = new XMLHttpRequest()
    x.open('POST', '/api' + path)
    x.withCredentials = true
    x.setRequestHeader('X-GateNova', '1')
    x.setRequestHeader('Content-Type', 'application/octet-stream')
    x.upload.onprogress = e => { if (e.lengthComputable) progress(e.loaded / e.total) }
    x.onload = () => {
      let data: any = null
      try { data = x.responseText ? JSON.parse(x.responseText) : null } catch { data = null }
      if (x.status >= 200 && x.status < 300) { resolve(data as T); return }
      if (x.status === 401) onUnauthorized()
      reject(new ApiError(x.status, data?.error ?? `Request failed (${x.status})`))
    }
    x.onerror = () => reject(new ApiError(0, 'The upload stopped: GateNova could not be reached.'))
    x.send(file)
  })
}
