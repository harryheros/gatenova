// Run with node draft.test.mjs. Use the project's TypeScript compiler and
// in-memory demo API, with no DOM, network or wall-clock timers.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import ts from 'typescript'

let demo = true
let editorOpen = true // the page keeps what it was opened with
const modules = new Map()
function load(name) {
  if (modules.has(name)) return modules.get(name)
  const source = readFileSync(new URL('./src/lib/' + name + '.ts', import.meta.url), 'utf8')
  const { outputText } = ts.transpileModule(source.replaceAll('import.meta.env.VITE_DEMO', demo ? "'1'" : "'0'"),
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } })
  const exports = {}
  modules.set(name, exports)
  const window = { addEventListener() {}, setTimeout() { return 1 } }
  const document = { addEventListener() {}, querySelector: () => (editorOpen ? {} : null) }
  const run = new Function('require', 'exports', 'window', 'document', 'location', '$state', 'setTimeout', 'setInterval', outputText)
  run(load, exports, window, document, { hash: '' }, x => x, fn => queueMicrotask(fn), () => 1)
  return exports
}

const mock = load('./mock')
const request = async (method, path, body, id, code = 200) => {
  const r = await mock.mockFetch(method, path, body, id)
  assert.equal(r.status, code, path)
  return r.json()
}
await request('POST', '/auth/setup', { password: 'demo-password' })
const state = () => request('GET', '/v1/state')
const put = (s, change) => {
  const c = structuredClone(s.candidate)
  change(c)
  return request('PUT', '/v1/candidate', c, s.draft_id)
}
let ui = load('./store.svelte')
let app = ui.app
async function exercise() {
  const s = await state()
  assert.ok(s.draft_id)
  const edited = await put(s, c => { c.system.timezone = 'Europe/Paris' })
  assert.equal(edited.needs_confirm, false)
  for (const path of ['apply', 'discard', 'history/1/restore', 'system/backup/restore'])
    await request('POST', '/v1/' + path, {}, s.draft_id, 409)
  await request('PUT', '/v1/candidate', s.candidate, s.draft_id, 409)
  assert.deepEqual(await state(), edited)
  const risky = await put(edited, c => { c.management.https_port = 8443 })
  const apply = s => request('POST', '/v1/apply', {}, s.draft_id)
  const first = (await apply(risky)).confirm.id
  assert.ok(first)
  const second = (await apply(await request('POST', '/v1/revert', {}, first))).confirm.id
  for (const path of ['confirm', 'revert']) await request('POST', '/v1/' + path, {}, first, 409)
  await request('POST', '/v1/revert', {}, second)
  const reset = () => request('POST', '/v1/discard')
  const start = await reset()
  await ui.refreshState()
  const newer = await put(start, c => { c.system.domain = 'example.test' })
  let invocations = 0
  assert.deepEqual(await ui.saveCandidate(c => { invocations++; c.dns.servers = ['9.9.9.9'] }), [])
  assert.equal(invocations, 2)
  const both = await state()
  assert.equal(both.candidate.system.domain, 'example.test')
  assert.deepEqual(both.candidate.dns.servers, ['9.9.9.9'])
  assert.equal(await ui.applyChanges(newer.draft_id), false)
  assert.equal(app.latest.draft_id, both.draft_id)
  assert.deepEqual((await state()).running, start.running)
  // A second form can still have pre-merge values on the same page.
  const secondForm = ui.saveCandidate(c => { c.system.domain = 'local.test' })
  await new Promise(resolve => setImmediate(resolve))
  assert.ok(app.dialog)
  app.dialog.resolve(false)
  app.dialog = null
  assert.ok((await secondForm).length)
  const rival = await put(both, c => { c.dns.servers = ['1.1.1.1'] })
  await ui.refreshState()
  const rev = app.rev
  for (const accept of [false, true]) {
    const saving = ui.saveCandidate(c => { c.dns.servers = ['8.8.8.8'] })
    await new Promise(resolve => setImmediate(resolve))
    assert.ok(app.dialog)
    app.dialog.resolve(accept)
    app.dialog = null
    assert.equal((await saving).length === 0, accept)
    assert.equal(app.rev, rev)
    if (!accept) assert.deepEqual(await state(), rival)
  }
  assert.deepEqual((await state()).candidate.dns.servers, ['8.8.8.8'])
  // Authorization to overwrite one snapshot must not cover another one.
  const pending = await put(await state(), c => { c.dns.servers = ['4.4.4.4'] })
  const saving = ui.saveCandidate(c => { c.dns.servers = ['8.8.4.4'] })
  await new Promise(resolve => setImmediate(resolve))
  const intervened = await put(pending, c => { c.dns.servers = ['4.2.2.1'] })
  app.dialog.resolve(true)
  app.dialog = null
  await new Promise(resolve => setImmediate(resolve))
  assert.ok(app.dialog)
  app.dialog.resolve(false)
  app.dialog = null
  assert.ok((await saving).length)
  assert.deepEqual(await state(), intervened)
  const rows = await state()
  const target = rows.candidate.wans[0].id
  await put(rows, c => { c.wans.reverse(); c.wans[0].name = 'Other edit' })
  assert.deepEqual(await ui.saveCandidate(c => { c.wans[0].name = 'Local edit' }), [])
  const result = await state()
  assert.equal(result.candidate.wans[0].name, 'Other edit')
  assert.equal(result.candidate.wans.find(w => w.id === target).name, 'Local edit')
  const routes = await put(result, c => { c.routes.push({ id: 'new', enabled: true, destination: '10.5.0.0/16', gateway: '192.168.1.2' }) })
  assert.equal(routes.needs_confirm, true)
  const ha = await put(await reset(), c => { c.ha = { enabled: true } })
  assert.equal(ha.needs_confirm, true)
  const filtered = await put(await reset(), c => {
    c.firewall.countries = { enabled: true, mode: 'block', codes: ['DE'] }
  })
  assert.equal(filtered.needs_confirm, false)
  const vpn = await put(await reset(), c => {
    c.wireguard.enabled = true
    c.management.allow_lans.push('wg')
  })
  const hold = await apply(vpn)
  if (hold.confirm) await request('POST', '/v1/confirm', {}, hold.confirm.id)
  const guarded = await put(await state(), c => {
    c.firewall.countries = { enabled: true, mode: 'block', codes: ['DE'] }
  })
  assert.equal(guarded.needs_confirm, true)
  const restored = await request('POST', '/v1/history/1/restore', {}, guarded.draft_id)
  const restore = await apply(restored)
  if (restore.confirm) await request('POST', '/v1/confirm', {}, restore.confirm.id)
  await reset()
  // Nothing open: the page follows a change made elsewhere, and discarding
  // brings the forms back. Only a draft with foreign changes is reviewed.
  editorOpen = false
  await ui.refreshState()
  assert.deepEqual(await ui.saveCandidate(c => { c.system.domain = 'mine.test' }), [])
  const seenRev = app.rev
  await put(await state(), c => { c.dns.servers = ['9.9.9.9'] })
  await ui.refreshState()
  assert.deepEqual(app.rs.candidate.dns.servers, ['9.9.9.9'])
  assert.equal(app.rev, seenRev + 1)
  await ui.applyPending()
  assert.ok(app.review)
  assert.deepEqual((await state()).running, app.latest.running)
  app.review = null
  await ui.discardChanges()
  assert.deepEqual(app.rs.candidate, app.rs.running)
  assert.equal(app.rev, seenRev + 2)
  assert.deepEqual(await ui.saveCandidate(c => { c.system.timezone = 'UTC' }), [])
  await ui.applyPending()
  assert.equal(app.review, null)
  assert.equal((await state()).running.system.timezone, 'UTC')
  await ui.saveCandidate(c => { c.system.timezone = 'Europe/Paris' })
  await ui.applyPending()
  editorOpen = true
  ui.clearSession()
}
for (let i = 0; i < 50; i++) await exercise()
console.log('50 demo runs passed')
// Repeat through the production fetch branch, checking the wire header.
demo = false
modules.clear()
globalThis.fetch = async (url, init) => {
  const version = new Headers(init.headers).get('X-GateNova-Version')
  if (init.method !== 'GET') assert.ok(version)
  return mock.mockFetch(init.method, url.slice(4), init.body && JSON.parse(init.body), version ?? undefined)
}
ui = load('./store.svelte')
app = ui.app
for (let i = 0; i < 50; i++) await exercise()
console.log('50 fetch runs passed')
