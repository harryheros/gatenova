<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { get, post } from '../lib/api'
  import { app, refreshStatus, readOnly, toast, ask } from '../lib/store.svelte'
  import { problems } from '../lib/health'
  import { clock } from '../lib/format'
  import type { EventItem, AuditEntry } from '../lib/types'
  import Tabs from '../components/Tabs.svelte'
  import Icon from '../components/Icon.svelte'

  let tab = $state<'events' | 'audit'>('events')
  let rows = $state<EventItem[]>([])
  let audit = $state<AuditEntry[]>([])
  let unsaved = $state('') // why the audit log cannot be written to disk
  let loading = $state(true)
  let auditLoading = $state(false)
  let clearing = $state(false)
  let clearingEvents = $state(false)
  let level = $state<'all' | 'warn'>('all')
  let query = $state('')
  const activeAlerts = $derived(problems(app.status?.health))

  function loadEvents() {
    return get<EventItem[]>('/v1/events?limit=300').then(r => (rows = r)).catch(() => {}).finally(() => (loading = false))
  }

  $effect(() => {
    const load = () => { if (!document.hidden) loadEvents() }
    loadEvents()
    const t = setInterval(load, 10000); return () => clearInterval(t)
  })

  async function clearFailedServices() {
    clearing = true
    try {
      await post('/v1/system/reset-failed')
      await Promise.all([refreshStatus(), loadEvents()])
      toast('ok', 'Failed service alerts cleared.')
    } catch (e: any) {
      toast('err', e?.message ?? 'Could not clear service alerts.')
    } finally {
      clearing = false
    }
  }

  async function clearEvents() {
    const ok = await ask(
      'Clear live events',
      'Clear the in-memory live events list? The audit log is not cleared and will record this action.',
      'Clear events',
      false,
    )
    if (!ok) return
    clearingEvents = true
    try {
      await post('/v1/events/clear')
      await loadEvents()
      toast('ok', 'Live events cleared.')
    } catch (e: any) {
      toast('err', e?.message ?? 'Could not clear live events.')
    } finally {
      clearingEvents = false
    }
  }

  async function loadAudit() {
    auditLoading = true
    try {
      const r = await get<{ entries: AuditEntry[]; unsaved: string }>('/auth/audit?meta=1&limit=500' + (query.trim() ? '&q=' + encodeURIComponent(query.trim()) : ''))
      audit = r.entries
      unsaved = r.unsaved
    } catch { /* ignore */ }
    finally { auditLoading = false }
  }
  $effect(() => { if (tab === 'audit') { query; loadAudit() } })

  const shown = $derived(level === 'all' ? rows : rows.filter(r => r.level === 'warn' || r.level === 'error'))

  function exportCSV() {
    const esc = (v: string) => `"${(v ?? '').replace(/"/g, '""')}"`
    const lines = ['time,user,role,ip,via,action,outcome,detail',
      ...audit.map(a => [a.time, a.user, a.role ?? '', a.ip, a.via, a.action, a.outcome, a.detail ?? ''].map(esc).join(','))]
    const blob = new Blob([lines.join('\n') + '\n'], { type: 'text/csv' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `gatenova-audit-${new Date().toISOString().slice(0, 10)}.csv`
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 1000)
  }
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Events &amp; Audit Log</h1><p>{tab === 'events' ? 'Events since the last restart.' : 'Persistent record of sign-ins, account changes, and configuration actions.'}</p></div>
    <div class="actions">
      {#if tab === 'events'}
        <div class="seg" role="group" aria-label="Filter events"><button type="button" class:on={level === 'all'} onclick={() => (level = 'all')}>All</button><button type="button" class:on={level === 'warn'} onclick={() => (level = 'warn')}>Warnings &amp; errors</button></div>
        {#if !readOnly()}
          <button type="button" class="btn ghost" disabled={clearingEvents || !rows.length} onclick={clearEvents}><Icon name="trash" size={15} />{clearingEvents ? 'Clearing…' : 'Clear'}</button>
        {/if}
      {:else}
        <span class="badge immutable" title="No one can edit or delete entries. The last 2,000 are kept here; with remote syslog on, every entry is also sent to your log server."><Icon name="lock" size={12} />Cannot be edited</span>
        <button class="btn" disabled={!audit.length} onclick={exportCSV}><Icon name="download" size={15} />Export CSV</button>
      {/if}
    </div>
  </div>

  {#if activeAlerts.length}
    <section class="card alerts" aria-label="Active alerts">
      <div class="ahead">
        <span class="section-title">Active alerts</span>
      </div>
      {#each activeAlerts as c (c.id)}
        <div class="alert-row" class:bad={c.level === 'critical'}>
          <span class="ai"><Icon name="alert" size={17} stroke={2.2} /></span>
          <div class="at">
            <b>{c.title}</b>
            {#if c.detail}<span class:mono={c.id === 'services'}>{c.detail}</span>{/if}
          </div>
          {#if c.id === 'services' && !readOnly()}
            <button type="button" class="btn sm" disabled={clearing} onclick={clearFailedServices}>
              {clearing ? 'Clearing…' : 'Clear alert'}
            </button>
          {:else if c.page && c.page !== '/status/events'}
            <a class="btn ghost sm" href={'#' + c.page}>Inspect <Icon name="chevron" size={14} /></a>
          {/if}
        </div>
      {/each}
    </section>
  {/if}

  <Tabs tabs={[{ id: 'events', label: 'Live events' }, { id: 'audit', label: 'Audit log' }]} bind:active={tab} />

  {#if tab === 'events'}
    <div class="card">
      {#if loading}
        <div class="empty">Loading events…</div>
      {:else if shown.length}
        <ul>
          {#each shown as e}
            <li><span class="dot" class:green={e.level === 'success'} class:blue={e.level === 'info'} class:amber={e.level === 'warn'} class:red={e.level === 'error'}></span>
              <span class="time">{clock(e.time)}</span><span class="msg">{e.text}</span></li>
          {/each}
        </ul>
      {:else}
        <div class="empty">No events recorded.</div>
      {/if}
    </div>
  {:else}
    <div class="toolbar">
      <input class="input search" type="search" placeholder="Filter by user, action, IP, or outcome…" bind:value={query} aria-label="Filter audit log" />
      <button class="btn" onclick={loadAudit}><Icon name="refresh" size={15} />Refresh</button>
    </div>
    {#if unsaved}
      <div class="callout warn"><Icon name="alert" /><span>The audit log could not be saved to disk ({unsaved}). New entries are listed until GateNova restarts, and go to remote syslog if it is on.</span></div>
    {/if}
    <div class="card table-wrap">
      {#if auditLoading && !audit.length}
        <div class="empty">Loading audit log…</div>
      {:else}
        <table class="t tcards" use:labels>
          <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Source</th><th>Outcome</th><th>Detail</th></tr></thead>
          <tbody>
            {#each audit as a}
              <tr>
                <td class="muted nowrap">{clock(a.time)}</td>
                <td><b>{a.user || '—'}</b>{#if a.role}<span class="muted sm"> ({a.role})</span>{/if}</td>
                <td class="mono">{a.action}</td>
                <td class="mono nowrap">{a.ip} <span class="badge">{a.via}</span></td>
                <td><span class="badge {a.outcome === 'ok' ? 'green' : a.outcome === 'denied' ? 'amber' : 'red'}">{a.outcome}</span></td>
                <td class="muted">{a.detail || '—'}</td>
              </tr>
            {:else}
              <tr><td colspan="6" class="empty">No matching audit entries.</td></tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </div>
  {/if}
</div>

<style>
  ul { list-style: none; margin: 0; padding: 8px 22px; }
  li { display: flex; gap: 14px; align-items: flex-start; padding: 11px 0; border-bottom: 1px solid var(--row-line); font-size: 13.5px; }
  li:last-child { border-bottom: 0; }
  li .dot { margin-top: 6px; }
  .time { color: var(--muted); min-width: 120px; font-size: 12.5px; flex: none; }
  .msg { min-width: 0; overflow-wrap: anywhere; }
  .toolbar { display: flex; align-items: center; gap: 10px; margin-bottom: 14px; }
  .actions { flex-wrap: wrap; align-items: center; }
  .immutable { height: 26px; padding: 0 10px; }
  .search { max-width: 360px; }
  .sm { font-size: 12px; }
  .alerts { margin-bottom: 16px; padding: 6px 14px 8px; }
  .ahead { padding: 8px 4px 2px; }
  .ahead .section-title { margin: 0; }
  .alert-row { display: flex; align-items: center; gap: 12px; padding: 10px 4px; border-top: 1px solid var(--row-line); }
  .ahead + .alert-row { border-top: 0; }
  .ai { width: 30px; height: 30px; border-radius: 8px; display: grid; place-items: center; flex: none; background: var(--amber-soft); color: var(--amber-text); }
  .alert-row.bad .ai { background: var(--red-soft); color: var(--red-text); }
  .at { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
  .at b { font-size: 14px; font-weight: 600; }
  .at span { color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }
  @media (max-width: 640px) {
    ul { padding: 6px 14px; }
    li { flex-wrap: wrap; gap: 6px 10px; }
    .time { min-width: 0; }
    .msg { width: 100%; padding-left: 18px; }
    .alert-row { flex-wrap: wrap; }
  }
</style>
