<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { untrack } from 'svelte'
  import { app, saveCandidate, clone, fieldErr, refreshStatus, readOnly, ask, toast } from '../lib/store.svelte'
  import { since, typeLabel, bps, ms, lossPct, duration } from '../lib/format'
  import type { FieldError, QualityHistory } from '../lib/types'
  import { get, post } from '../lib/api'
  import Icon from '../components/Icon.svelte'
  import SectionIcon from '../components/SectionIcon.svelte'
  import QualityChart from '../components/QualityChart.svelte'
  import { wanTag } from '../lib/net'

  let mw = $state(clone(app.rs!.candidate.multiwan))
  let wans = $state(clone(app.rs!.candidate.wans))
  let mon = $state(app.rs!.candidate.wans.map(w => w.monitor.join(', ')))
  let errs = $state<FieldError[]>([])
  $effect(() => {
    app.rev
    untrack(() => { mw = clone(app.rs!.candidate.multiwan); wans = clone(app.rs!.candidate.wans); mon = wans.map(w => w.monitor.join(', ')) })
  })
  $effect(() => { const t = setInterval(refreshStatus, 3000); return () => clearInterval(t) })
  const st = (id: string) => app.status?.wans.find(w => w.id === id)

  async function save() {
    const w = clone(wans), m = clone(mw)
    errs = await saveCandidate(c => {
      c.multiwan = { ...m, interval_sec: Number(m.interval_sec), fail_count: Number(m.fail_count) }
      c.wans.forEach((x, i) => { x.priority = Number(w[i].priority); x.weight = Number(w[i].weight); x.monitor = mon[i].split(/[\s,]+/).filter(Boolean) })
    })
  }
  const total = $derived(wans.filter(w => w.enabled).reduce((n, w) => n + Number(w.weight), 0))

  // Disconnect, connect or reconnect a running line: no apply, not saved.
  let busy = $state('')
  async function lineAction(id: string, action: 'disconnect' | 'connect' | 'reconnect') {
    const s = st(id)
    if (!s) return
    if (action === 'disconnect') {
      const others = (app.status?.wans ?? []).filter(w => w.id !== id && w.state === 'up').map(w => w.name)
      // An untagged DHCP or static line goes down with its port, and the TV VLAN on it.
      const tv = app.rs!.running.iptv, line = app.rs!.running.wans.find(w => w.id === id)
      const tvToo = tv?.enabled && tv.wan === id && line && line.type !== 'pppoe' && !wanTag(line) ? ' IPTV on the same port stops too.' : ''
      const text = (others.length
        ? `Its connections close and traffic moves to ${others.join(' and ')}. It stays disconnected until you connect it or GateNova restarts.`
        : 'GateNova will have no internet until you connect it again or GateNova restarts. The web interface stays reachable from your networks.') + tvToo
      if (!(await ask(`Disconnect ${s.name}?`, text, 'Disconnect', true))) return
    } else if (action === 'reconnect' && s.type === 'pppoe') {
      if (!(await ask(`Reconnect ${s.name}?`, 'The session is dialed again: its open connections close, and it may get a new address.', 'Reconnect', false))) return
    }
    busy = id
    try {
      await post(`/v1/wans/${id}/${action}`)
      await refreshStatus()
    } catch (e: any) {
      toast('err', e?.message ?? `Could not ${action} ${s.name}.`)
    } finally {
      busy = ''
    }
  }

  // Line quality: what the health checks measured, kept for a day and a week.
  const qWans = $derived((app.status?.wans ?? []).filter(w => w.enabled))
  let qPick = $state('')
  let qRange = $state<'24h' | '7d'>('24h')
  const qWan = $derived(qWans.some(w => w.id === qPick) ? qPick : (qWans.find(w => w.active) ?? qWans[0])?.id ?? '')
  let quality = $state<QualityHistory | null>(null)
  let qErr = $state(false)
  async function loadQuality(id: string, range: string) {
    try {
      const h = await get<QualityHistory>(`/v1/status/wan-quality?wan=${encodeURIComponent(id)}&range=${range}`)
      if (id === qWan && range === qRange) { quality = h; qErr = false } // still what is shown
    } catch { if (id === qWan && range === qRange) qErr = true }
  }
  $effect(() => {
    const id = qWan, range = qRange
    if (!id) return
    untrack(() => { quality = null; qErr = false })
    loadQuality(id, range)
    const t = setInterval(() => loadQuality(id, range), 60000)
    return () => clearInterval(t)
  })
</script>

<div class="page">
  <div class="page-head"><div><h1><PageMark />Gateways</h1><p>Configure multi-WAN failover, load balancing, and link health monitoring.</p></div></div>

  <div class="card card-pad stack">
    <div class="modes" role="radiogroup" aria-label="Multi-WAN mode">
      <button type="button" role="radio" aria-checked={mw.mode === 'failover'} class="mode" class:on={mw.mode === 'failover'} disabled={readOnly()} onclick={() => (mw.mode = 'failover')}>
        <SectionIcon name="failover" size={22} /><b>Failover</b><span>Use the highest-priority healthy WAN. Switch only when it goes down.</span></button>
      <button type="button" role="radio" aria-checked={mw.mode === 'balance'} class="mode" class:on={mw.mode === 'balance'} disabled={readOnly()} onclick={() => (mw.mode = 'balance')}>
        <SectionIcon name="routing" size={22} /><b>Load balance</b><span>Distribute new connections across healthy WANs by weight.</span></button>
    </div>
    <div class="grid2">
      <div class="field"><label for="iv">Check interval (seconds)</label><input id="iv" class="input" type="number" min="1" max="60" bind:value={mw.interval_sec} disabled={readOnly()} class:invalid={fieldErr(errs, 'multiwan.interval_sec')} /><span class="err">{fieldErr(errs, 'multiwan.interval_sec')}</span></div>
      <div class="field"><label for="fc">Mark down after failed checks</label><input id="fc" class="input" type="number" min="1" max="20" bind:value={mw.fail_count} disabled={readOnly()} class:invalid={fieldErr(errs, 'multiwan.fail_count')} /><span class="err">{fieldErr(errs, 'multiwan.fail_count')}</span></div>
    </div>
  </div>

  <div class="card table-wrap sp">
    <table class="t tcards" use:labels>
      <thead><tr><th>WAN</th><th>Status</th><th>Latency</th><th>Loss</th><th>Traffic</th><th>{mw.mode === 'failover' ? 'Priority' : 'Weight'}</th><th>Monitor IPs</th>{#if !readOnly()}<th></th>{/if}</tr></thead>
      <tbody>
        {#each wans as w, i}
          {@const s = st(w.id)}
          {@const monErr = errs.find(e => e.path.startsWith(`wans[${i}].monitor`))?.message ?? ''}
          <tr class:off={!w.enabled}>
            <td><b>{w.name}</b><div class="muted sm">{typeLabel[w.type]} · {s?.ifname ?? w.device}</div></td>
            <td>{#if !w.enabled}<span class="badge">Disabled</span>{:else if s?.disconnected}<span class="badge">Disconnected</span>{:else if s?.state === 'up'}<span class="badge green">{s.active ? 'In use' : 'Backup'}</span><div class="muted sm">up {since(s.since)}</div>{:else if s?.state === 'down'}<span class="badge red">Down</span><div class="muted sm">{since(s.since)}</div>{:else if s?.state === 'connecting'}<span class="badge amber">Connecting</span>{:else}<span class="badge amber">{s?.state ?? 'Not applied'}</span>{/if}</td>
            <td class="mono">{s?.state === 'up' ? s.latency_ms.toFixed(1) + ' ms' : '—'}</td>
            <td class="mono">{s && !s.disconnected ? lossPct(s.loss_pct) : '—'}</td>
            <td class="sm">{#if s}↓ {bps(s.rx_bps)}<br />↑ {bps(s.tx_bps)}{/if}</td>
            <td>{#if mw.mode === 'failover'}<input class="input narrow" type="number" min="1" aria-label={`${w.name} priority`} bind:value={w.priority} disabled={readOnly()} class:invalid={fieldErr(errs, `wans[${i}].priority`)} /><span class="err">{fieldErr(errs, `wans[${i}].priority`)}</span>
              {:else}<input class="input narrow" type="number" min="1" max="100" aria-label={`${w.name} weight`} bind:value={w.weight} disabled={readOnly()} class:invalid={fieldErr(errs, `wans[${i}].weight`)} /><div class="muted sm">{w.enabled && total ? Math.round((Number(w.weight) / total) * 100) : 0}%</div><span class="err">{fieldErr(errs, `wans[${i}].weight`)}</span>{/if}</td>
            <td><input class="input mono mon-in" aria-label={`${w.name} monitor IPs`} bind:value={mon[i]} disabled={readOnly()} class:invalid={monErr} /><span class="err">{monErr}</span></td>
            {#if !readOnly()}
              <td class="actions line">{#if s && w.enabled && s.state !== 'disabled'}
                {#if s.disconnected}<button class="btn sm" disabled={busy === w.id} onclick={() => lineAction(w.id, 'connect')}>Connect</button>
                {:else}
                  {#if s.type !== 'static'}<button class="btn sm" disabled={busy === w.id} onclick={() => lineAction(w.id, 'reconnect')}>Reconnect</button>{/if}
                  <button class="btn sm danger-text" disabled={busy === w.id} onclick={() => lineAction(w.id, 'disconnect')}>Disconnect</button>
                {/if}
              {/if}</td>
            {/if}
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <p class="muted note"><Icon name="info" size={15} /> Monitor IPs are pinged per WAN to check link health (DNS servers are configured under System › General). Priority 1 is primary.</p>
  {#if !readOnly()}<div class="form-actions"><button class="btn primary" onclick={save}>Save</button></div>{/if}
  {#if qWans.length}
    <div class="card sp">
      <div class="card-head q-head">
        <h3>Line quality</h3>
        <div class="q-ctl">
          {#if qWans.length > 1}<div class="seg sm" role="group" aria-label="WAN">{#each qWans as w (w.id)}<button type="button" class:on={qWan === w.id} onclick={() => (qPick = w.id)}>{w.name}</button>{/each}</div>{/if}
          <div class="seg sm" role="group" aria-label="Period">{#each [['24h', '24 hours'], ['7d', '7 days']] as [r, l]}<button type="button" class:on={qRange === r} onclick={() => (qRange = r as typeof qRange)}>{l}</button>{/each}</div>
        </div>
      </div>
      <div class="card-pad q-body">
        {#if quality}
          {@const s = quality.summary}
          {@const measured = s.probes > 0 && s.loss_pct < 100}
          <div class="q-sum">
            <div><span>Latency</span><b>{measured ? ms(s.latency_ms) : '—'}</b></div>
            <div><span>Jitter</span><b>{measured ? ms(s.jitter_ms) : '—'}</b></div>
            <div><span>Packet loss</span><b>{s.probes ? lossPct(s.loss_pct) : '—'}</b></div>
            <div><span>Downtime</span><b>{!s.down_sec ? (s.probes ? 'None' : '—') : duration(s.down_sec)}</b></div>
          </div>
          <QualityChart points={quality.points} step={quality.step} />
          {#if quality.points.some(p => p.loss_pct > 0 || p.down_sec > 0)}
            <div class="q-key"><span><i class="loss"></i>Packet loss</span><span><i class="down"></i>Down</span></div>
          {/if}
        {:else if qErr}
          <p class="muted">Line quality could not be loaded.</p>
        {:else}
          <div class="q-wait"></div>
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .modes { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .mode { display: grid; grid-template-columns: auto 1fr; grid-template-rows: auto auto; gap: 2px 12px; text-align: left; padding: 16px; border-radius: 12px; border: 1px solid var(--border-2); background: var(--field); cursor: pointer; color: inherit; transition: border-color .12s, background .12s; }
  .mode:disabled { opacity: .65; cursor: default; }
  .mode :global(svg) { grid-row: span 2; color: var(--accent-text); margin-top: 2px; }
  .mode span { font-size: 13px; color: var(--muted); }
  .mode.on { border-color: var(--accent); background: var(--accent-soft); }
  .sp { margin-top: 18px; }
  .sm { font-size: 12px; }
  .narrow { width: 84px; }
  .mon-in { min-width: 150px; }
  .note { display: flex; gap: 8px; align-items: flex-start; font-size: 13px; margin-top: 14px; }
  .note :global(svg) { flex: none; margin-top: 2px; }
  .t .err { display: block; margin-top: 4px; }
  .line { white-space: nowrap; }
  .line .btn + .btn { margin-left: 6px; }
  .danger-text { color: var(--red-text); }
  .danger-text:hover:not(:disabled) { background: var(--red-soft); border-color: var(--red); }
  .q-head { flex-wrap: wrap; row-gap: 10px; }
  .q-ctl { margin-left: auto; display: flex; flex-wrap: wrap; gap: 8px; justify-content: flex-end; }
  .seg.sm { align-self: center; padding: 2px; }
  .seg.sm button { padding: 3px 10px; font-size: 12px; }
  .q-body { padding-top: 14px; }
  .q-sum { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 14px; }
  .q-sum div { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
  .q-sum span { font-size: 12px; color: var(--muted); }
  .q-sum b { font-size: 17px; font-weight: 600; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .q-key { display: flex; gap: 14px; justify-content: flex-end; font-size: 12px; color: var(--muted); margin-top: 4px; }
  .q-key span { display: inline-flex; align-items: center; gap: 6px; }
  .q-key i { width: 10px; height: 6px; border-radius: 1px; display: inline-block; }
  .q-key .loss { background: var(--amber); }
  .q-key .down { background: var(--red); }
  .q-wait { height: 226px; }
  @media (max-width: 700px) { .modes { grid-template-columns: 1fr; } }
  @media (max-width: 640px) { .mon-in { min-width: 0; } .q-sum { grid-template-columns: 1fr 1fr; } .q-ctl { margin-left: 0; justify-content: flex-start; } }
</style>
