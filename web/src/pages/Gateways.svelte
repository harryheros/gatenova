<script lang="ts">
  import { labels } from '../lib/labels'
  import { untrack } from 'svelte'
  import { app, saveCandidate, clone, fieldErr, refreshStatus, readOnly } from '../lib/store.svelte'
  import { since, typeLabel, bps } from '../lib/format'
  import type { FieldError } from '../lib/types'
  import Icon from '../components/Icon.svelte'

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
</script>

<div class="page">
  <div class="page-head"><div><h1>Gateways</h1><p>Configure multi-WAN failover, load balancing, and link health monitoring.</p></div></div>

  <div class="card card-pad stack">
    <div class="modes" role="radiogroup" aria-label="Multi-WAN mode">
      <button type="button" role="radio" aria-checked={mw.mode === 'failover'} class="mode" class:on={mw.mode === 'failover'} disabled={readOnly()} onclick={() => (mw.mode = 'failover')}>
        <Icon name="arrows" size={22} /><b>Failover</b><span>Use the highest-priority healthy WAN. Switch only when it goes down.</span></button>
      <button type="button" role="radio" aria-checked={mw.mode === 'balance'} class="mode" class:on={mw.mode === 'balance'} disabled={readOnly()} onclick={() => (mw.mode = 'balance')}>
        <Icon name="routing" size={22} /><b>Load balance</b><span>Distribute new connections across healthy WANs by weight.</span></button>
    </div>
    <div class="grid2">
      <div class="field"><label for="iv">Check interval (seconds)</label><input id="iv" class="input" type="number" min="1" max="60" bind:value={mw.interval_sec} disabled={readOnly()} class:invalid={fieldErr(errs, 'multiwan.interval_sec')} /><span class="err">{fieldErr(errs, 'multiwan.interval_sec')}</span></div>
      <div class="field"><label for="fc">Mark down after failed checks</label><input id="fc" class="input" type="number" min="1" max="20" bind:value={mw.fail_count} disabled={readOnly()} class:invalid={fieldErr(errs, 'multiwan.fail_count')} /><span class="err">{fieldErr(errs, 'multiwan.fail_count')}</span></div>
    </div>
  </div>

  <div class="card table-wrap sp">
    <table class="t tcards" use:labels>
      <thead><tr><th>WAN</th><th>Status</th><th>Latency</th><th>Loss</th><th>Traffic</th><th>{mw.mode === 'failover' ? 'Priority' : 'Weight'}</th><th>Monitor IPs</th></tr></thead>
      <tbody>
        {#each wans as w, i}
          {@const s = st(w.id)}
          {@const monErr = errs.find(e => e.path.startsWith(`wans[${i}].monitor`))?.message ?? ''}
          <tr class:off={!w.enabled}>
            <td><b>{w.name}</b><div class="muted sm">{typeLabel[w.type]} · {s?.ifname ?? w.device}</div></td>
            <td>{#if !w.enabled}<span class="badge">Disabled</span>{:else if s?.state === 'up'}<span class="badge green">{s.active ? 'In use' : 'Backup'}</span><div class="muted sm">up {since(s.since)}</div>{:else if s?.state === 'down'}<span class="badge red">Down</span><div class="muted sm">{since(s.since)}</div>{:else}<span class="badge amber">{s?.state ?? 'Not applied'}</span>{/if}</td>
            <td class="mono">{s?.state === 'up' ? s.latency_ms.toFixed(1) + ' ms' : '—'}</td>
            <td class="mono">{s ? s.loss_pct.toFixed(0) + '%' : '—'}</td>
            <td class="sm">{#if s}↓ {bps(s.rx_bps)}<br />↑ {bps(s.tx_bps)}{/if}</td>
            <td>{#if mw.mode === 'failover'}<input class="input narrow" type="number" min="1" aria-label={`${w.name} priority`} bind:value={w.priority} disabled={readOnly()} class:invalid={fieldErr(errs, `wans[${i}].priority`)} /><span class="err">{fieldErr(errs, `wans[${i}].priority`)}</span>
              {:else}<input class="input narrow" type="number" min="1" max="100" aria-label={`${w.name} weight`} bind:value={w.weight} disabled={readOnly()} class:invalid={fieldErr(errs, `wans[${i}].weight`)} /><div class="muted sm">{w.enabled && total ? Math.round((Number(w.weight) / total) * 100) : 0}%</div><span class="err">{fieldErr(errs, `wans[${i}].weight`)}</span>{/if}</td>
            <td><input class="input mono mon-in" aria-label={`${w.name} monitor IPs`} bind:value={mon[i]} disabled={readOnly()} class:invalid={monErr} /><span class="err">{monErr}</span></td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
  <p class="muted note"><Icon name="info" size={15} /> Monitor IPs are pinged per WAN to check link health (DNS servers are configured under System › General). Priority 1 is primary.</p>
  {#if !readOnly()}<div class="form-actions"><button class="btn primary" onclick={save}>Save</button></div>{/if}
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
  @media (max-width: 700px) { .modes { grid-template-columns: 1fr; } }
  @media (max-width: 640px) { .mon-in { min-width: 0; } }
</style>
