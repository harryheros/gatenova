<script lang="ts">
  import PageMark from '../components/PageMark.svelte'
  import { labels } from '../lib/labels'
  import { get, post } from '../lib/api'
  import { clock } from '../lib/format'
  import { app, toast, ask, readOnly, saveCandidate, uid } from '../lib/store.svelte'
  import type { LogEntry } from '../lib/types'
  import { countryName } from '../lib/countries'
  import Icon from '../components/Icon.svelte'
  import Toggle from '../components/Toggle.svelte'

  let rows = $state<LogEntry[]>([])
  let loading = $state(true)
  let live = $state(true)
  let clearing = $state(false)
  let q = $state('')
  let proto = $state<'all' | 'TCP' | 'UDP' | 'ICMP'>('all')
  let actFilter = $state<'all' | 'block' | 'pass'>('all')
  const logDefaultsOn = $derived(app.rs?.candidate.firewall.log_default_drop ?? true)
  // Countries are this viewer's choice, kept in this browser.
  const CC_KEY = 'gatenova.logCountries'
  let showCC = $state((() => { try { return localStorage.getItem(CC_KEY) === 'on' } catch { return false } })())
  function setCC(v: boolean) {
    showCC = v
    try { localStorage.setItem(CC_KEY, v ? 'on' : 'off') } catch { /* this session only */ }
    load(true)
  }
  const ccOf = (code?: string) => (showCC && code ? code : '')

  async function load(silent = false) {
    if (!silent) loading = true
    try { rows = await get<LogEntry[]>(showCC ? '/v1/firewall/log?countries=1' : '/v1/firewall/log') }
    catch (e) { if (!silent) toast('err', (e as Error).message) }
    finally { loading = false }
  }
  $effect(() => {
    load()
    const t = setInterval(() => { if (live && !document.hidden) load(true) }, 3000)
    return () => clearInterval(t)
  })

  const builtinNames: Record<string, string> = {
    'default-drop': 'Default deny',
    'wan-spoofed': 'WAN guard: spoofed source',
    'wan-reserved': 'WAN guard: reserved range',
    'wan-ip-options': 'WAN guard: IP options',
    'wan-private': 'WAN guard: private network',
    'guest-isolated': 'Guest network isolation',
    'mgmt-blocked': 'Management port protected',
    'quarantined': 'Quarantined device',
    'threat-feed': 'Threat IP feed',
    'country': 'Country blocking',
  }
  const rulesByID = $derived(new Map((app.rs?.running.firewall.rules ?? []).map(r => [r.id, r])))
  const ruleName = (id: string) => {
    const r = rulesByID.get(id)
    if (r) return r.description || 'Untitled rule'
    return builtinNames[id] ?? id
  }
  const entryAction = (r: LogEntry): 'pass' | 'block' | 'reject' => {
    if (r.action === 'pass' || r.action === 'block' || r.action === 'reject') return r.action
    const cfg = rulesByID.get(r.rule)
    if (cfg) return cfg.action
    return 'block'
  }
  const actionMeta = {
    block: { label: 'Blocked', cls: 'red' },
    reject: { label: 'Rejected', cls: 'amber' },
    pass: { label: 'Allowed', cls: 'green' },
  } as const
  function ifaceName(dev: string): string {
    if (!dev) return ''
    const st = app.status
    const w = st?.wans.find(x => x.ifname === dev)
    if (w) return `${w.name} (${dev})`
    const l = st?.lans.find(x => x.ifname === dev)
    if (l) return `${l.name} (${dev})`
    if (dev === 'wg0') return 'WireGuard (wg0)'
    return dev
  }

  async function toggleLogDefaults(v: boolean) {
    const errs = await saveCandidate(c => { c.firewall.log_default_drop = v },
      v ? 'Default drop logging enabled. Apply changes to activate.' : 'Default drop logging disabled. Apply changes to activate.')
    if (errs.length) toast('err', errs[0].message)
  }

  const shown = $derived.by(() => {
    const t = q.trim().toLowerCase()
    return rows.filter(r => {
      const rp = r.proto.toUpperCase()
      if (proto !== 'all' && !(proto === 'ICMP' ? rp.startsWith('ICMP') : rp === proto)) return false
      const act = entryAction(r)
      if (actFilter === 'block' && act === 'pass') return false
      if (actFilter === 'pass' && act !== 'pass') return false
      if (!t) return true
      const cc = [ccOf(r.src_cc), ccOf(r.dst_cc)].filter(Boolean)
      return [r.src, r.dst, r.sport, r.dport, r.in, r.out, ifaceName(r.in), ifaceName(r.out), r.proto, r.rule, ruleName(r.rule), actionMeta[act].label, ...cc, ...cc.map(countryName)]
        .some(v => v?.toLowerCase().includes(t))
    })
  })

  const topSrc = $derived.by(() => {
    const m = new Map<string, number>()
    for (const r of rows) if (r.src) m.set(r.src, (m.get(r.src) ?? 0) + 1)
    let best = '', n = 0
    for (const [k, v] of m) if (v > n) { best = k; n = v }
    return { ip: best, n, cc: ccOf(rows.find(r => r.src === best)?.src_cc) }
  })
  const topPort = $derived.by(() => {
    const m = new Map<string, number>()
    for (const r of rows) if (r.dport) m.set(r.dport, (m.get(r.dport) ?? 0) + 1)
    let best = '', n = 0
    for (const [k, v] of m) if (v > n) { best = k; n = v }
    return { port: best, n }
  })
  const protoCounts = $derived.by(() => {
    let tcp = 0, udp = 0, other = 0
    for (const r of rows) {
      const p = r.proto.toUpperCase()
      if (p === 'TCP') tcp++
      else if (p === 'UDP') udp++
      else other++
    }
    return { tcp, udp, other }
  })

  function matchIface(inDev: string): { id: string; label: string } {
    const st = app.status
    const c = app.rs!.candidate
    const wan = st?.wans.find(w => w.ifname === inDev)
    if (wan) return { id: wan.id, label: wan.name }
    const lan = st?.lans.find(l => l.ifname === inDev)
    if (lan) return { id: lan.id, label: lan.name }
    const firstWan = c.wans.find(w => w.enabled) ?? c.wans[0]
    return firstWan ? { id: firstWan.id, label: firstWan.name } : { id: c.lans[0]?.id ?? 'lan', label: c.lans[0]?.name ?? 'LAN' }
  }

  async function blockIP(r: LogEntry) {
    if (!r.src || readOnly()) return
    const ifc = matchIface(r.in)
    const family: 'ipv4' | 'ipv6' = r.src.includes(':') ? 'ipv6' : 'ipv4'
    const ok = await ask(
      'Block source IP',
      `Add a rule on ${ifc.label} that blocks ${r.src}? It takes effect when you apply changes, and open connections from that address are closed then.`,
      'Block',
      true,
    )
    if (!ok) return
    const errs = await saveCandidate(c => {
      c.firewall.rules.unshift({
        id: uid('r'),
        interface: ifc.id,
        enabled: true,
        action: 'block',
        family,
        protocol: 'any',
        source: r.src,
        destination: 'any',
        dest_port: '',
        log: true,
        description: `Blocked ${r.src} from firewall log`,
      })
    }, `Block rule for ${r.src} added. Apply changes to use it.`)
    if (errs.length) { toast('err', errs[0].message); return }
  }

  async function clearLog() {
    const ok = await ask(
      'Clear firewall log view',
      'Hide existing entries from this operational log view? Kernel logs remain preserved in the system journal, and clearing this view is recorded in the audit log.',
      'Clear view',
      false,
    )
    if (!ok) return
    clearing = true
    try {
      await post('/v1/firewall/log/clear')
      await load()
      toast('ok', 'Firewall log view cleared.')
    } catch (e: any) {
      toast('err', e?.message ?? 'Could not clear firewall log view.')
    } finally {
      clearing = false
    }
  }
</script>

<div class="page">
  <div class="page-head">
    <div><h1><PageMark />Firewall Log</h1><p>Real-time matches from built-in blocks and logged rules, newest first.</p></div>
    <div class="actions">
      <button type="button" class="btn" class:live-on={live} onclick={() => (live = !live)}>
        <span class="dot" class:green={live}></span>{live ? 'Live' : 'Paused'}
      </button>
      <button type="button" class="btn" disabled={loading} onclick={() => load()}><Icon name="refresh" size={15} />Refresh</button>
      {#if !readOnly()}
        <button type="button" class="btn ghost" disabled={clearing || !rows.length} onclick={clearLog}><Icon name="trash" size={15} />{clearing ? 'Clearing…' : 'Clear view'}</button>
      {/if}
    </div>
  </div>

  <section class="card kpi-strip" aria-label="Firewall log summary">
    <div class="kpi">
      <span class="kk">Entries</span>
      <span class="kv">{shown.length}</span>
      {#if shown.length !== rows.length}<span class="ks">Filtered from {rows.length}</span>{/if}
    </div>
    <div class="kpi">
      <span class="kk">Top source</span>
      <span class="kv mono">{topSrc.ip || '—'}</span>
      {#if topSrc.n}<span class="ks">{topSrc.n} {topSrc.n === 1 ? 'entry' : 'entries'}{topSrc.cc ? ` · ${countryName(topSrc.cc)}` : ''}</span>{/if}
    </div>
    <div class="kpi">
      <span class="kk">Top destination port</span>
      <span class="kv mono">{topPort.port || '—'}</span>
      {#if topPort.n}<span class="ks">{topPort.n} {topPort.n === 1 ? 'entry' : 'entries'}</span>{/if}
    </div>
    <div class="kpi">
      <span class="kk">Protocols</span>
      <span class="kv">{protoCounts.tcp} TCP · {protoCounts.udp} UDP</span>
      {#if protoCounts.other}<span class="ks">{protoCounts.other} ICMP or other</span>{/if}
    </div>
  </section>

  <div class="toolbar">
    <div class="search">
      <Icon name="search" size={16} />
      <input class="input" type="search" placeholder="Filter by IP, port, rule, or interface…" bind:value={q} aria-label="Filter firewall log" />
    </div>
    <div class="seg" role="group" aria-label="Filter by action">
      {#each [['all', 'All'], ['block', 'Blocked'], ['pass', 'Allowed']] as [id, label]}
        <button type="button" class:on={actFilter === id} onclick={() => (actFilter = id as typeof actFilter)}>{label}</button>
      {/each}
    </div>
    <div class="seg" role="group" aria-label="Filter by protocol">
      {#each [['all', 'All'], ['TCP', 'TCP'], ['UDP', 'UDP'], ['ICMP', 'ICMP']] as [id, label]}
        <button type="button" class:on={proto === id} onclick={() => (proto = id as typeof proto)}>{label}</button>
      {/each}
    </div>
    <div class="log-toggle">
      <Toggle checked={showCC} label="Countries" onchange={setCC} />
      {#if !readOnly()}<Toggle checked={logDefaultsOn} label="Log default blocks" onchange={toggleLogDefaults} />{/if}
    </div>
  </div>
  {#if showCC}
    <p class="muted small ccnote">A country is where an address block is registered. Lists by IPNova, made alongside GateNova, free for personal use; business use needs a license: <a href="https://novaod.com/licensing" target="_blank" rel="noopener noreferrer">novaod.com/licensing</a>.</p>
  {/if}

  <div class="card table-wrap">
    <table class="t tcards" use:labels>
      <thead><tr><th>Time</th><th>Action</th><th>Rule</th><th>Interface</th><th>Source</th><th>Destination</th><th>Protocol</th>{#if !readOnly()}<th></th>{/if}</tr></thead>
      <tbody>
        {#each shown as r}
          {@const act = actionMeta[entryAction(r)]}
          <tr>
            <td class="muted nowrap">{clock(r.time)}</td>
            <td><span class="badge {act.cls}">{act.label}</span></td>
            <td><b>{ruleName(r.rule)}</b></td>
            <td class="mono">{ifaceName(r.in)}{r.out ? ' → ' + ifaceName(r.out) : ''}</td>
            <td class="mono nowrap">{r.src}{r.sport ? ':' + r.sport : ''}{#if ccOf(r.src_cc)}<span class="cc" title={countryName(r.src_cc!)}>{r.src_cc}</span>{/if}</td>
            <td class="mono nowrap">{r.dst}{r.dport ? ':' + r.dport : ''}{#if ccOf(r.dst_cc)}<span class="cc" title={countryName(r.dst_cc!)}>{r.dst_cc}</span>{/if}</td>
            <td><span class="badge">{r.proto}</span></td>
            {#if !readOnly()}
              <td class="actions">
                {#if r.src}
                  <button type="button" class="btn ghost sm block-btn" title={`Block ${r.src}`} onclick={() => blockIP(r)}>Block IP</button>
                {/if}
              </td>
            {/if}
          </tr>
        {:else}
          <tr><td colspan={readOnly() ? 7 : 8} class="empty">{loading ? 'Loading…' : rows.length ? 'No entries match the current filter.' : logDefaultsOn ? 'No firewall log entries yet. Blocked probes and logged rule matches appear here in real time.' : 'No firewall log entries. Turn on "Log default blocks" above or enable logging on a firewall rule.'}</td></tr>
        {/each}
      </tbody>
    </table>
  </div>
</div>

<style>
  .actions { flex-wrap: wrap; }
  .live-on { border-color: var(--green); }
  .toolbar { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 14px; }
  .search { position: relative; flex: 1 1 240px; max-width: 380px; }
  .search :global(svg) { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--dim); pointer-events: none; }
  .search .input { padding-left: 34px; }
  .log-toggle { margin-left: auto; display: flex; gap: 18px; flex-wrap: wrap; }
  .ccnote { margin: -6px 0 14px; }
  .ccnote a { color: var(--accent-text); }
  .cc {
    display: inline-block; margin-left: 7px; padding: 0 5px; border-radius: 4px; vertical-align: 1px;
    font: 600 10.5px/16px var(--font); letter-spacing: 0.02em; color: var(--muted); background: var(--field); border: 1px solid var(--border);
  }
  .block-btn { color: var(--red-text); }
  .block-btn:hover:not(:disabled) { background: var(--red-soft); color: var(--red-text); }
  @media (max-width: 640px) { .search { max-width: none; flex-basis: 100%; } .log-toggle { margin-left: 0; } }
</style>
