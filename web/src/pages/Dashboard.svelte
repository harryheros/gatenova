<script lang="ts">
  import { headline, problems } from '../lib/health'
  import { app, refreshStatus, go } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import { bps, since, clock, compact, typeLabel, bytes, duration } from '../lib/format'
  import type { TrafficPoint, EventItem, Device } from '../lib/types'
  import { group, groupLabel } from '../lib/devices'
  import { PHONE } from '../lib/media'
  import Icon from '../components/Icon.svelte'
  import TrafficChart from '../components/TrafficChart.svelte'
  import Logo from '../components/Logo.svelte'
  import { encryptedLabel } from '../lib/dns'
  import NetGraph from '../components/NetGraph.svelte'
  import TopDevices from '../components/TopDevices.svelte'
  import Sparkline from '../components/Sparkline.svelte'

  let windowSel = $state<'1m' | '5m' | '1h' | '24h'>('5m')
  let points = $state<TrafficPoint[]>([])
  let events = $state<EventItem[]>([])
  let devices = $state<Device[]>([])
  let chartH = $state(248)
  const mq = window.matchMedia(PHONE)
  let phone = $state(mq.matches)
  $effect(() => {
    const f = () => (phone = mq.matches)
    mq.addEventListener('change', f)
    return () => mq.removeEventListener('change', f)
  })
  $effect(() => {
    const load = () => { if (!document.hidden) get<Device[]>('/v1/devices').then(d => (devices = d)).catch(() => {}) }
    // Device rates are measured every 10 s; asking every 5 s shows each
    // new measurement within a few seconds.
    get<Device[]>('/v1/devices').then(d => (devices = d)).catch(() => {})
    const t = setInterval(load, 5000); return () => clearInterval(t)
  })
  const groups = $derived.by(() => {
    const on = devices.filter(d => d.online)
    return ([['Computers', 'laptop'], ['Phones', 'phone'], ['Other', 'chip']] as const)
      .map(([g, icon]) => ({ g, icon, n: on.filter(d => group(d) === g).length }))
  })

  async function loadTraffic() {
    try { points = await get<TrafficPoint[]>('/v1/traffic?window=' + windowSel) } catch { /* ignore */ }
  }
  async function loadEvents() {
    try { events = await get<EventItem[]>('/v1/events?limit=6') } catch { /* ignore */ }
  }

  $effect(() => {
    windowSel
    loadTraffic()
    const fast = windowSel === '1m' || windowSel === '5m'
    const t = setInterval(() => { if (!document.hidden) loadTraffic() }, fast ? 2000 : 30000)
    return () => clearInterval(t)
  })
  $effect(() => {
    refreshStatus(); loadEvents()
    const t1 = setInterval(() => { if (!document.hidden) refreshStatus() }, 2000)
    const t2 = setInterval(() => { if (!document.hidden) loadEvents() }, 10000)
    return () => { clearInterval(t1); clearInterval(t2) }
  })

  const s = $derived(app.status)
  const online = $derived(s?.wans.filter(w => w.state === 'up') ?? [])
  const primary = $derived(s?.wans.find(w => w.active) ?? online[0])
  const enabledWans = $derived(s?.wans.filter(w => w.enabled) ?? [])
  // The router's own health summary: lines, DNS, services, memory, disk,
  // connections, temperature, and settings that did not load.
  const health = $derived(headline(s?.health))
  const issues = $derived(problems(s?.health))
  const now = $derived(points.length ? points[points.length - 1] : { rx: 0, tx: 0, t: 0 })
  function split(v: number): [string, string] {
    const t = bps(v)
    const i = t.lastIndexOf(' ')
    return [t.slice(0, i), t.slice(i + 1)]
  }
  const spark = $derived(points.slice(-60))
  const sparkPath = $derived.by(() => {
    if (spark.length < 2) return ''
    const max = Math.max(...spark.map(p => p.rx)) || 1
    return spark.map((p, i) => `${i ? 'L' : 'M'}${(i / (spark.length - 1)) * 280},${58 - (p.rx / max) * 50}`).join(' ')
  })
  // Mid-tone line colours that read on both light and dark backgrounds.
  const wanColors = ['#2f9e6a', '#3b7ddd', '#8b63e0', '#d48a1a', '#1597a8', '#cf4f8a', '#7a9a2e', '#dd6b2a']
  const lan = $derived(s?.lans[0])
  // Internet use of the whole network, summed over the devices.
  const use = $derived(devices.reduce((a, d) => ({
    today: { rx: a.today.rx + d.today.rx, tx: a.today.tx + d.today.tx },
    month: { rx: a.month.rx + d.month.rx, tx: a.month.tx + d.month.tx },
  }), { today: { rx: 0, tx: 0 }, month: { rx: 0, tx: 0 } }))
  const memPct = $derived(s ? (s.system.mem_used / s.system.mem_total) * 100 : 0)
  const ctPct = $derived(s ? (s.system.conntrack / Math.max(1, s.system.conntrack_max)) * 100 : 0)
</script>

<div class="page">
  <div class="page-head">
    <div>
      <h1>Dashboard</h1>
      <p>{s?.system.hostname ?? ''}</p>
    </div>
    {#if devices.length}
      <a class="usage" href="#/status/devices" title="Internet use of all devices; per device on the Devices page">
        <span class="u"><span class="k">Today</span><span class="vals"><span><i>↓</i>{bytes(use.today.rx)}</span><span><i>↑</i>{bytes(use.today.tx)}</span></span></span>
        <span class="sep"></span>
        <span class="u"><span class="k">Last 30 days</span><span class="vals"><span><i>↓</i>{bytes(use.month.rx)}</span><span><i>↑</i>{bytes(use.month.tx)}</span></span></span>
      </a>
    {/if}
  </div>

  {#if !s}
    <div class="card card-pad muted">Loading…</div>
  {:else}
    <!-- Phone: health and map -->
    <div class="m-top">
    <button class="card m-health" class:bad={health.level === 'critical'} class:warn={health.level === 'warning'} onclick={() => go(health.page)}>
      <span class="ring"><Icon name={health.level === 'healthy' ? 'check' : 'alert'} size={26} stroke={2.5} /></span>
      <span class="mh"><b>{health.title}</b><span>{health.sub}{#if issues.length === 1 && issues[0].id === 'services' && issues[0].detail}: {issues[0].detail}{/if}</span></span>
      <span class="go"><Icon name="chevron" size={20} stroke={2.2} /></span>
    </button>
    <div class="m-topo">
      <div class="tn"><span class="tg"><Icon name="globe" size={40} stroke={1.3} /></span><b>Internet</b></div>
      <div class="tl" class:live={online.length > 0}></div>
      <div class="tn"><span class="tbox"><span class="led"></span><Logo size={14} /></span><b>{s.system.hostname}</b><span class="mono">{lan?.address.split('/')[0]}</span></div>
      <div class="tl live junction"></div>
      <div class="tgrp">
        {#each groups as g}<a href="#/status/devices" class="tgi"><Icon name={g.icon} size={22} stroke={1.5} /><span><b>{g.n}</b> {groupLabel(g.g, g.n)}</span></a>{/each}
      </div>
    </div>
    </div>

    <!-- What needs attention (desktop; the phone shows the worst one above) -->
    {#if issues.length}
      <section class="card issues" aria-label="Needs attention">
        {#each issues as c (c.id)}
          <a class="issue" class:bad={c.level === 'critical'} href={'#' + (c.page ?? '/')}>
            <span class="ii"><Icon name="alert" size={17} stroke={2.2} /></span>
            <span class="it"><b>{c.title}</b>{#if c.detail}<span>{c.detail}</span>{/if}</span>
            <Icon name="chevron" size={15} />
          </a>
        {/each}
      </section>
    {/if}

    <!-- Summary strip -->
    <section class="card summary">
      <button class="seg-item" onclick={() => go('/routing/gateways')}>
        <div class="big-ic tile" class:blue={online.length > 0} class:red={online.length === 0}>
          <Icon name="globe" size={30} stroke={1.5} />
          <span class="mini">{#if online.length}<Icon name="check" size={12} stroke={3} />{:else}<Icon name="x" size={12} stroke={3} />{/if}</span>
        </div>
        <div>
          <div class="k">Internet</div>
          <div class="v" class:ok={online.length} class:bad={!online.length}>{online.length ? 'Connected' : 'Offline'}</div>
          <div class="sub mono">{primary ? `${primary.name}: ${primary.ipv4 || '—'}` : 'No WAN connected'}</div>
        </div>
      </button>
      <button class="seg-item" onclick={() => go('/interfaces/lan')}>
        <div class="big-ic tile teal"><Icon name="lan" size={28} stroke={1.6} /></div>
        <div>
          <div class="k">LAN</div>
          <div class="v mono-num">{lan?.address ?? '—'}</div>
          <div class="sub">DHCP: <span class={lan?.dhcp ? 'ok' : 'muted'}>{lan?.dhcp ? 'On' : 'Off'}</span></div>
        </div>
      </button>
      <button class="seg-item devices" onclick={() => go('/status/devices')}>
        <div class="big-ic tile indigo"><Icon name="devices" size={28} stroke={1.6} /></div>
        <div>
          <div class="k">Devices</div>
          <div class="v accent">{s.devices.online} Online</div>
          <div class="sub">{s.devices.total} known</div>
        </div>
        <svg class="spark" viewBox="0 0 280 60" preserveAspectRatio="none" aria-hidden="true">
          <defs><linearGradient id="sp" x1="0" y1="0" x2="0" y2="1"><stop offset="0" class="sp-s" stop-opacity=".22" /><stop offset="1" class="sp-s" stop-opacity="0" /></linearGradient></defs>
          {#if sparkPath}<path d={sparkPath + ' L280,60 L0,60 Z'} fill="url(#sp)" /><path d={sparkPath} fill="none" class="sp-l" stroke-width="1.75" />{/if}
        </svg>
      </button>
    </section>

    <div class="mid">
    <div class="row2">
      <!-- Traffic -->
      <section class="card traffic">
        <div class="card-head">
          <span class="hic"><Icon name="status" size={20} /></span>
          <h3>{phone ? 'Traffic' : 'Real-Time Traffic'}</h3>
          <div class="grow"></div>
          {#if phone}<span class="live"><span class="dot green"></span>Live</span>{/if}
          <div class="seg tseg" role="group" aria-label="Time window">
            {#each ['1m', '5m', '1h', '24h'] as wsel}
              <button class:on={windowSel === wsel} onclick={() => (windowSel = wsel as typeof windowSel)}>{wsel}</button>
            {/each}
          </div>
        </div>
        <div class="legend">
          <span><i class="rx"></i>Download <b>{bps(now.rx)}</b></span>
          <span><i class="tx"></i>Upload <b>{bps(now.tx)}</b></span>
        </div>
        <div class="bign">
          <div><span class="bi dn"><Icon name="down" size={22} stroke={2.4} /></span><span class="bv dn-val">{split(now.rx)[0]}</span><span class="bu">{split(now.rx)[1]}</span><div class="bl">Download</div></div>
          <div class="bsep"></div>
          <div><span class="bi up"><Icon name="up" size={22} stroke={2.4} /></span><span class="bv">{split(now.tx)[0]}</span><span class="bu">{split(now.tx)[1]}</span><div class="bl">Upload</div></div>
        </div>
        <div class="chart-wrap" bind:clientHeight={chartH}>
          {#if points.length > 1}
            <!-- On a desktop the chart fills the card, which is as tall as the
                 column beside it (several WANs make that taller). -->
            <div class="chart-fill"><TrafficChart {points} compact={phone} height={phone ? 120 : Math.min(600, Math.max(230, chartH - 18))} /></div>
          {:else}
            <div class="empty">Collecting data… {windowSel === '1h' || windowSel === '24h' ? 'Minute averages appear after the first minute.' : ''}</div>
          {/if}
        </div>
        {#if phone}
          <div class="mseg"><div class="seg" role="group" aria-label="Time window">
            {#each ['1m', '5m', '1h', '24h'] as wsel}
              <button class:on={windowSel === wsel} onclick={() => (windowSel = wsel as typeof windowSel)}>{wsel}</button>
            {/each}
          </div></div>
        {/if}
      </section>

      <!-- WAN status, and who is using the internet -->
      <div class="side">
      <section class="card wans">
        <div class="card-head">
          <span class="hic green"><Icon name="gauge" size={20} /></span>
          <h3>WAN Status</h3>
          <a class="link" href="#/interfaces/wan">Configure <Icon name="chevron" size={14} /></a>
        </div>
        <div class="wan-list">
          {#each s.wans as w, i}
            <div class="wan" style="--c:{wanColors[i % wanColors.length]}">
              <div class="wl">
                <div class="wn"><span class="wn-name">{w.name}</span>
                  {#if w.active}<span class="tag ok">{s.multiwan_mode === 'balance' ? 'Active' : 'Primary'}</span>{/if}
                </div>
                <div class="wt">{typeLabel[w.type]} · <span class="mono">{w.ifname}</span></div>
                {#if w.enabled && w.history?.length}<div class="spk"><Sparkline values={w.history} width={104} height={22} /></div>{/if}
              </div>
              <div class="wr">
                {#if w.state === 'up'}
                  <div class="mono ip">{w.ipv4 || '—'}</div>
                  <div class="rates"><Icon name="down" size={12} />{bps(w.rx_bps)} <Icon name="up" size={12} />{bps(w.tx_bps)}</div>
                  <div class="lat" title="Latency, jitter, and loss over the last {w.history?.length ?? 0} checks">{w.latency_ms.toFixed(1)} ms · jitter {w.jitter_ms.toFixed(1)} ms · loss {w.loss_pct.toFixed(0)}%</div>
                  <div class="lat">up {since(w.since)}</div>
                {:else if w.state === 'disabled'}
                  <span class="badge">Disabled</span>
                {:else if w.state === 'connecting'}
                  <span class="badge amber">Connecting</span>
                {:else}
                  <span class="badge red">Down</span>
                  <div class="lat">for {since(w.since)}</div>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      </section>
      <TopDevices {devices} />
      </div>
    </div>

    <!-- Status cards -->
    <div class="quad">
      <a class="card qc phone-only" href="#/routing/gateways">
        <div class="qh"><span class="qi tile teal"><Icon name="lan" size={20} /></span><h3>WAN</h3><Icon name="chevron" size={16} /></div>
        {#if online.length}
          <div class="qs ok"><Icon name="check" size={16} stroke={2.5} />{online.length === enabledWans.length ? 'Connected' : `${online.length}/${enabledWans.length} up`}</div>
          <div class="qd">{primary ? `${typeLabel[primary.type]}${primary.ipv4 ? ' · ' + primary.ipv4 : ''}` : ''}</div>
        {:else}
          <div class="qs bad"><Icon name="x" size={16} stroke={2.5} />Offline</div>
          <div class="qd">Check upstream link</div>
        {/if}
      </a>
      <a class="card qc" href="#/firewall/rules">
        <div class="qh"><span class="qi tile indigo"><Icon name="firewall" size={20} /></span><h3>Firewall</h3><Icon name="chevron" size={16} /></div>
        <div class="qs ok"><Icon name="check" size={16} stroke={2.5} />Active</div>
        <div class="qd">Rules: {s.firewall.rules} <span class="sep">|</span> Blocked: {compact(s.firewall.blocked)}</div>
      </a>
      <a class="card qc" href="#/services/qos">
        <div class="qh"><span class="qi tile purple"><Icon name="gauge" size={20} /></span><h3>QoS</h3><Icon name="chevron" size={16} /></div>
        {#if s.qos.enabled}
          <div class="qs ok"><Icon name="check" size={16} stroke={2.5} />Enabled</div>
          <div class="qd">CAKE · {s.qos.lines.join(', ')}</div>
        {:else}
          <div class="qs muted"><Icon name="x" size={16} stroke={2.5} />Disabled</div>
          <div class="qd">Turn on to keep latency low under load</div>
        {/if}
      </a>
      <a class="card qc" href="#/interfaces/lan">
        <div class="qh"><span class="qi tile sky"><Icon name="six" size={20} /></span><h3>IPv6</h3><Icon name="chevron" size={16} /></div>
        {#if s.ipv6.enabled}
          <div class="qs ok"><Icon name="check" size={16} stroke={2.5} />Enabled</div>
          <div class="qd mono">{s.ipv6.prefix[0] ?? 'Waiting for prefix'}</div>
        {:else}
          <div class="qs muted"><Icon name="x" size={16} stroke={2.5} />Disabled</div>
          <div class="qd">IPv4 only</div>
        {/if}
      </a>
      <a class="card qc desk-only" href="#/services/dns">
        <div class="qh"><span class="qi tile blue"><Icon name="dns" size={20} /></span><h3>DNS</h3><Icon name="chevron" size={16} /></div>
        {#if s.dns.encrypted}
          {@const st = s.dns.encrypted.state}
          {#if st === 'ok'}<div class="qs ok"><Icon name="lock" size={16} stroke={2.5} />Encrypted</div>
          {:else if st === 'fallback'}<div class="qs warn"><Icon name="alert" size={16} stroke={2.5} />Unencrypted fallback</div>
          {:else if st === 'down'}<div class="qs bad"><Icon name="x" size={16} stroke={2.5} />Not answering</div>
          {:else}<div class="qs muted"><Icon name="clock" size={16} stroke={2.5} />Starting</div>{/if}
          <div class="qd">{encryptedLabel(app.rs!.running.dns)}{s.dns.dnssec ? ' · DNSSEC' : ''}</div>
        {:else}
          <div class="qs muted"><Icon name="dns" size={16} stroke={2.2} />{s.dns.upstream === 'auto' ? 'From your ISP' : 'Custom servers'}</div>
          <div class="qd mono">{s.dns.servers.length ? s.dns.servers.slice(0, 2).join(' / ') : 'Waiting for ISP'}{s.dns.dnssec ? ' · DNSSEC' : ''}</div>
        {/if}
      </a>
    </div>

    </div>

    <div class="row3">
      <section class="card">
        <div class="card-head"><span class="hic"><Icon name="lan" size={20} /></span><h3>{phone ? 'System' : 'Network'}</h3>
          <span class="sysline">Up {duration(s.system.uptime_sec)}</span></div>
        <div class="topo"><NetGraph status={s} {devices} wgPeers={app.rs?.running.wireguard.enabled ? app.rs.running.wireguard.peers.length : 0} /></div>
        <div class="meters">
          <div><div class="mk">CPU</div><div class="bar"><i style="width:{Math.min(100, s.system.cpu_pct)}%"></i></div><div class="mv">{s.system.cpu_pct.toFixed(0)}% · {s.system.cpus} {s.system.cpus === 1 ? 'core' : 'cores'}</div></div>
          <div><div class="mk">Memory</div><div class="bar"><i style="width:{memPct}%"></i></div><div class="mv">{bytes(s.system.mem_used)} / {bytes(s.system.mem_total)}</div></div>
          <div><div class="mk">Connections</div><div class="bar"><i style="width:{Math.max(1, ctPct)}%"></i></div><div class="mv">{compact(s.system.conntrack)} active</div></div>
          <div><div class="mk">Temperature</div><div class="bar"><i style="width:{Math.min(100, s.system.temp_c)}%" class:hot={s.system.temp_c > 80}></i></div><div class="mv">{s.system.temp_c ? s.system.temp_c.toFixed(0) + ' °C' : '—'}</div></div>
        </div>
      </section>

      <section class="card">
        <div class="card-head"><span class="hic"><Icon name="clock" size={20} /></span><h3>Recent Events</h3><a class="link" href="#/status/events">View all <Icon name="chevron" size={14} /></a></div>
        <ul class="events">
          {#each events as e}
            <li><span class="dot" class:green={e.level === 'success'} class:blue={e.level === 'info'} class:amber={e.level === 'warn'} class:red={e.level === 'error'}></span><span class="et">{clock(e.time)}</span><span class="ex" title={e.text}>{e.text}</span></li>
          {:else}
            <li class="muted">No events yet.</li>
          {/each}
        </ul>
      </section>
    </div>
  {/if}
</div>

<style>
  .summary { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr) minmax(0, 1.35fr); margin-bottom: 18px; overflow: hidden; }
  .seg-item { display: flex; align-items: center; gap: 18px; padding: 22px 26px; background: none; border: 0; color: inherit; text-align: left; cursor: pointer; position: relative; min-width: 0; }
  .seg-item > div { min-width: 0; }
  .seg-item + .seg-item { border-left: 1px solid var(--border); }
  .seg-item:hover { background: var(--row-hover); }
  .seg-item > :global(svg:last-child) { color: var(--dim); margin-left: auto; }
  .big-ic { width: 58px; height: 58px; border-radius: 16px; display: grid; place-items: center; position: relative; flex: none; }
  .mini { position: absolute; right: -4px; bottom: -4px; width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; background: var(--green); color: #fff; border: 3px solid var(--card); }
  .big-ic.red .mini { background: var(--red); }
  .k { font-size: 17px; font-weight: 600; }
  .v { font-size: 19px; font-weight: 650; margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .v.accent { color: var(--accent-text); }
  .mono-num { font-variant-numeric: tabular-nums; font-size: 17px; }
  .sub { font-size: 13px; color: var(--muted); margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .devices { overflow: hidden; }
  .spark { position: absolute; right: 0; bottom: 0; width: 55%; height: 70%; pointer-events: none; }
  .sp-s { stop-color: var(--chart-rx); }
  .sp-l { stroke: var(--chart-rx); opacity: .7; }

  .row2 { display: grid; grid-template-columns: minmax(0, 1.9fr) minmax(360px, 1fr); gap: 18px; margin-bottom: 18px; }
  .hic { color: var(--accent-text); display: inline-flex; }
  .hic.green { color: var(--green-text); }
  .legend { display: flex; gap: 20px; justify-content: flex-end; padding: 10px 22px 0; font-size: 13px; color: var(--muted); flex-wrap: wrap; }
  .legend i { display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 7px; }
  .legend i.rx { background: var(--chart-rx); }
  .legend i.tx { background: var(--chart-tx); }
  .legend b { color: var(--text); font-weight: 600; margin-left: 4px; display: inline-block; min-width: 74px; text-align: right; }
  .traffic { display: flex; flex-direction: column; }
  .chart-wrap { position: relative; flex: 1; padding: 4px 18px 14px 10px; min-height: 248px; }
  .chart-fill { position: absolute; inset: 4px 18px 14px 10px; }
  .wan-list { padding: 12px 18px 18px; display: flex; flex-direction: column; }
  .wan { display: flex; justify-content: space-between; gap: 12px; padding: 12px 4px 12px 16px; border-left: 3px solid var(--c); margin: 4px 0; }
  .spk { margin-top: 8px; }
  .side { display: flex; flex-direction: column; gap: 18px; min-width: 0; }
  .side .wans { flex: none; }
  .side :global(.top5) { flex: 1; }
  .wan + .wan { border-top: 1px solid var(--border); }
  .wl { min-width: 0; }
  .wn { font-weight: 600; white-space: nowrap; display: flex; align-items: center; gap: 8px; min-width: 0; }
  .wn-name { overflow: hidden; text-overflow: ellipsis; }
  .tag { font-weight: 600; font-size: 11px; padding: 1px 7px; border-radius: 999px; background: var(--green-soft); color: var(--green-text); text-transform: uppercase; letter-spacing: .04em; }
  .wt { font-size: 12.5px; color: var(--muted); margin-top: 3px; white-space: nowrap; }
  .wt .mono { font-size: 12px; }
  .wr { text-align: right; display: flex; flex-direction: column; align-items: flex-end; gap: 2px; min-width: 0; }
  .ip { font-size: 13.5px; white-space: nowrap; }
  .rates { font-size: 12.5px; color: var(--muted); display: inline-flex; align-items: center; gap: 3px; white-space: nowrap; }
  .rates :global(svg:nth-of-type(2)) { margin-left: 8px; }
  .lat { font-size: 12px; color: var(--dim); }

  .quad { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 18px; margin-bottom: 18px; }
  .qc { padding: 18px 20px; color: inherit; display: flex; flex-direction: column; gap: 8px; transition: border-color .15s, transform .15s; }
  .qc:hover { color: inherit; --card-edge: var(--card-edge-hover); }
  .qh { display: flex; align-items: center; gap: 12px; }
  .qh h3 { margin: 0; font-size: 16px; font-weight: 600; flex: 1; }
  .qh > :global(svg) { color: var(--dim); }
  .qi { width: 38px; height: 38px; border-radius: 10px; }
  .qs { display: flex; align-items: center; gap: 8px; font-size: 16.5px; font-weight: 600; margin-top: 4px; }
  .qs.ok :global(svg) { background: var(--green); color: #fff; border-radius: 50%; padding: 2.5px; width: 17px; height: 17px; }
  .qs.muted :global(svg) { background: var(--card-2); color: var(--dim); border-radius: 50%; padding: 2.5px; width: 17px; height: 17px; }
  .qs.warn { color: var(--amber-text); }
  .qs.warn :global(svg) { background: var(--amber); color: #fff; border-radius: 50%; padding: 2.5px; width: 17px; height: 17px; }
  .qs.bad { color: var(--red-text); }
  .qs.bad :global(svg) { background: var(--red); color: #fff; border-radius: 50%; padding: 2.5px; width: 17px; height: 17px; }
  .qd { font-size: 13px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sep { color: var(--dim); margin: 0 6px; }

  .row3 { display: grid; grid-template-columns: minmax(0, 1.4fr) minmax(0, 1fr); gap: 18px; }
  .topo { padding: 0 4px; }
  .led { position: absolute; left: 12px; top: calc(50% - 3px); width: 6px; height: 6px; border-radius: 50%; background: var(--green); color: var(--green); box-shadow: var(--glow-led); }
  .meters { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 18px; padding: 16px 22px 22px; }
  .mk { font-size: 12px; color: var(--dim); text-transform: uppercase; letter-spacing: .06em; font-weight: 600; }
  .bar { height: 6px; border-radius: 6px; background: var(--track); margin: 8px 0 6px; overflow: hidden; }
  .bar i { display: block; height: 100%; border-radius: 6px; background: var(--accent); transition: width .6s; }
  .bar i.hot { background: var(--red); }
  .mv { font-size: 12.5px; color: var(--muted); }
  .sysline { margin-left: auto; font-size: 12.5px; color: var(--muted); display: none; }
  @media (max-width: 1000px) { .sysline { display: inline; } }
  .events { list-style: none; margin: 0; padding: 12px 22px 18px; display: flex; flex-direction: column; }
  .events li { display: flex; align-items: center; gap: 14px; padding: 9px 0; font-size: 13.5px; }
  .et { color: var(--muted); font-size: 12.5px; min-width: 92px; font-variant-numeric: tabular-nums; flex: none; }
  .ex { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .m-top, .m-health, .m-topo, .bign, .phone-only, .live { display: none; }
  .issues { display: flex; flex-direction: column; padding: 4px; margin-bottom: 16px; }
  .issue { display: flex; align-items: center; gap: 12px; padding: 10px 12px; border-radius: 10px; color: var(--text); }
  .issue + .issue { border-top: 1px solid var(--border); border-radius: 0; }
  .issue:hover { background: var(--card-2); color: var(--text); }
  .issue .ii { width: 30px; height: 30px; border-radius: 8px; display: grid; place-items: center; flex: none; background: var(--amber-soft); color: var(--amber-text); }
  .issue.bad .ii { background: var(--red-soft); color: var(--red-text); }
  .issue .it { display: flex; flex-direction: column; min-width: 0; flex: 1; }
  .issue .it b { font-weight: 600; font-size: 14px; }
  .issue .it span { color: var(--muted); font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .issue > :global(svg) { color: var(--dim); flex: none; }
  .mid { display: contents; }
  /* These follow the width of the content: with the top menu it is the
     sidebar's width (248px) wider, so the same steps come 248px later. */
  @media (max-width: 1280px) { :global(html:not([data-layout='top'])) .quad { grid-template-columns: repeat(2, minmax(0, 1fr)); } :global(html:not([data-layout='top'])) .meters { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px 18px; } }
  @media (max-width: 1060px) { .meters { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px 18px; } }
  @media (max-width: 1032px) { .quad { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 1100px) {
    :global(html:not([data-layout='top'])) .summary { grid-template-columns: minmax(0, 1fr); }
    :global(html:not([data-layout='top'])) .seg-item + .seg-item { border-left: 0; border-top: 1px solid var(--border); }
    :global(html:not([data-layout='top'])) .row2, :global(html:not([data-layout='top'])) .row3 { grid-template-columns: minmax(0, 1fr); }
  }
  @media (max-width: 1000px) {
    .summary { grid-template-columns: minmax(0, 1fr); }
    .seg-item + .seg-item { border-left: 0; border-top: 1px solid var(--border); }
    .row2, .row3 { grid-template-columns: minmax(0, 1fr); }
  }
  @media (max-width: 640px), (max-height: 520px) and (max-width: 1000px) {
    .m-top { display: block; }
    .issues { display: none; }
    .page-head { display: none; }
    .summary, .wans, .side, .topo, .desk-only, .legend, .tseg { display: none; }
    .phone-only { display: flex; }

    .m-health { display: flex; align-items: center; gap: 14px; width: 100%; padding: 14px 16px; margin-bottom: 14px; text-align: left; color: inherit; cursor: pointer;
      background: var(--card-fill) padding-box, var(--card-edge) border-box;
      border: 1px solid transparent; transition: border-color .15s, background .15s; }
    .m-health:hover { background: var(--card-fill) padding-box, var(--card-edge-hover) border-box; }
    .m-health.warn { background: var(--card-fill) padding-box, linear-gradient(180deg, color-mix(in srgb, var(--amber) 55%, transparent), color-mix(in srgb, var(--amber) 22%, transparent)) border-box; }
    .m-health.bad { background: var(--card-fill) padding-box, linear-gradient(180deg, color-mix(in srgb, var(--red) 60%, transparent), color-mix(in srgb, var(--red) 24%, transparent)) border-box; }
    .ring { width: 46px; height: 46px; border-radius: 50%; display: grid; place-items: center; color: var(--green-text); border: 2.5px solid var(--green); flex: none; box-shadow: var(--glow-ok); }
    .bad .ring { color: var(--red-text); border-color: var(--red); box-shadow: 0 0 12px -3px rgba(255, 69, 58, 0.45); }
    .warn .ring { color: var(--amber-text); border-color: var(--amber); box-shadow: 0 0 12px -3px rgba(255, 159, 10, 0.4); }
    .mh { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
    .mh b { font-size: 16.5px; font-weight: 650; letter-spacing: -0.01em; }
    .mh span { font-size: 13px; color: var(--muted); }
    .go { margin-left: auto; display: grid; place-items: center; color: var(--muted); flex: none; }
    .warn .go { color: var(--amber-text); }
    .bad .go { color: var(--red-text); }

    .m-topo { display: flex; align-items: center; gap: 0; padding: 6px 2px 16px; }
    .tn { display: flex; flex-direction: column; align-items: center; gap: 2px; font-size: 11.5px; color: var(--muted); text-align: center; flex: none; }
    .tn b { font-size: 12.5px; color: var(--text); font-weight: 600; margin-top: 4px; max-width: 104px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .tn .mono { font-size: 11px; }
    .tg { color: var(--accent-text); height: 44px; display: grid; place-items: center; }
    .tbox { width: 92px; height: 34px; margin: 5px 0; border-radius: 9px; background: var(--card-fill); box-shadow: var(--shadow); border: 1.5px solid var(--accent-line); display: grid; place-items: center; position: relative; }
    .tbox .led { left: 9px; }
    .tl { flex: 1; min-width: 10px; height: 2px; background: var(--track); margin-bottom: 30px; position: relative; }
    .tl.live { background: var(--accent-line); }
    .tl.junction::after { content: ''; position: absolute; right: -3px; top: -3px; width: 8px; height: 8px; border-radius: 50%; background: var(--accent); }
    .tgrp { display: flex; flex-direction: column; gap: 8px; padding-left: 10px; border-left: 2px solid var(--accent-line); border-radius: 8px 0 0 8px; flex: none; }
    .tgi { display: flex; align-items: center; gap: 8px; color: var(--muted); font-size: 12px; white-space: nowrap; }
    .tgi :global(svg) { color: var(--accent-text); }
    .tgi b { color: var(--text); font-weight: 600; }

    .row2, .quad, .row3 { gap: 12px; margin-bottom: 12px; }
    .card-head h3 { font-size: 15px; }
    .live { display: inline-flex; align-items: center; gap: 7px; font-size: 12.5px; color: var(--muted); }
    .live .dot { width: 7px; height: 7px; }
    .bign { display: grid; grid-template-columns: 1fr auto 1fr; align-items: center; padding: 12px 14px 4px; text-align: center; }
    .bign > div:not(.bsep) { display: flex; flex-wrap: wrap; justify-content: center; align-items: baseline; column-gap: 5px; }
    .bi { align-self: center; display: inline-flex; }
    .bi.dn { color: var(--chart-rx); }
    .bi.up { color: var(--chart-tx); }
    .bv { font-size: 30px; font-weight: 650; letter-spacing: -0.02em; line-height: 1.1; color: var(--text); }
    .bv.dn-val { color: var(--accent-text); }
    .bu { font-size: 14px; color: var(--muted); font-weight: 600; }
    .bl { flex-basis: 100%; font-size: 12.5px; color: var(--muted); }
    .bsep { width: 1px; height: 40px; background: var(--border-2); }
    .chart-wrap { padding: 4px 0 0; min-height: 0; }
    .chart-fill { position: static; }
    .mseg { display: flex; justify-content: center; padding: 8px 12px 14px; }
    .mseg .seg { background: transparent; border: 0; padding: 0; gap: 6px; }
    .mseg .seg button { padding: 5px 16px; border-radius: 999px; }
    .mseg .seg button.on { background: var(--accent-grad); box-shadow: var(--glow-accent); }

    .quad { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .qc { padding: 13px 13px 12px; gap: 4px; }
    .qh { gap: 9px; }
    .qh h3 { font-size: 14.5px; }
    .qi { width: 32px; height: 32px; border-radius: 9px; }
    .qi :global(svg) { width: 19px; height: 19px; }
    .qs { font-size: 15px; gap: 6px; margin-top: 2px; }
    .qs :global(svg) { width: 15px; height: 15px; }
    .qd { font-size: 12px; }
    .sep { margin: 0 4px; }

    .row3 { display: flex; flex-direction: column-reverse; }
    .meters { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px 16px; padding: 12px 14px 14px; }
    .events { padding: 6px 14px 10px; }
    .events li { gap: 10px; padding: 7px 0; font-size: 13px; }
    .et { min-width: 0; font-size: 12px; white-space: nowrap; }
  }
  @media (max-height: 520px) and (min-width: 641px) and (max-width: 1000px) {
    .m-top { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.25fr); gap: 12px; align-items: center; margin-bottom: 12px; }
    .m-top .m-health { margin-bottom: 0; height: 100%; }
    .m-topo { padding: 0 4px; }
    .mid { display: grid; grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr); gap: 12px; margin-bottom: 12px; align-items: stretch; }
    .mid .row2, .mid .quad { margin-bottom: 0; }
    .mid .row2 { display: flex; }
    .mid .row2 > .traffic { flex: 1; }
    .quad { align-content: stretch; }
    .row3 { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
  }
  .usage { margin-left: auto; display: flex; align-items: center; gap: 18px; padding: 10px 18px; border: 1px solid var(--border); border-radius: var(--radius); background: var(--card); box-shadow: var(--shadow); color: var(--text); }
  .usage:hover { border-color: var(--accent-line); color: var(--text); }
  .usage .u { display: flex; flex-direction: column; gap: 2px; }
  .usage .k { font-size: 11.5px; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; color: var(--dim); }
  .usage .vals { display: flex; gap: 14px; font-size: 15px; font-weight: 600; font-variant-numeric: tabular-nums; }
  .usage i { font-style: normal; margin-right: 4px; color: var(--chart-rx); }
  .usage .vals span + span i { color: var(--chart-tx); }
  .usage .sep { width: 1px; align-self: stretch; background: var(--border); }
  @media (max-width: 760px) { .usage { display: none; } }
</style>
