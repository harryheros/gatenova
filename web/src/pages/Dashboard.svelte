<script lang="ts">
  import SectionIcon from '../components/SectionIcon.svelte'
  import NetworkPulse from '../components/NetworkPulse.svelte'
  import { tick } from 'svelte'
  import { headline, problems } from '../lib/health'
  import { app, refreshStatus, go } from '../lib/store.svelte'
  import { poll } from '../lib/api'
  import { lossPct, bps, since, clock, compact, typeLabel, bytes, ibytes, duration, durationShort } from '../lib/format'
  import type { TrafficPoint, EventItem, Device } from '../lib/types'
  import { PHONE, PHONE_UPRIGHT } from '../lib/media'
  import Icon from '../components/Icon.svelte'
  import TrafficChart from '../components/TrafficChart.svelte'
  import TopDevices from '../components/TopDevices.svelte'
  import Sparkline from '../components/Sparkline.svelte'
  import HourBars from '../components/HourBars.svelte'
  import CommandTopo from '../components/CommandTopo.svelte'
  import RingGauge from '../components/RingGauge.svelte'
  import { encryptedLabel } from '../lib/dns'

  let windowSel = $state<'1m' | '5m' | '1h' | '24h'>('5m')
  let points = $state<TrafficPoint[]>([])
  let events = $state<EventItem[]>([])
  let devices = $state<Device[]>([])
  let mapOpen = $state(false)
  let trend = $state<TrafficPoint[]>([])
  let trendFailed = $state(false)
  let details = $state<HTMLElement>()
  async function showHistory() {
    expanded = true
    await tick()
    details?.focus({ preventScroll: true })
    details?.scrollIntoView({ block: 'center' })
  }
  let expanded = $state(false)
  let probesW = $state(260)
  let eventsLoaded = $state(false)
  let eventsFailed = $state(false)
  let devicesLoaded = $state(false)
  let devicesFailed = $state(false)
  let trafficFailed = $state(false)
  let chartH = $state(220)
  const mq = window.matchMedia(PHONE)
  let phone = $state(mq.matches)
  // Upright, the banner's five states share one row: short words only.
  const mqUp = window.matchMedia(PHONE_UPRIGHT)
  let upright = $state(mqUp.matches)
  $effect(() => {
    const f = () => { phone = mq.matches; upright = mqUp.matches }
    mq.addEventListener('change', f)
    mqUp.addEventListener('change', f)
    return () => { mq.removeEventListener('change', f); mqUp.removeEventListener('change', f) }
  })
  $effect(() => {
    const load = async () => {
      if (document.hidden) return
      try { devices = await poll<Device[]>('/v1/devices') ?? []; devicesLoaded = true; devicesFailed = false }
      catch { devicesFailed = true }
    }
    load()
    const t = setInterval(load, 5000); return () => clearInterval(t)
  })

  // Each range has a single in-flight request. Late replies from a closed
  // view must never replace samples in a newly selected window.
  function pollTraffic(range: string, detailed: boolean, ms: number) {
    let stopped = false, pending = false
    async function refresh() {
      if (pending || document.hidden) return
      pending = true
      try {
        const data = await poll<TrafficPoint[]>('/v1/traffic?window=' + range)
        if (stopped) return
        if (detailed) { points = data ?? []; trafficFailed = false }
        if (range === '5m') { trend = data ?? []; trendFailed = false }
      } catch {
        if (stopped) return
        if (detailed) trafficFailed = true
        if (range === '5m') trendFailed = true
      } finally { pending = false }
    }
    refresh()
    const timer = setInterval(refresh, ms)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      stopped = true
      clearInterval(timer)
      document.removeEventListener('visibilitychange', refresh)
    }
  }
  $effect(() => {
    if (!expanded || windowSel !== '5m') return pollTraffic('5m', false, 10000)
  })
  async function loadEvents() {
    try { events = await poll<EventItem[]>('/v1/events?limit=6') ?? []; eventsLoaded = true; eventsFailed = false } catch { eventsFailed = true }
  }

  $effect(() => {
    if (!expanded) return
    const range = windowSel
    points = []
    trafficFailed = false
    return pollTraffic(range, true, range === '1m' || range === '5m' ? 2000 : 30000)
  })
  $effect(() => {
    refreshStatus(); loadEvents()
    const t1 = setInterval(() => { if (!document.hidden) refreshStatus() }, 2000)
    const t2 = setInterval(() => { if (!document.hidden) loadEvents() }, 10000)
    return () => { clearInterval(t1); clearInterval(t2) }
  })

  const s = $derived(app.status)
  const cfg = $derived(app.rs?.running ?? null)
  const online = $derived(s?.wans.filter(w => w.state === 'up') ?? [])
  const primary = $derived(online.find(w => w.active) ?? online[0])
  const health = $derived(app.statusFailed
    ? { level: 'warning', title: 'Status unavailable', sub: 'Showing the last known state. Retrying…', page: '/status/events' }
    : headline(s?.health))
  const issues = $derived(problems(s?.health))
  const now = $derived(online.reduce((a, w) => ({ rx: a.rx + w.rx_bps, tx: a.tx + w.tx_bps }), { rx: 0, tx: 0 }))
  const wanColors = ['#22d3ee', '#38bdf8', '#a855f7', '#22d37a', '#f59e0b', '#fb7185']
  const use = $derived(devices.reduce((a, d) => ({
    today: { rx: a.today.rx + d.today.rx, tx: a.today.tx + d.today.tx },
  }), { today: { rx: 0, tx: 0 } }))

  const memPct = $derived(s && s.system.mem_total > 0 ? (s.system.mem_used / s.system.mem_total) * 100 : 0)
  const ctPct = $derived(s ? (s.system.conntrack / Math.max(1, s.system.conntrack_max)) * 100 : 0)
  const wgActive = $derived(Boolean(cfg?.wireguard.enabled))
  const wgPeers = $derived(cfg?.wireguard.peers.filter(p => p.enabled).length ?? 0)
  const dnsEncOk = $derived(s?.dns.encrypted?.state === 'ok')
  const threatsOn = $derived(Boolean(cfg?.firewall.threat_feeds?.enabled))
  const dnsFilterOn = $derived(Boolean(cfg?.dns.filter?.enabled))

  const dnsLabel = $derived(({ ok: 'Encrypted', fallback: 'Fallback', down: 'Unavailable', starting: 'Starting' })[s?.dns.encrypted?.state ?? 'starting'])
  const encLabel = $derived(!s?.dns.encrypted ? 'Encrypted DNS off'
    : ({ ok: 'Encrypted DNS on', fallback: 'Encrypted DNS: fallback in use', down: 'Encrypted DNS not answering', starting: 'Encrypted DNS starting' })[s.dns.encrypted.state])
  // An update has its own tile; here only when one is waiting.
  const updateLabel = $derived(s?.update_installed ? `Reboot for v${s.update_installed}` : s?.update_available ? `Update to v${s.update_available} available` : '')
  const countries = $derived(cfg?.firewall.countries)
  const countriesOn = $derived(Boolean(countries?.enabled && countries.codes.length))
  const many = (n: number, one: string, more: string) => `${n.toLocaleString()} ${n === 1 ? one : more}`
  const dnssecOn = $derived(!!s?.dns.dnssec)
  const dnssecPendingRec = $derived(!dnssecOn && Boolean(cfg?.dns.dnssec && !cfg?.dns.recursive?.enabled))
  // What each protection holds, where the status says so.
  const checks = $derived([
    { ok: dnsEncOk, text: encLabel, path: '/services/dns', value: '' },
    { ok: dnssecOn, text: dnssecOn ? 'DNSSEC on' : 'DNSSEC off', path: '/services/dns', value: dnssecPendingRec ? 'needs recursion' : '' },
    { ok: threatsOn, text: threatsOn ? 'Threat feeds on' : 'Threat feeds off', path: '/firewall/threats', value: threatsOn && s?.firewall.threat_ranges ? many(s.firewall.threat_ranges, 'range', 'ranges') : '' },
    ...(countriesOn ? [{ ok: true, text: 'Country blocking on', path: '/firewall/countries', value: countries!.mode === 'allow' ? many(countries!.codes.length, 'country allowed', 'countries allowed') : many(countries!.codes.length, 'country', 'countries') }] : []),
    { ok: dnsFilterOn, text: dnsFilterOn ? 'DNS filtering on' : 'DNS filtering off', path: '/services/dns', value: dnsFilterOn && s?.dns.filter?.rules ? many(s.dns.filter.rules, 'domain', 'domains') : '' },
    ...(updateLabel ? [{ ok: false, text: updateLabel, path: '/system/update', value: '' }] : []),
  ])

  function splitRate(v: number): [string, string] {
    const t = bps(v)
    const i = t.lastIndexOf(' ')
    return [t.slice(0, i), t.slice(i + 1)]
  }
</script>

<div class="page">
  {#if !s}
    <div class="card card-pad muted">{app.statusFailed ? 'Status unavailable. Retrying…' : 'Loading…'}</div>
  {:else}
    <!-- Global Health Command Banner -->
    <section class="card hero-banner" class:warn={health.level === 'warning'} class:bad={health.level === 'critical'}>
      <button class="hb-main" onclick={() => go(health.page || '/status/events')}>
        <span class="hb-shield">
          <Icon name={health.level === 'healthy' ? 'firewall' : 'alert'} size={33} stroke={1.45} />
        </span>
        <span class="hb-txt">
          <b>{health.title}</b>
          <span>{health.sub}{!app.statusFailed && issues.length === 1 && issues[0].detail ? ' · ' + issues[0].detail : ''}</span>
        </span>
      </button>

      <div class="hb-chips">
        <a class="chip" href="#/firewall/rules">
          <SectionIcon name="firewall" size={17} />
          <div><span>Firewall</span><b>{s.firewall.rules} {s.firewall.rules === 1 ? 'rule' : 'rules'}</b></div>
        </a>
        <a class="chip" href="#/services/dns">
          <SectionIcon name="dns" size={17} />
          <div><span>DNS</span><b class={dnsEncOk ? 'ok' : 'muted'}>{s.dns.encrypted ? (upright && s.dns.encrypted.state === 'down' ? 'Down' : dnsLabel) : 'Standard'}</b></div>
        </a>
        <a class="chip" href="#/vpn/wireguard">
          <SectionIcon name="key" size={17} />
          <div><span>VPN</span><b class={wgActive ? 'ok' : 'muted'}>{wgActive ? `${wgPeers} ${wgPeers === 1 ? 'peer' : 'peers'}` : 'Off'}</b></div>
        </a>
        <a class="chip" href="#/status/log" title={`${s.firewall.blocked_today.toLocaleString()} ${s.firewall.blocked_today === 1 ? 'packet' : 'packets'} blocked today`}>
          <SectionIcon name="blocked" size={17} />
          <div><span>Blocked<i class="today">&nbsp;today</i></span><b>{compact(s.firewall.blocked_today)}</b></div>
        </a>
        <div class="chip uptime">
          <SectionIcon name="clock" size={17} />
          <div><span>Uptime</span><b>{(upright ? durationShort : duration)(s.system.uptime_sec)}</b></div>
        </div>
      </div>
    </section>

    {#if issues.length}
      <section class="card issues" aria-label="Needs attention">
        {#each issues as c (c.id)}
          <a class="issue" class:bad={c.level === 'critical'} href={'#' + (c.page ?? '/')}>
            <span class="ii"><Icon name="alert" size={16} stroke={2.2} /></span>
            <span class="it"><b>{c.title}</b>{#if c.detail}<span>{c.detail}</span>{/if}</span>
            <Icon name="chevron" size={15} />
          </a>
        {/each}
      </section>
    {/if}

    {#snippet overview()}
      <section class="card cmd-card">
        {#if !phone}<div class="card-head cmd-head">
          <span class="hic"><SectionIcon name="lan" /></span>
          <div class="cmd-title">
            <h3>Network Command Center</h3>
            {#if devices.length && !devicesFailed}
              <a class="subhead" href="#/status/devices">Today <b>↓ {bytes(use.today.rx)}</b> · <b>↑ {bytes(use.today.tx)}</b></a>
            {/if}
          </div>
          <div class="rates-now" aria-label="Current WAN rates">
            {#each [['Download', now.rx, 'rx'], ['Upload', now.tx, 'tx']] as [label, value, dir]}
              {@const rate = splitRate(Number(value))}
              <div class={String(dir)}>
                <span>{label}</span>
                <b>{app.statusFailed ? '—' : rate[0]} <small>{app.statusFailed ? '' : rate[1]}</small></b>
              </div>
            {/each}
          </div>
        </div>
        {/if}
        <div class="cmd-body">
          <div class="topo-pane">
            <CommandTopo status={s} config={cfg} {devices} rxBps={now.rx} txBps={now.tx} compact={phone} />
          </div>
          <div class="kpi-rail">
            <a class="rail-item" href="#/status/devices">
              <span class="rk">Online Devices</span>
              <span class="rv">{s.devices.online} <small>/ {s.devices.total}</small></span>
            </a>
            <a class="rail-item" href="#/routing/gateways">
              <span class="rk">WAN Links Up</span>
              <span class="rv">{online.length} <small>/ {s.wans.filter(w => w.enabled).length}</small></span>
            </a>
            <a class="rail-item" href="#/firewall/forward">
              <span class="rk">Port Forwards</span>
              <span class="rv">{s.firewall.port_forwards}</span>
            </a>
            <a class="rail-item" href="#/diagnostics">
              <span class="rk">Connections</span>
              <span class="rv accent">{compact(s.system.conntrack)}</span>
            </a>
          </div>
        </div>
      </section>
    {/snippet}
    {#if phone}
      <section class="card phone-map">
        <div class="card-head">
          <span class="hic"><SectionIcon name="lan" /></span>
          <h3>Network Command Center</h3>
          <button class="link" aria-expanded={mapOpen} onclick={() => mapOpen = !mapOpen}>{mapOpen ? 'Collapse' : 'Full map'} <Icon name="chevron" size={13}/></button>
        </div>
        {#if !mapOpen}
          <NetworkPulse live={!app.statusFailed && online.some(w => w.active)} links={online.length} devices={s.devices.online}
            name={s.system.hostname || 'GateNova'} open={() => mapOpen = true} />
        {/if}
      </section>
      {#if mapOpen}{@render overview()}{/if}
    {/if}
    <div class="cmd-grid">
      {#if !phone}{@render overview()}{/if}
      <div class="right-col">
        <section class="card wans">
        <div class="card-head">
          <span class="hic"><SectionIcon name="gauge" /></span>
          <h3>WAN Status</h3>
          <a class="link" href="#/routing/gateways">Quality <Icon name="chevron" size={13} /></a>
        </div>
        <div class="wan-list">
          {#each s.wans as w, i}
            <div class="wan" style="--c:{wanColors[i % wanColors.length]}">
              <div class="wl">
                <div class="wn">
                  <span class="wn-name">{w.name}</span>
                  {#if w.active}
                    <span class="tag ok">{s.multiwan_mode === 'balance' ? 'Active' : 'Primary'}</span>
                  {:else if w.enabled}
                    <span class="tag">Backup</span>
                  {/if}
                </div>
                <div class="wt">{typeLabel[w.type]} · <span class="mono">{w.ifname}</span></div>
                {#if w.enabled && w.history?.length && s.wans.length > 1}<div class="spk"><Sparkline values={w.history} width={96} height={20} /></div>{/if}
              </div>
              <div class="wr">
                {#if w.state === 'up'}
                  <div class="mono ip">{w.ipv4 || '—'}</div>
                  <div class="rates"><Icon name="down" size={12} />{bps(w.rx_bps)} <Icon name="up" size={12} />{bps(w.tx_bps)}</div>
                  <div class="lat">{w.latency_ms.toFixed(1)} ms · loss {lossPct(w.loss_pct)}</div>
                  <div class="lat">up {since(w.since)}</div>
                {:else if w.state === 'disabled'}
                  <span class="badge">Disabled</span>
                {:else if w.state === 'connecting'}
                  <span class="badge amber">Connecting</span>
                {:else}
                  <span class="badge red">{w.disconnected ? 'Disconnected' : 'Down'}</span>
                  <div class="lat">for {since(w.since)}</div>
                {/if}
              </div>
            </div>
          {/each}
          {#if s.wans.length === 1 && primary}
            <div class="single" style="--c:var(--chart-rx)">
              <span>Latency · recent checks</span><b>Jitter {primary.jitter_ms.toFixed(1)} ms</b>
              {#if primary.history?.length}
                <div bind:clientWidth={probesW}><Sparkline values={primary.history} width={Math.max(120, probesW)} height={42}/></div>
              {:else}<div>Waiting for checks…</div>{/if}
            </div>
          {/if}
        </div>
      </section>
        <section class="card trend">
          <div class="card-head">
            <span class="hic"><SectionIcon name="status" /></span><h3>Traffic · 5 min</h3>
            <button class="link" onclick={showHistory}>Details <Icon name="chevron" size={13}/></button>
          </div>
          <div class="trend-values">{#if app.statusFailed}Current rates unavailable{:else}<span>↓ {bps(now.rx)}</span><span>↑ {bps(now.tx)}</span>{/if}</div>
          <div class="trend-chart">
            {#if trendFailed}<span>History unavailable. Retrying…</span>
            {:else if trend.length < 2}<span>Collecting traffic samples…</span>
            {:else}
              {#if trend.every(p => !p.rx && !p.tx)}<small>No traffic in this period</small>{/if}
              <TrafficChart points={trend} compact height={64}/>
            {/if}
          </div>
        </section>
        <section class="card events-card">
          <div class="card-head">
            <span class="hic"><SectionIcon name="clock" /></span>
            <h3>Recent Events</h3>
            <a class="link" href="#/status/events">View all <Icon name="chevron" size={13} /></a>
          </div>
          {#if eventsFailed}<p class="notice">Events unavailable. Retrying…</p>{/if}
          <ul class="events">
            {#each events.slice(0, s.wans.length > 2 ? 3 : 5) as e}
              <li>
                <span class="dot" class:green={e.level === 'success'} class:blue={e.level === 'info'} class:amber={e.level === 'warn'} class:red={e.level === 'error'}></span>
                <span class="ex" title={e.text}>{e.text}</span>
                <span class="et">{clock(e.time)}</span>
              </li>
            {:else}
              {#if !eventsLoaded && !eventsFailed}<li class="quiet">Loading events…</li>{:else if !eventsFailed}<li class="quiet"><SectionIcon name="clock" size={17}/><span>No recent events<br/>Uptime · {duration(s.system.uptime_sec)}</span></li>{/if}
            {/each}
          </ul>
        </section>
      </div>

    </div>
    <div class="ops-grid">
      <div class="top-dev-wrap">
        {#if devicesFailed}<div class="card card-pad">Device data unavailable. Retrying…</div>{:else if !devicesLoaded}<div class="card card-pad">Loading devices…</div>{:else}<TopDevices {devices} />{/if}
      </div>
      <section class="card posture-card">
          <div class="card-head">
            <span class="hic"><SectionIcon name="firewall" /></span>
            <h3>Protection Settings</h3>
            <a class="link" href="#/firewall/exposure">Audit <Icon name="chevron" size={13} /></a>
          </div>
          <div class="posture-body">
            {#if s.firewall.blocked_hours?.length}<HourBars values={s.firewall.blocked_hours} />{/if}
            <ul class="p-checks">
              {#each checks as ch}
                <li>
                  <a href={'#' + ch.path}>
                    <span class="chk" class:ok={ch.ok} class:tip={!ch.ok}><Icon name={ch.ok ? 'check' : 'chevron'} size={12} stroke={2.8} /></span>
                    <span class="pt">{ch.text}</span>
                    {#if ch.value}<span class="pv">{ch.value}</span>{/if}
                  </a>
                </li>
              {/each}
            </ul>
          </div>
        </section>
      <section class="card services-card">
        <div class="card-head">
          <span class="hic"><SectionIcon name="services" /></span>
          <h3>Core Services</h3>
        </div>
        <div class="svc-tiles">
          <a class="svc" href="#/firewall/rules">
            <span class="sic"><SectionIcon name="firewall" size={19} /></span>
            <b>Firewall</b>
            <small>{s.firewall.rules} {s.firewall.rules === 1 ? 'rule' : 'rules'}</small>
          </a>
          <a class="svc" href="#/services/dns">
            <span class="sic"><SectionIcon name="dns" size={19} /></span>
            <b>DNS</b>
            <small class={dnsEncOk ? 'ok' : 'muted'}>{dnsEncOk ? encryptedLabel(app.rs!.running.dns) : s.dns.encrypted ? dnsLabel : s.dns.upstream === 'auto' ? 'From your ISP' : 'Custom servers'}</small>
          </a>
          <a class="svc" href="#/services/qos">
            <span class="sic"><SectionIcon name="gauge" size={19} /></span>
            <b>Shaper</b>
            <small class={s.qos.enabled ? 'ok' : 'muted'}>{s.qos.enabled ? 'CAKE on' : 'Off'}</small>
          </a>
          <a class="svc" href="#/interfaces/lan">
            <span class="sic"><SectionIcon name="ipv6" size={19} /></span>
            <b>IPv6</b>
            <small class={s.ipv6.enabled ? 'ok' : 'muted'}>{s.ipv6.enabled ? 'On' : 'IPv4 only'}</small>
          </a>
          <a class="svc" href="#/services/dhcp">
            <span class="sic"><SectionIcon name="lan" size={19} /></span>
            <b>DHCP</b>
            <small class={s.lans.some(l => l.dhcp || l.dhcp_relay) ? 'ok' : 'muted'}>{s.lans.some(l => l.dhcp) ? 'On' : s.lans.some(l => l.dhcp_relay) ? 'Relay' : 'Off'}</small>
          </a>
          <a class="svc" href="#/system/update">
            <span class="sic"><SectionIcon name="update" size={19} /></span>
            <b>Updates</b>
            <small class={s.update_installed || s.update_available ? 'warn' : 'muted'}>{s.update_installed ? `Reboot for v${s.update_installed}` : s.update_available ? `v${s.update_available}` : 'Check now'}</small>
          </a>
        </div>
      </section>
    </div>
    <div class="bottom-grid" class:open={expanded}>
      <section class="card gauges-card">
        <div class="card-head">
          <span class="hic"><SectionIcon name="diagnostics" /></span>
          <h3>System Health</h3>
          <span class="sys-meta">{s.system.cpus} {s.system.cpus === 1 ? 'core' : 'cores'} · v{s.system.version}</span>
        </div>
        <div class="gauges-row">
          <RingGauge pct={s.system.cpu_pct} value={`${s.system.cpu_pct.toFixed(0)}%`} label="CPU" tone={s.system.cpu_pct >= 85 ? 'red' : s.system.cpu_pct >= 65 ? 'amber' : 'cyan'} />
          <RingGauge pct={memPct} value={`${memPct.toFixed(0)}%`} sub={ibytes(s.system.mem_used)} label="Memory" tone={memPct >= 88 ? 'red' : memPct >= 72 ? 'amber' : 'cyan'} />
          <RingGauge pct={Math.max(2, ctPct)} value={compact(s.system.conntrack)} label="Connections" tone={ctPct >= 80 ? 'amber' : 'violet'} />
          <RingGauge pct={s.system.temp_c ? Math.min(100, s.system.temp_c) : 0} value={s.system.temp_c ? `${s.system.temp_c.toFixed(0)}°C` : '—'} label="Temp" tone={s.system.temp_c >= 80 ? 'red' : s.system.temp_c >= 65 ? 'amber' : 'green'} />
        </div>
      </section>
      <section class="card traffic" bind:this={details} tabindex="-1" aria-label="Traffic history">
        <div class="card-head">
          <span class="hic"><SectionIcon name="status" /></span>
          <h3>{phone ? 'Traffic' : 'Real-Time Traffic'}</h3>
          <div class="grow"></div>
          <button class="btn sm" aria-expanded={expanded} onclick={() => expanded = !expanded}>{expanded ? 'Hide history' : 'View history'}</button>
        </div>
        {#if expanded}
        <div class="history-row">
          <div class="seg tseg" role="group" aria-label="Time window">
            {#each ['1m', '5m', '1h', '24h'] as wsel}
              <button class:on={windowSel === wsel} onclick={() => (windowSel = wsel as typeof windowSel)}>{wsel}</button>
            {/each}
          </div>
        </div>
        {/if}
        <div class="legend">
          <span><i class="rx"></i>Download <b>{app.statusFailed ? '—' : bps(now.rx)}</b></span>
          <span><i class="tx"></i>Upload <b>{app.statusFailed ? '—' : bps(now.tx)}</b></span>
        </div>
        <div class="bign">
          <div><span class="bi dn"><Icon name="down" size={20} stroke={2.4} /></span><span class="bv dn-val">{app.statusFailed ? '—' : splitRate(now.rx)[0]}</span><span class="bu">{app.statusFailed ? '' : splitRate(now.rx)[1]}</span><div class="bl">Download</div></div>
          <div class="bsep"></div>
          <div><span class="bi up"><Icon name="up" size={20} stroke={2.4} /></span><span class="bv">{app.statusFailed ? '—' : splitRate(now.tx)[0]}</span><span class="bu">{app.statusFailed ? '' : splitRate(now.tx)[1]}</span><div class="bl">Upload</div></div>
        </div>
        {#if expanded}
        <div class="chart-wrap" bind:clientHeight={chartH}>
          {#if trafficFailed}<div class="empty">History unavailable. Retrying…</div>{:else if points.length > 1}
            <div class="chart-fill"><TrafficChart {points} compact={phone} height={phone ? 120 : Math.min(320, Math.max(200, chartH - 12))} /></div>
          {:else}
            <div class="empty">Collecting traffic samples…</div>
          {/if}
        </div>
        {/if}
        {#if primary}
          <a class="quality-link" href="#/routing/gateways">Quality · {primary.name} <Icon name="chevron" size={12} /></a>
          <div class="net-metrics">
            <div><span>Latency</span><b>{primary.latency_ms.toFixed(1)} ms</b></div>
            <div><span>Jitter</span><b>{primary.jitter_ms.toFixed(1)} ms</b></div>
            <div><span>Packet Loss</span><b>{lossPct(primary.loss_pct)}</b></div>
          </div>
        {/if}
      </section>
    </div>
  {/if}
</div>

<style>
  /* Top Command Health Banner */
  /* Offset the two tint axes so quantized stops do not line up in vertical bands. */
  .hero-banner {
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 20px 22px; margin-bottom: 18px; flex-wrap: wrap;
    background: linear-gradient(99deg, rgba(34, 211, 122, 0.10) 0%, transparent 45%), var(--card-fill) padding-box, var(--card-edge) border-box;
  }
  :global(:root[data-theme='dark']) .hero-banner:not(.warn):not(.bad) {
    background: linear-gradient(99deg, rgba(16, 185, 129, 0.30) 0%, rgba(16, 185, 129, 0.06) 38%, transparent 60%), var(--card-fill) padding-box,
      linear-gradient(78deg, rgba(110, 231, 183, 0.6), rgba(125, 180, 255, 0.2) 40%, rgba(125, 180, 255, 0.16)) border-box;
    box-shadow: var(--shadow), 0 0 44px -22px rgba(52, 211, 153, 0.85);
  }
  .hero-banner.warn { background: linear-gradient(99deg, rgba(245, 158, 11, 0.14) 0%, transparent 48%), var(--card-fill) padding-box, var(--card-edge) border-box; }
  .hero-banner.bad { background: linear-gradient(99deg, rgba(244, 63, 94, 0.16) 0%, transparent 48%), var(--card-fill) padding-box, var(--card-edge) border-box; }
  .hb-main { display: flex; align-items: center; gap: 14px; background: none; border: 0; padding: 0; text-align: left; cursor: pointer; color: inherit; min-width: 0; }
  .hb-shield {
    width: 52px; height: 52px; border-radius: 15px; display: grid; place-items: center; flex: none;
    background: linear-gradient(180deg, rgba(22, 163, 74, 0.12), rgba(22, 163, 74, 0.06));
    color: var(--green);
    border: 1.5px solid color-mix(in srgb, var(--green) 48%, transparent);
    /* A hairline of bright green outside the edge, and a trace of shadow. */
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.7), 0 0 0 0.5px rgba(34, 224, 112, 0.45), 0 1px 3px rgba(22, 101, 52, 0.13);
  }
  :global(:root[data-theme='dark']) .hero-banner:not(.warn):not(.bad) .hb-shield {
    background: linear-gradient(180deg, rgba(16, 185, 129, 0.28) 0%, rgba(6, 78, 59, 0.48) 100%);
    color: #86efac;
    border-color: rgba(74, 222, 128, 0.72);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.22), 0 0 0 0.5px rgba(134, 255, 178, 0.8), 0 1px 3px rgba(0, 20, 15, 0.28);
  }
  :global(:root[data-theme='dark']) .hero-banner:not(.warn):not(.bad) .hb-shield :global(svg) {
    filter: drop-shadow(0 0 6px rgba(74, 222, 128, 0.45));
  }
  /* Dark wells for a wide banner. Upright, the tiles take Core Services' blue,
     thin enough for the banner's light to run on through them. */
  @media (min-width: 641px) { :global(:root[data-theme='dark']) .chip { background: rgba(17, 39, 80, 0.72); border-color: rgba(125, 185, 255, 0.22); } }
  .warn .hb-shield { background: var(--amber-soft); color: var(--amber-text); border: 1.5px solid color-mix(in srgb, var(--amber) 62%, transparent); box-shadow: none; }
  .bad .hb-shield { background: var(--red-soft); color: var(--red-text); border: 1.5px solid color-mix(in srgb, var(--red) 62%, transparent); box-shadow: none; }
  .hb-txt { display: flex; flex-direction: column; min-width: 0; }
  .hb-txt b { font-size: 20px; font-weight: 700; letter-spacing: -0.015em; }
  .hb-txt span { font-size: 13.5px; color: var(--muted); }

  .hb-chips { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .chip {
    display: inline-flex; align-items: center; gap: 10px; padding: 10px 15px; border-radius: 12px;
    background: var(--card-2); border: 1px solid var(--border); color: var(--text);
    transition: border-color .14s;
  }
  a.chip:hover { border-color: var(--accent-line); color: var(--text); }
  .chip :global(svg) { color: var(--accent-text); flex: none; width: 17px; height: 17px; }
  .chip div { display: flex; flex-direction: column; line-height: 1.15; }
  .chip span { font-size: 11px; color: var(--dim); text-transform: uppercase; letter-spacing: .05em; font-weight: 600; }
  .chip b { font-size: 14px; font-weight: 650; }
  .chip i { font-style: normal; }
  .chip.uptime { background: var(--field); }
  @media (min-width: 1001px) {
    :global(html:not([data-layout='top'])) .chip.uptime { display: none; }
  }

  /* Issues list */
  .issues { display: flex; flex-direction: column; padding: 4px; margin-bottom: 16px; }
  .issue { display: flex; align-items: center; gap: 12px; padding: 10px 12px; border-radius: 10px; color: var(--text); }
  .issue + .issue { border-top: 1px solid var(--border); border-radius: 0; }
  .issue:hover { background: var(--card-2); color: var(--text); }
  .issue .ii { width: 28px; height: 28px; border-radius: 8px; display: grid; place-items: center; flex: none; background: var(--amber-soft); color: var(--amber-text); }
  .issue.bad .ii { background: var(--red-soft); color: var(--red-text); }
  .issue .it { display: flex; flex-direction: column; min-width: 0; flex: 1; }
  .issue .it b { font-weight: 600; font-size: 13.5px; }
  .issue .it span { color: var(--muted); font-size: 12.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .issue > :global(svg) { color: var(--dim); flex: none; }

  /* Row 1: Command Center + Right Column */
  .cmd-grid { display: grid; grid-template-columns: minmax(0, 7fr) minmax(360px, 5fr); gap: 18px; margin-bottom: 18px; }
  .cmd-card { display: flex; flex-direction: column; box-shadow: var(--shadow), var(--hero-glow); container-type: inline-size; }
  :global(:root[data-theme='dark']) .cmd-card {
    background:
      radial-gradient(70% 45% at 50% 0%, rgba(56, 189, 248, 0.26), transparent 70%) padding-box,
      linear-gradient(180deg, rgba(34, 70, 135, 0.88), rgba(16, 36, 75, 0.92)) padding-box,
      linear-gradient(180deg, rgba(125, 238, 252, 0.55), rgba(125, 180, 255, 0.18) 45%, rgba(125, 180, 255, 0.12)) border-box;
  }
  .cmd-head { align-items: flex-start; padding-bottom: 10px; }
  .rates-now {display:flex; margin-left:auto; gap:clamp(12px,3cqw,28px);font-variant-numeric:tabular-nums}
  .rates-now span {display:block; color:var(--muted); font-weight:650; letter-spacing:.09em; font-size:10px; text-transform:uppercase}
  .rates-now b {display:block;font-size:clamp(17px,3.3cqw,24px);line-height:1.22;white-space:nowrap;letter-spacing:-.025em}
  .rates-now small {font-size:12px;font-weight:600}
  .rates-now .rx {color:var(--accent-text)}
  .rates-now .tx {color:var(--violet-text)}
  .cmd-head {flex-wrap:wrap}
  .phone-map h3 {font-size:clamp(12px,3.75vw,15px);min-width:0}
  .phone-map button.link {white-space:nowrap}
  .cmd-title { min-width: 0; }
  .cmd-title h3 {
    font-size: 21px; font-weight: 750; letter-spacing: -0.025em; line-height: 30px;
    background: var(--title-grad); -webkit-background-clip: text; background-clip: text; color: transparent;
  }
  .subhead { display: inline-block; margin: 0; font-size: 12.5px; color: var(--dim); }
  .subhead b { color: var(--text); font-weight: 600; }
  .subhead:hover { color: var(--muted); }
  .cmd-body { display: grid; grid-template-columns: minmax(0, 1fr) 156px; gap: 14px; padding: 4px 18px 18px; flex: 1; align-items: stretch; }
  .topo-pane { min-width: 0; display: flex; flex-direction: column; }
  .topo-pane > :global(*) { flex: 1; }
  .kpi-rail { display: flex; flex-direction: column; gap: 8px; justify-content: space-between; }
  .rail-item {
    flex: 1; display: flex; flex-direction: column; justify-content: center; padding: 10px 12px; border-radius: 12px;
    background: var(--card-2); border: 1px solid var(--border); color: var(--text); transition: border-color .14s;
  }
  .rail-item:hover { border-color: var(--accent-line); color: var(--text); }
  .rk { font-size: 11px; color: var(--dim); font-weight: 600; text-transform: uppercase; letter-spacing: .04em; }
  .rv { font-size: 20px; font-weight: 700; letter-spacing: -0.02em; margin-top: 2px; }
  .rv small { font-size: 12.5px; color: var(--muted); font-weight: 500; }
  .rv.accent { color: var(--accent-text); }
  :global(:root[data-theme='dark']) .rail-item {
    background: linear-gradient(140deg, rgba(43, 106, 168, 0.45), rgba(16, 48, 95, 0.66));
    border-color: rgba(125, 190, 255, 0.24);
  }
  :global(:root[data-theme='dark']) .rv.accent { text-shadow: 0 0 18px rgba(34, 211, 238, 0.65); }

  .right-col { display: flex; flex-direction: column; gap: 18px; min-width: 0; }
  .posture-body { display: flex; flex-direction: column; gap: 16px; padding: 16px 20px 18px; }
  .p-checks { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 9px; min-width: 0; }
  .p-checks a { display: flex; align-items: center; gap: 9px; font-size: 13px; color: var(--muted); }
  .pt { flex: 1; min-width: 0; }
  .pv { color: var(--dim); font-size: 12px; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .p-checks a:hover { color: var(--text); }
  .chk {
    width: 19px; height: 19px; border-radius: 50%; display: grid; place-items: center; flex: none;
    background: var(--amber-soft); color: var(--amber-text);
  }
  .chk.ok { background: var(--green-soft); color: var(--green-text); }
  .chk.tip { background: var(--accent-soft); color: var(--accent-text); }
  .events-card { flex: 1; display: flex; flex-direction: column; }
  .events { list-style: none; margin: 0; padding: 10px 20px 16px; display: flex; flex-direction: column; gap: 2px; }
  .events li { display: flex; align-items: center; gap: 10px; padding: 7px 0; font-size: 13px; border-bottom: 1px solid var(--row-line); }
  .events li:last-child { border-bottom: 0; }
  .ex { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .et { color: var(--dim); font-size: 11.5px; font-variant-numeric: tabular-nums; flex: none; }

  /* Row 2: Operations Grid */
  .ops-grid { display: grid; grid-template-columns: repeat(3,minmax(0,1fr)); gap: 18px; margin-bottom: 18px; }
  .ops-grid > *, .cmd-grid > *, .bottom-grid > * { min-width: 0; }
  .hic { color: var(--accent-text); display: inline-flex; }

  .traffic { display: flex; flex-direction: column; }
  .legend { display: flex; gap: 18px; justify-content: flex-end; padding: 8px 20px 0; font-size: 12.5px; color: var(--muted); flex-wrap: wrap; }
  .legend i { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }
  .legend i.rx { background: var(--chart-rx); }
  .legend i.tx { background: var(--chart-tx); }
  :global(:root[data-theme='dark']) .legend i.rx { box-shadow: 0 0 8px var(--chart-rx); }
  :global(:root[data-theme='dark']) .legend i.tx { box-shadow: 0 0 8px var(--chart-tx); }
  .legend b { color: var(--text); font-weight: 600; margin-left: 4px; }
  .chart-wrap { position: relative; flex: 1; padding: 4px 16px 8px 8px; min-height: 210px; }
  .chart-fill { position: absolute; inset: 4px 16px 8px 8px; }
  .net-metrics {
    display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px;
    padding: 10px 20px 14px; border-top: 1px solid var(--row-line);
  }
  .net-metrics div { display: flex; flex-direction: column; }
  .net-metrics span { font-size: 11px; color: var(--dim); text-transform: uppercase; letter-spacing: .04em; }
  .net-metrics b { font-size: 14px; font-weight: 650; margin-top: 1px; }

  .wan-list { padding: 10px 16px 14px; display: flex; flex-direction: column; }
  .wan { display: flex; justify-content: space-between; gap: 8px; padding: 10px 4px 10px 12px; border-left: 3px solid var(--c); margin: 3px 0; }
  .wan + .wan { border-top: 1px solid var(--row-line); }
  .wl { min-width: 0; flex: 1 1 auto; }
  .wr { min-width: 0; flex: 0 0 auto; text-align: right; display: flex; flex-direction: column; align-items: flex-end; gap: 2px; }
  .wn { font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .wn-name { white-space: nowrap; }
  .tag { font-weight: 600; font-size: 10px; padding: 1px 6px; border-radius: 999px; background: var(--card-2); color: var(--muted); text-transform: uppercase; letter-spacing: .04em; flex: none; }
  .tag.ok { background: var(--green-soft); color: var(--green-text); }
  .wt { font-size: 12px; color: var(--muted); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .spk { margin-top: 6px; }
  .ip { font-size: 12.5px; white-space: nowrap; }
  .rates { font-size: 11.5px; color: var(--muted); display: inline-flex; align-items: center; gap: 3px; white-space: nowrap; }
  .lat { font-size: 11.5px; color: var(--dim); white-space: nowrap; }
  .top-dev-wrap { display: flex; min-width: 0; }
  .top-dev-wrap > :global(*) { flex: 1; min-width: 0; }

  /* Row 3: Core Services + Circular System Health */
  .bottom-grid { display: grid; grid-template-columns: repeat(2,minmax(0,1fr)); gap: 18px; }
  .bottom-grid.open { align-items: start; }
  .svc-tiles { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; padding: 14px 18px 18px; }
  .svc {
    display: flex; flex-direction: column; align-items: center; text-align: center; gap: 4px;
    padding: 12px 8px; border-radius: 12px; background: var(--card-2); border: 1px solid var(--border);
    color: var(--text); transition: border-color .14s, transform .14s; min-width: 0;
  }
  .svc:hover { border-color: var(--accent-line); color: var(--text); transform: translateY(-1px); }
  .sic { width: 34px; height: 34px; border-radius: 10px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent-text); margin-bottom: 2px; }
  .svc b { font-size: 13px; font-weight: 650; }
  .svc small { font-size: 11.5px; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .sys-meta { margin-left: auto; font-size: 12px; color: var(--dim); }
  .gauges-row { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; padding: 18px 18px 20px; align-items: center; }

  .bign { display: none; }

  /* The map needs the card's width; where the card is narrow the numbers
     move from its side to a row under it. */
  @container (max-width: 760px) {
    .cmd-body { grid-template-columns: minmax(0, 1fr); }
    .kpi-rail { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); }
  }
  @media (max-width: 820px) {
    .cmd-body { grid-template-columns: minmax(0, 1fr); }
    .kpi-rail { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }

  }
  @media (max-width: 640px) {
    .hero-banner { padding: 14px 12px 12px; gap: 18px; }
    .hb-main { width: 100%; }
    /* The five states are a footnote to the headline above them: low, quiet
       tiles of two lines, set well apart from the shield. */
    .hb-chips { width: 100%; display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: clamp(4px, 1.5vw, 8px); align-items: stretch; }
    .hero-banner .chip {
      display: flex; flex-wrap: wrap; justify-content: center; align-content: center; align-items: center;
      gap: 1px 3px; min-width: 0; padding: 5px 2px; border-radius: 8px;
      background: color-mix(in srgb, var(--card-2) 62%, transparent); border-color: var(--border);
    }
    .chip div { display: contents; }
    .chip .today { display: none; } /* in the tile's title */
    .chip :global(svg) { width: 12.5px; height: 12.5px; opacity: .85; }
    .chip span { font-size: clamp(9px, 2.35vw, 10.5px); line-height: 1.25; font-weight: 500; letter-spacing: 0; text-transform: none; }
    .chip b { flex: 0 0 100%; min-width: 0; text-align: center; font-size: clamp(10px, 2.7vw, 12px); line-height: 1.25; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .cmd-body { padding: 4px 10px 12px; }
    .posture-body { padding: 14px; }
    .p-checks { width: 100%; }
    .wan { flex-wrap: wrap; }
    .wr { align-items: flex-start; text-align: left; }
    .legend { display: none; }
    .bign { display: grid; grid-template-columns: 1fr auto 1fr; align-items: center; padding: 10px 12px 4px; text-align: center; }
    .bign > div:not(.bsep) { display: flex; flex-wrap: wrap; justify-content: center; align-items: baseline; column-gap: 4px; }
    .bi.dn { color: var(--chart-rx); }
    .bi.up { color: var(--chart-tx); }
    .bv { font-size: 26px; font-weight: 700; letter-spacing: -0.02em; }
    .bv.dn-val { color: var(--accent-text); }
    .bu { font-size: 13px; color: var(--muted); font-weight: 600; }
    .bl { flex-basis: 100%; font-size: 11.5px; color: var(--muted); }
    .bsep { width: 1px; height: 34px; background: var(--border-2); }
    .chart-wrap { min-height: 0; padding: 4px 0 8px; }
    .chart-fill { position: static; }
    .net-metrics { padding: 10px 14px 12px; }
    .svc-tiles { grid-template-columns: repeat(2, minmax(0, 1fr)); padding: 12px 14px 14px; }
    .gauges-row { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; padding: 14px; }
  }
  .wan-list { padding-block:6px 10px; max-height:365px; overflow:auto; }
  .wan { padding-block:5px; }
  .wn-name { white-space:normal; overflow-wrap:anywhere; }
  .events li { padding-block:6px; }
  .p-checks { gap:0; }
  .p-checks li + li {border-top:1px solid var(--border)}
  .posture-card,.services-card {display:flex; flex-direction:column}
  .posture-body,.svc-tiles {flex:1}
  .p-checks {align-self:stretch; justify-content:space-evenly}
  .svc-tiles {align-content:stretch}
  .svc {justify-content:center}
  .traffic {align-self:stretch;justify-content:space-between; gap:6px}
  .quality-link {display:flex;align-items:center;gap:4px}
  @media(max-width:640px) {
    .wan-list {max-height:none}
    .hero-banner .hb-txt span {white-space:normal}
    .ex {white-space:normal;overflow-wrap:anywhere}
  }
  .p-checks a { padding-block:8px; }
  .quality-link, .notice { display:block; font-size:12px; padding:10px 20px 0; overflow-wrap:anywhere; }
  .history-row { padding:12px 20px 0; }
  .traffic .chart-wrap { flex:none; height:228px; }
  .traffic .net-metrics, .gauges-row, .rv, .lat { font-variant-numeric:tabular-nums; }
  @media(max-width:1320px) {
    .ops-grid { grid-template-columns:repeat(2,minmax(0,1fr)); }
    .services-card { grid-column:1/-1; }
    .svc-tiles { grid-template-columns:repeat(6,minmax(0,1fr)); }
  }
  @media(max-width:1240px) {
    .cmd-grid,.bottom-grid { grid-template-columns:minmax(0,1fr); }
    .right-col { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); }
  }
  @media(max-width:820px) {
    .ops-grid,.right-col { grid-template-columns:minmax(0,1fr); }
    .svc-tiles { grid-template-columns:repeat(3,minmax(0,1fr)); }
    .cmd-grid,.ops-grid,.right-col,.bottom-grid {gap:12px;margin-bottom:12px}
    .right-col {margin-bottom:0}
    .hero-banner,.issues {margin-bottom:12px}
  }
  @media(max-width:640px) {
    .traffic .chart-wrap {height:138px; min-height:138px}
    .svc-tiles {grid-template-columns:repeat(2,minmax(0,1fr))}
  }
  /* The narrowest phones: the words need the icon's room. */
  @media(max-width:350px) {
    .hero-banner .chip {padding-inline:0}
    .chip :global(svg) {display:none}
    .chip b {letter-spacing:-.03em}
  }
  .phone-map {padding:0 10px 4px;margin-bottom:12px}
  .phone-map + .cmd-card {margin-bottom:12px}
  .phone-map .card-head {padding-inline:4px;flex-wrap:nowrap}
  .card-head button.link {background:none;border:0;cursor:pointer;color:var(--accent-text)}
  .trend {min-width:0}
  .trend-values {display:none;gap:16px;flex-wrap:wrap;padding:0 22px;color:var(--accent-text);font-weight:650;font-size:13px;font-variant-numeric:tabular-nums}
  .trend-values span+span {color:var(--violet-text)}
  .trend-chart small {position:absolute;inset:20px 0 auto;text-align:center;font-size:12px;pointer-events:none}
  .trend-chart {position:relative;margin:2px 18px 12px;min-height:64px;color:var(--muted);font-size:12px}
  .trend-chart>span {display:block;padding-top:20px}
  .single {display:flex;gap:6px;justify-content:space-between;flex-wrap:wrap;padding:9px 4px 0;border-top:1px solid var(--border);font-size:12px;color:var(--muted)}
  .single>div {width:100%;overflow:hidden}
  .events .quiet {color:var(--muted);gap:12px;line-height:1.7}
  .traffic {scroll-margin-top:90px}
  @media(max-width:1240px) and (min-width:821px) {
    .wans {grid-row:span 2}
  }
  @media(max-width:640px) {
    .right-col .trend {order:-1}
    .trend-values {display:flex;padding:0 14px}
    .trend-chart {margin:0 14px 7px}
  }
</style>
