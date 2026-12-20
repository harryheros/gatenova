<script lang="ts">
  import { headline, problems } from '../lib/health'
  import { app, refreshStatus, go } from '../lib/store.svelte'
  import { get } from '../lib/api'
  import { bps, since, clock, compact, typeLabel, bytes, ibytes, duration } from '../lib/format'
  import type { TrafficPoint, EventItem, Device } from '../lib/types'
  import { PHONE } from '../lib/media'
  import Icon from '../components/Icon.svelte'
  import TrafficChart from '../components/TrafficChart.svelte'
  import TopDevices from '../components/TopDevices.svelte'
  import Sparkline from '../components/Sparkline.svelte'
  import CommandTopo from '../components/CommandTopo.svelte'
  import RingGauge from '../components/RingGauge.svelte'
  import { encryptedLabel } from '../lib/dns'

  let windowSel = $state<'1m' | '5m' | '1h' | '24h'>('5m')
  let points = $state<TrafficPoint[]>([])
  let events = $state<EventItem[]>([])
  let devices = $state<Device[]>([])
  let chartH = $state(220)
  const mq = window.matchMedia(PHONE)
  let phone = $state(mq.matches)
  $effect(() => {
    const f = () => (phone = mq.matches)
    mq.addEventListener('change', f)
    return () => mq.removeEventListener('change', f)
  })
  $effect(() => {
    const load = () => { if (!document.hidden) get<Device[]>('/v1/devices').then(d => (devices = d)).catch(() => {}) }
    get<Device[]>('/v1/devices').then(d => (devices = d)).catch(() => {})
    const t = setInterval(load, 5000); return () => clearInterval(t)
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
  const cfg = $derived(app.rs?.running ?? null)
  const online = $derived(s?.wans.filter(w => w.state === 'up') ?? [])
  const primary = $derived(s?.wans.find(w => w.active) ?? online[0])
  const health = $derived(headline(s?.health))
  const issues = $derived(problems(s?.health))
  const now = $derived(points.length ? points[points.length - 1] : { rx: 0, tx: 0, t: 0 })
  const wanColors = ['#22d3ee', '#38bdf8', '#a855f7', '#22d37a', '#f59e0b', '#fb7185']
  const use = $derived(devices.reduce((a, d) => ({
    today: { rx: a.today.rx + d.today.rx, tx: a.today.tx + d.today.tx },
    month: { rx: a.month.rx + d.month.rx, tx: a.month.tx + d.month.tx },
  }), { today: { rx: 0, tx: 0 }, month: { rx: 0, tx: 0 } }))

  const memPct = $derived(s && s.system.mem_total > 0 ? (s.system.mem_used / s.system.mem_total) * 100 : 0)
  const ctPct = $derived(s ? (s.system.conntrack / Math.max(1, s.system.conntrack_max)) * 100 : 0)
  const wgActive = $derived(Boolean(cfg?.wireguard.enabled))
  const wgPeers = $derived(cfg?.wireguard.peers.filter(p => p.enabled).length ?? 0)
  const dnsEncOk = $derived(s?.dns.encrypted?.state === 'ok')
  const threatsOn = $derived(Boolean(cfg?.firewall.threat_feeds?.enabled))
  const dnsFilterOn = $derived(Boolean(cfg?.dns.filter?.enabled))

  // Honest real-time security posture computed strictly from live router state.
  const posture = $derived.by(() => {
    if (!s) return { score: 0, label: 'Checking', tone: 'cyan' as const, checks: [] as { ok: boolean; tip: boolean; text: string; path: string }[] }
    let score = 35 // Stateful per-network firewall active
    if (health.level === 'healthy') score += 20
    else if (health.level === 'warning') score += 10
    if (dnsEncOk) score += 15
    if (threatsOn || dnsFilterOn) score += 15
    if (!s.update_available && !s.update_installed) score += 15
    const alert = health.level !== 'healthy'
    const label = score >= 85 ? 'Excellent' : score >= 65 ? 'Good' : alert ? 'Needs attention' : 'Can be improved'
    const tone: 'green' | 'cyan' | 'amber' = score >= 85 ? 'green' : !alert || score >= 65 ? 'cyan' : 'amber'
    return {
      score,
      label,
      tone,
      checks: [
        { ok: health.level === 'healthy', tip: false, text: health.level === 'healthy' ? 'No critical system alerts' : health.title, path: health.page || '/status/events' },
        { ok: dnsEncOk, tip: true, text: dnsEncOk ? 'Encrypted DNS active' : 'Enable encrypted DNS', path: '/services/dns' },
        { ok: threatsOn || dnsFilterOn, tip: true, text: threatsOn ? 'Threat IP feeds active' : dnsFilterOn ? 'DNS filtering active' : 'Enable threat IP feeds', path: threatsOn ? '/firewall/threats' : dnsFilterOn ? '/services/dns' : '/firewall/threats' },
        { ok: !s.update_available && !s.update_installed, tip: true, text: s.update_installed ? `Reboot to switch to v${s.update_installed}` : s.update_available ? `Update v${s.update_available} available` : 'System software up to date', path: '/system/update' },
      ],
    }
  })

  function splitRate(v: number): [string, string] {
    const t = bps(v)
    const i = t.lastIndexOf(' ')
    return [t.slice(0, i), t.slice(i + 1)]
  }
</script>

<div class="page">
  {#if !s}
    <div class="card card-pad muted">Loading…</div>
  {:else}
    <!-- Global Health Command Banner -->
    <section class="card hero-banner" class:warn={health.level === 'warning'} class:bad={health.level === 'critical'}>
      <button class="hb-main" onclick={() => go(health.page || '/status/events')}>
        <span class="hb-shield">
          <Icon name={health.level === 'healthy' ? 'firewall' : 'alert'} size={33} stroke={1.45} />
        </span>
        <span class="hb-txt">
          <b>{health.title}</b>
          <span>{health.sub}{#if issues.length === 1 && issues[0].detail} · {issues[0].detail}{/if}</span>
        </span>
      </button>

      <div class="hb-chips">
        <a class="chip" href="#/firewall/rules">
          <Icon name="firewall" size={15} />
          <div><span>Firewall</span><b class="ok">Active</b></div>
        </a>
        <a class="chip" href="#/services/dns">
          <Icon name="dns" size={15} />
          <div><span>DNS</span><b class={dnsEncOk ? 'ok' : 'muted'}>{dnsEncOk ? 'Encrypted' : 'Standard'}</b></div>
        </a>
        <a class="chip" href="#/vpn/wireguard">
          <Icon name="key" size={15} />
          <div><span>VPN</span><b class={wgActive ? 'ok' : 'muted'}>{wgActive ? `${wgPeers} ${wgPeers === 1 ? 'peer' : 'peers'}` : 'Off'}</b></div>
        </a>
        <a class="chip" href="#/services/qos">
          <Icon name="gauge" size={15} />
          <div><span>QoS</span><b class={s.qos.enabled ? 'ok' : 'muted'}>{s.qos.enabled ? 'CAKE On' : 'Off'}</b></div>
        </a>
        <div class="chip uptime">
          <div><span>Uptime</span><b>{duration(s.system.uptime_sec)}</b></div>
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

    <!-- Row 1: Network Command Center (Left) + Security Posture & Events (Right) -->
    <div class="cmd-grid">
      <section class="card cmd-card">
        <div class="card-head cmd-head">
          <span class="hic"><Icon name="lan" size={19} /></span>
          <div class="cmd-title">
            <h3>Network Command Center</h3>
            {#if devices.length}
              <a class="subhead" href="#/status/devices">Today <b>↓ {bytes(use.today.rx)}</b> · <b>↑ {bytes(use.today.tx)}</b></a>
            {/if}
          </div>
          {#if !phone}
            <div class="readout" aria-label="Internet traffic now">
              <div><span>Download</span><b class="dn">{splitRate(now.rx)[0]} <small>{splitRate(now.rx)[1]}</small></b></div>
              <div><span>Upload</span><b class="up">{splitRate(now.tx)[0]} <small>{splitRate(now.tx)[1]}</small></b></div>
            </div>
          {/if}
        </div>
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
            <a class="rail-item" href="#/firewall/rules">
              <span class="rk">Firewall Rules</span>
              <span class="rv">{s.firewall.rules}</span>
            </a>
            <a class="rail-item" href="#/status/log">
              <span class="rk">Blocked Packets</span>
              <span class="rv accent">{compact(s.firewall.blocked)}</span>
            </a>
          </div>
        </div>
      </section>

      <div class="right-col">
        <section class="card posture-card">
          <div class="card-head">
            <span class="hic ok"><Icon name="firewall" size={18} /></span>
            <h3>Security Posture</h3>
            <a class="link" href="#/firewall/exposure">Audit <Icon name="chevron" size={14} /></a>
          </div>
          <div class="posture-body">
            <RingGauge pct={posture.score} value={String(posture.score)} sub="/ 100" label={posture.label} size={92} stroke={8} tone={posture.tone} />
            <ul class="p-checks">
              {#each posture.checks as ch}
                <li>
                  <a href={'#' + ch.path}>
                    <span class="chk" class:ok={ch.ok} class:tip={!ch.ok && ch.tip}><Icon name={ch.ok ? 'check' : ch.tip ? 'plus' : 'alert'} size={12} stroke={2.8} /></span>
                    <span>{ch.text}</span>
                  </a>
                </li>
              {/each}
            </ul>
          </div>
        </section>

        <section class="card events-card">
          <div class="card-head">
            <span class="hic"><Icon name="clock" size={18} /></span>
            <h3>Recent Events</h3>
            <a class="link" href="#/status/events">View all <Icon name="chevron" size={14} /></a>
          </div>
          <ul class="events">
            {#each events.slice(0, 6) as e}
              <li>
                <span class="dot" class:green={e.level === 'success'} class:blue={e.level === 'info'} class:amber={e.level === 'warn'} class:red={e.level === 'error'}></span>
                <span class="ex" title={e.text}>{e.text}</span>
                <span class="et">{clock(e.time)}</span>
              </li>
            {:else}
              <li class="muted">No events yet.</li>
            {/each}
          </ul>
        </section>
      </div>
    </div>

    <!-- Row 2: Live Traffic + WAN Status + Top Active Devices -->
    <div class="ops-grid">
      <section class="card traffic">
        <div class="card-head">
          <span class="hic"><Icon name="status" size={19} /></span>
          <h3>{phone ? 'Traffic' : 'Real-Time Traffic'}</h3>
          <div class="grow"></div>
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
          <div><span class="bi dn"><Icon name="down" size={20} stroke={2.4} /></span><span class="bv dn-val">{splitRate(now.rx)[0]}</span><span class="bu">{splitRate(now.rx)[1]}</span><div class="bl">Download</div></div>
          <div class="bsep"></div>
          <div><span class="bi up"><Icon name="up" size={20} stroke={2.4} /></span><span class="bv">{splitRate(now.tx)[0]}</span><span class="bu">{splitRate(now.tx)[1]}</span><div class="bl">Upload</div></div>
        </div>
        <div class="chart-wrap" bind:clientHeight={chartH}>
          {#if points.length > 1}
            <div class="chart-fill"><TrafficChart {points} compact={phone} height={phone ? 120 : Math.min(320, Math.max(200, chartH - 12))} /></div>
          {:else}
            <div class="empty">Collecting traffic samples…</div>
          {/if}
        </div>
        {#if primary}
          <div class="net-metrics">
            <div><span>Latency</span><b>{primary.latency_ms.toFixed(1)} ms</b></div>
            <div><span>Jitter</span><b>{primary.jitter_ms.toFixed(1)} ms</b></div>
            <div><span>Packet Loss</span><b>{primary.loss_pct.toFixed(1)}%</b></div>
            <div><span>Connections</span><b>{compact(s.system.conntrack)}</b></div>
          </div>
        {/if}
      </section>

      <section class="card wans">
        <div class="card-head">
          <span class="hic ok"><Icon name="gauge" size={18} /></span>
          <h3>WAN Status</h3>
          <a class="link" href="#/interfaces/wan">Configure <Icon name="chevron" size={14} /></a>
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
                {#if w.enabled && w.history?.length}<div class="spk"><Sparkline values={w.history} width={96} height={20} /></div>{/if}
              </div>
              <div class="wr">
                {#if w.state === 'up'}
                  <div class="mono ip">{w.ipv4 || '—'}</div>
                  <div class="rates"><Icon name="down" size={12} />{bps(w.rx_bps)} <Icon name="up" size={12} />{bps(w.tx_bps)}</div>
                  <div class="lat">{w.latency_ms.toFixed(1)} ms · loss {w.loss_pct.toFixed(0)}%</div>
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

      <div class="top-dev-wrap">
        <TopDevices {devices} />
      </div>
    </div>

    <!-- Row 3: Core Services + Circular System Health Gauges -->
    <div class="bottom-grid">
      <section class="card services-card">
        <div class="card-head">
          <span class="hic"><Icon name="services" size={18} /></span>
          <h3>Core Services</h3>
        </div>
        <div class="svc-tiles">
          <a class="svc" href="#/firewall/rules">
            <span class="sic"><Icon name="firewall" size={18} /></span>
            <b>Firewall</b>
            <small class="ok">Active · {s.firewall.rules}</small>
          </a>
          <a class="svc" href="#/services/dns">
            <span class="sic"><Icon name="dns" size={18} /></span>
            <b>DNS</b>
            <small class={dnsEncOk ? 'ok' : 'muted'}>{dnsEncOk ? encryptedLabel(app.rs!.running.dns) : s.dns.upstream === 'auto' ? 'From your ISP' : 'Custom servers'}</small>
          </a>
          <a class="svc" href="#/services/qos">
            <span class="sic"><Icon name="gauge" size={18} /></span>
            <b>QoS</b>
            <small class={s.qos.enabled ? 'ok' : 'muted'}>{s.qos.enabled ? 'CAKE Active' : 'Disabled'}</small>
          </a>
          <a class="svc" href="#/interfaces/lan">
            <span class="sic"><Icon name="six" size={18} /></span>
            <b>IPv6</b>
            <small class={s.ipv6.enabled ? 'ok' : 'muted'}>{s.ipv6.enabled ? 'Enabled' : 'IPv4 only'}</small>
          </a>
          <a class="svc" href="#/services/dhcp">
            <span class="sic"><Icon name="lan" size={18} /></span>
            <b>DHCP</b>
            <small class={s.lans.some(l => l.dhcp || l.dhcp_relay) ? 'ok' : 'muted'}>{s.lans.some(l => l.dhcp) ? 'Running' : s.lans.some(l => l.dhcp_relay) ? 'Relay' : 'Off'}</small>
          </a>
          <a class="svc" href="#/system/update">
            <span class="sic"><Icon name="refresh" size={18} /></span>
            <b>Updates</b>
            <small class={s.update_installed || s.update_available ? 'warn' : 'ok'}>{s.update_installed ? `Reboot → v${s.update_installed}` : s.update_available ? `v${s.update_available}` : 'Up to date'}</small>
          </a>
        </div>
      </section>

      <section class="card gauges-card">
        <div class="card-head">
          <span class="hic"><Icon name="diagnostics" size={18} /></span>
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
    </div>
  {/if}
</div>

<style>
  /* Top Command Health Banner */
  .hero-banner {
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 20px 22px; margin-bottom: 18px; flex-wrap: wrap;
    background: linear-gradient(90deg, rgba(34, 211, 122, 0.10) 0%, transparent 45%), var(--card-fill) padding-box, var(--card-edge) border-box;
  }
  :global(:root[data-theme='dark']) .hero-banner:not(.warn):not(.bad) {
    background: linear-gradient(90deg, rgba(16, 185, 129, 0.30) 0%, rgba(16, 185, 129, 0.06) 38%, transparent 60%), var(--card-fill) padding-box,
      linear-gradient(90deg, rgba(110, 231, 183, 0.6), rgba(125, 180, 255, 0.2) 40%, rgba(125, 180, 255, 0.16)) border-box;
    box-shadow: var(--shadow), 0 0 44px -22px rgba(52, 211, 153, 0.85);
  }
  .hero-banner.warn { background: linear-gradient(90deg, rgba(245, 158, 11, 0.14) 0%, transparent 48%), var(--card-fill) padding-box, var(--card-edge) border-box; }
  .hero-banner.bad { background: linear-gradient(90deg, rgba(244, 63, 94, 0.16) 0%, transparent 48%), var(--card-fill) padding-box, var(--card-edge) border-box; }
  .hb-main { display: flex; align-items: center; gap: 14px; background: none; border: 0; padding: 0; text-align: left; cursor: pointer; color: inherit; min-width: 0; }
  .hb-shield {
    width: 52px; height: 52px; border-radius: 15px; display: grid; place-items: center; flex: none;
    background: linear-gradient(180deg, rgba(22, 163, 74, 0.12), rgba(22, 163, 74, 0.06));
    color: var(--green);
    border: 1.5px solid color-mix(in srgb, var(--green) 48%, transparent);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.7), 0 4px 12px -5px rgba(22, 163, 74, 0.22);
  }
  :global(:root[data-theme='dark']) .hero-banner:not(.warn):not(.bad) .hb-shield {
    background: linear-gradient(180deg, rgba(16, 185, 129, 0.28) 0%, rgba(6, 78, 59, 0.48) 100%);
    color: #86efac;
    border-color: rgba(74, 222, 128, 0.72);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.22), 0 0 18px -4px rgba(52, 211, 153, 0.55);
  }
  :global(:root[data-theme='dark']) .hero-banner:not(.warn):not(.bad) .hb-shield :global(svg) {
    filter: drop-shadow(0 0 6px rgba(74, 222, 128, 0.45));
  }
  :global(:root[data-theme='dark']) .chip { background: rgba(12, 30, 64, 0.72); border-color: rgba(125, 185, 255, 0.22); }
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
  .cmd-grid { display: grid; grid-template-columns: minmax(0, 1.85fr) minmax(320px, 1fr); gap: 18px; margin-bottom: 18px; }
  .cmd-card { display: flex; flex-direction: column; box-shadow: var(--shadow), var(--hero-glow); container-type: inline-size; }
  :global(:root[data-theme='dark']) .cmd-card {
    background:
      radial-gradient(70% 45% at 50% 0%, rgba(56, 189, 248, 0.26), transparent 70%) padding-box,
      linear-gradient(180deg, rgba(26, 56, 110, 0.88), rgba(11, 28, 60, 0.92)) padding-box,
      linear-gradient(180deg, rgba(125, 238, 252, 0.55), rgba(125, 180, 255, 0.18) 45%, rgba(125, 180, 255, 0.12)) border-box;
  }
  .cmd-head { align-items: flex-start; padding-bottom: 10px; }
  .cmd-title { min-width: 0; }
  .cmd-title h3 {
    font-size: 21px; font-weight: 750; letter-spacing: -0.025em; line-height: 1.25;
    background: var(--title-grad); -webkit-background-clip: text; background-clip: text; color: transparent;
  }
  .subhead { display: inline-block; margin: 3px 0 0; font-size: 12.5px; color: var(--dim); }
  .subhead b { color: var(--text); font-weight: 600; }
  .subhead:hover { color: var(--muted); }
  .readout { margin-left: auto; display: flex; gap: 24px; }
  .readout div { display: flex; flex-direction: column; }
  .readout span { font-size: 11px; font-weight: 600; letter-spacing: .07em; text-transform: uppercase; color: var(--muted); }
  .readout b { font-size: 26px; line-height: 1.2; font-weight: 750; letter-spacing: -0.02em; white-space: nowrap; }
  .readout b small { font-size: 13px; font-weight: 600; letter-spacing: 0; }
  .readout .dn { color: var(--accent-text); }
  .readout .up { color: var(--violet-text); }
  :global(:root[data-theme='dark']) .readout .dn { text-shadow: 0 0 22px rgba(34, 211, 238, 0.7); }
  :global(:root[data-theme='dark']) .readout .up { text-shadow: 0 0 22px rgba(167, 139, 250, 0.7); }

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
    background: linear-gradient(180deg, rgba(30, 62, 116, 0.75), rgba(18, 40, 82, 0.75));
    border-color: rgba(125, 190, 255, 0.24);
  }
  :global(:root[data-theme='dark']) .rv.accent { text-shadow: 0 0 18px rgba(34, 211, 238, 0.65); }

  .right-col { display: flex; flex-direction: column; gap: 18px; min-width: 0; }
  .posture-body { display: flex; align-items: center; gap: 18px; padding: 16px 20px 18px; }
  .p-checks { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 9px; flex: 1; min-width: 0; }
  .p-checks a { display: flex; align-items: center; gap: 9px; font-size: 13px; color: var(--muted); }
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
  .ops-grid { display: grid; grid-template-columns: minmax(0, 1.3fr) minmax(0, 1fr) minmax(332px, 1fr); gap: 18px; margin-bottom: 18px; }
  .ops-grid > *, .cmd-grid > *, .bottom-grid > * { min-width: 0; }
  .hic { color: var(--accent-text); display: inline-flex; }
  .hic.ok { color: var(--green-text); }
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
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 8px;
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
  .bottom-grid { display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr); gap: 18px; }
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
  @media (max-width: 1260px) {
    .ops-grid { grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); }
    .traffic { grid-column: 1 / -1; }
  }
  @media (max-width: 1080px) {
    .cmd-grid { grid-template-columns: minmax(0, 1fr); }
    .bottom-grid { grid-template-columns: minmax(0, 1fr); }
  }
  @media (max-width: 820px) {
    .cmd-body { grid-template-columns: minmax(0, 1fr); }
    .kpi-rail { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .ops-grid { grid-template-columns: minmax(0, 1fr); }
  }
  @media (max-width: 640px) {
    .hero-banner { padding: 12px; gap: 10px; }
    .hb-main { width: 100%; }
    .hb-chips { width: 100%; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
    .chip { min-width: 0; padding: 7px 10px; }
    .chip div { min-width: 0; }
    .chip b { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .chip.uptime { grid-column: 1 / -1; }
    .cmd-body { padding: 4px 10px 12px; }
    .posture-body { flex-direction: column; align-items: center; padding: 14px; }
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
    .net-metrics { grid-template-columns: repeat(2, minmax(0, 1fr)); padding: 10px 14px 12px; }
    .svc-tiles { grid-template-columns: repeat(2, minmax(0, 1fr)); padding: 12px 14px 14px; }
    .gauges-row { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; padding: 14px; }
  }
</style>
