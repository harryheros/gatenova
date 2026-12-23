<script lang="ts">
  import type { Status, Device, Config, WANStatus } from '../lib/types'
  import { bps } from '../lib/format'
  import { roleOf } from '../lib/net'
  import SectionIcon from './SectionIcon.svelte'
  import Logo from './Logo.svelte'

  let {
    status,
    config,
    devices = [],
    rxBps = 0,
    txBps = 0,
    compact = false,
  }: {
    status: Status
    config?: Config | null
    devices: Device[]
    rxBps?: number
    txBps?: number
    compact?: boolean
  } = $props()

  // The map is a tree drawn with straight, right-angled links: Internet, the
  // WAN links, this router, then its networks. The links live in one SVG whose
  // x axis is in percent of the width and whose y axis is in pixels (the map
  // has a fixed height), so the nodes, placed with the same numbers, sit on
  // them at any width. Links run centre to centre; the nodes cover the ends.
  const H = 340
  const Y = { inet: 26, a: 70, wan: 116, b: 170, core: 218, c: 272, lan: 310 }
  const xs = (n: number) => n <= 1 ? [50] : n === 2 ? [28, 72] : n === 3 ? [17, 50, 83] : [12.5, 37.5, 62.5, 87.5]

  const wans = $derived(status.wans.filter(w => w.enabled).slice(0, 3))
  const wx = $derived(xs(wans.length))
  const wanW = $derived(wans.length <= 1 ? 40 : wans.length === 2 ? 38 : 31)
  const kind = (w: WANStatus) => w.state !== 'up' ? 'idle' : w.active ? 'live' : 'standby'
  const anyLive = $derived(wans.some(w => kind(w) === 'live'))

  const wgEnabled = $derived(Boolean(config?.wireguard.enabled))
  const wgPeers = $derived(config?.wireguard.peers.filter(p => p.enabled).length ?? 0)
  const haCfg = $derived(config?.ha)

  const lanList = $derived(status.lans.slice(0, 4).map(l => {
    const cfgLan = config?.lans.find(c => c.id === l.id)
    const count = devices.filter(d => d.online && d.lan === l.id).length
    const role = cfgLan?.role ?? 'trusted'
    const icon = roleOf(role).icon
    const roleLabel = role === 'guest' ? 'Guest' : role === 'iot' ? 'IoT' : role === 'custom' ? 'Custom' : 'Trusted'
    return { ...l, role, roleLabel, count, icon }
  }))
  const lx = $derived(xs(lanList.length))
  const lanW = $derived(lanList.length <= 2 ? 40 : lanList.length === 3 ? 31 : 23.5)

  type Seg = { d: string; k: 'idle' | 'standby' | 'live' | 'inner'; flow: boolean }
  const segs = $derived.by(() => {
    const out: Seg[] = []
    if (wans.length) out.push({ d: `M50 ${Y.inet} L50 ${Y.a}`, k: anyLive ? 'live' : 'idle', flow: anyLive })
    wans.forEach((w, i) => {
      const x = wx[i], k = kind(w), flow = k === 'live'
      if (x !== 50) out.push({ d: `M50 ${Y.a} L${x} ${Y.a}`, k, flow })
      out.push({ d: `M${x} ${Y.a} L${x} ${Y.wan}`, k, flow })
      out.push({ d: `M${x} ${Y.wan} L${x} ${Y.b}`, k, flow })
      if (x !== 50) out.push({ d: `M${x} ${Y.b} L50 ${Y.b}`, k, flow })
    })
    if (wans.length) out.push({ d: `M50 ${Y.b} L50 ${Y.core}`, k: anyLive ? 'live' : 'idle', flow: anyLive })
    if (wgEnabled) out.push({ d: `M50 ${Y.core} L85 ${Y.core}`, k: wgPeers > 0 ? 'inner' : 'idle', flow: wgPeers > 0 })
    if (haCfg?.enabled) out.push({ d: `M50 ${Y.core} L15 ${Y.core}`, k: 'standby', flow: false })
    if (lanList.length) out.push({ d: `M50 ${Y.core} L50 ${Y.c}`, k: 'inner', flow: true })
    lanList.forEach((_, i) => {
      const x = lx[i]
      if (x !== 50) out.push({ d: `M50 ${Y.c} L${x} ${Y.c}`, k: 'inner', flow: true })
      out.push({ d: `M${x} ${Y.c} L${x} ${Y.lan}`, k: 'inner', flow: true })
    })
    const rank = { idle: 0, standby: 1, live: 2, inner: 2 }
    return out.sort((a, b) => rank[a.k] - rank[b.k])
  })

  const at = (x: number, y: number, w?: number) => compact ? '' : `left:${x}%;top:${y}px${w ? `;width:${w}%` : ''}`
</script>

<div class="cmd-topo" class:compact>
  {#if !compact}<div class="sky" aria-hidden="true"><div class="horizon"></div></div>{/if}
  <div class="stage" style={compact ? '' : `height:${H}px`}>
    {#if !compact}
      <div class="halo" aria-hidden="true" style="top:{Y.core}px"></div>
      <svg class="links" viewBox="0 0 100 {H}" preserveAspectRatio="none" aria-hidden="true">
        {#each segs as sg}
          <path d={sg.d} class="ln {sg.k}" />
          {#if sg.flow}<path d={sg.d} class="fl" />{/if}
        {/each}
      </svg>
    {/if}

    <a class="node inet" class:live={anyLive} href="#/routing/gateways" style={at(50, Y.inet)}>
      <span class="orb"><SectionIcon name="globe" size={21} /></span>
      <span class="txt">
        <b>Internet</b>
        {#if compact}<span class="rates"><span class="dn">↓ {bps(rxBps)}</span><span class="up">↑ {bps(txBps)}</span></span>{/if}
      </span>
    </a>

    <div class="group wans">
      {#each wans as w, i}
        <a class="node wan {kind(w)}" href="#/interfaces/wan" style={at(wx[i], Y.wan, wanW)}>
          <span class="txt">
            <span class="hd">
              <span class="dot" class:green={w.state === 'up'} class:amber={w.state === 'connecting'} class:red={w.state === 'down' && !w.disconnected}></span>
              <b>{w.name}</b>
              {#if w.active}<span class="tag pri">{status.multiwan_mode === 'balance' ? 'Active' : 'Primary'}</span>{:else}<span class="tag">Backup</span>{/if}
            </span>
            <span class="mono">{w.ipv4 || '—'}</span>
            <span class="sub">{w.state === 'up' ? `${w.latency_ms.toFixed(0)} ms · ↓ ${bps(w.rx_bps)}` : w.state === 'connecting' ? 'Connecting' : w.disconnected ? 'Disconnected' : 'Down'}</span>
          </span>
        </a>
      {:else}
        <a class="node wan idle" href="#/interfaces/wan" style={at(50, Y.wan, 40)}>
          <span class="txt"><b>WAN</b><span class="sub">Not configured</span></span>
        </a>
      {/each}
    </div>

    <a class="node core" href="#/system/general" style={at(50, Y.core, 34)} title="{status.system.hostname} · v{status.system.version}">
      {#if anyLive}<span class="beat" aria-hidden="true"></span><span class="beat b2" aria-hidden="true"></span>{/if}
      <span class="logo"><Logo size={34} /></span>
      <span class="txt">
        <b>{status.system.hostname || 'GateNova'}</b>
        <small>Firewall OS · v{status.system.version}</small>
      </span>
    </a>

    {#if wgEnabled}
      <a class="node side vpn" href="#/vpn/wireguard" style={at(85, Y.core, 26)}>
        <span class="ic"><SectionIcon name="key" size={17} /></span>
        <span class="txt"><b>WireGuard</b><span class="sub">{wgPeers} {wgPeers === 1 ? 'peer' : 'peers'} enabled</span></span>
      </a>
    {/if}
    {#if haCfg?.enabled}
      <a class="node side ha" href="#/system/ha" style={at(15, Y.core, 26)}>
        <span class="ic"><SectionIcon name="firewall" size={17} /></span>
        <span class="txt"><b>High Availability</b><span class="sub">{haCfg.role === 'standby' ? 'Standby node' : 'Primary node'}</span></span>
      </a>
    {/if}

    <div class="group lans">
      {#each lanList as l, i}
        <a class="node lan" href="#/status/devices" style={at(lx[i], Y.lan, lanW)}>
          <span class="ic"><SectionIcon name={l.icon} size={17} /></span>
          <span class="txt">
            <span class="hd"><b>{l.name}</b><span class="tag role">{l.roleLabel}</span></span>
            <span class="sub">{l.count} {l.count === 1 ? 'device' : 'devices'} · <span class="mono">{l.address}</span></span>
          </span>
        </a>
      {/each}
    </div>
  </div>
</div>

<style>
  .cmd-topo {
    position: relative; border-radius: calc(var(--radius) - 2px); padding: 6px 4px;
    background: radial-gradient(ellipse 80% 56% at 50% 58%, rgba(14, 165, 233, 0.12) 0%, rgba(14, 165, 233, 0.03) 56%, transparent 78%);
  }
  :global(:root[data-theme='dark']) .cmd-topo {
    background:
      radial-gradient(rgba(150, 200, 255, 0.13) 1px, transparent 1.4px) 0 0 / 22px 22px,
      radial-gradient(ellipse 84% 60% at 50% 60%, rgba(34, 211, 238, 0.18) 0%, rgba(15, 41, 87, 0.28) 58%, transparent 100%);
  }
  .stage { position: relative; }

  /* Its light fades out before the map ends, instead of being cut off there. */
  .sky {
    position: absolute; inset: 0; overflow: hidden; pointer-events: none;
    mask: linear-gradient(90deg, transparent, #000 17%, #000 83%, transparent) intersect, linear-gradient(#000 60%, transparent 98%);
  }
  /* A lit horizon behind the map: the rim of a true circle, sized in pixels so
     it stays round at any width. The router sits on it. */
  .horizon {
    position: absolute; left: 50%; top: 206px; width: 760px; height: 760px; margin-left: -380px; pointer-events: none;
    border-radius: 50%; border: 2px solid rgba(140, 242, 255, 0.9);
    background: radial-gradient(circle at 50% 0%, rgba(34, 211, 238, 0.22) 0%, rgba(14, 165, 233, 0.07) 30%, transparent 55%);
    box-shadow: 0 0 60px -6px rgba(34, 211, 238, 0.7), inset 0 0 50px -12px rgba(103, 232, 249, 0.75);
  }
  :global(:root[data-theme='light']) .horizon {
    border-color: rgba(2, 132, 199, 0.28);
    background: radial-gradient(circle at 50% 0%, rgba(2, 132, 199, 0.10) 0%, transparent 45%);
    box-shadow: 0 0 30px -12px rgba(2, 132, 199, 0.3);
  }
  .halo {
    position: absolute; left: 50%; width: 340px; height: 170px; transform: translate(-50%, -50%); pointer-events: none;
    border-radius: 50%; background: radial-gradient(closest-side, rgba(34, 211, 238, 0.38), rgba(34, 211, 238, 0.08) 60%, transparent);
  }
  :global(:root[data-theme='light']) .halo { background: radial-gradient(closest-side, rgba(14, 165, 233, 0.16), transparent); }

  /* Links: a glowing line, and on links that carry traffic a run of light
     flowing in the direction of the traffic. */
  .links { position: absolute; inset: 0; width: 100%; height: 100%; overflow: visible; pointer-events: none; }
  .ln { fill: none; stroke-width: 2.5; stroke-linecap: round; vector-effect: non-scaling-stroke; }
  .ln.idle { stroke: var(--border-3); stroke-width: 1.75; stroke-dasharray: 4 6; opacity: .75; }
  .ln.standby { stroke: rgba(63, 224, 245, 0.5); stroke-width: 2; }
  .ln.live { stroke: #3fe0f5; filter: drop-shadow(0 0 4px rgba(34, 211, 238, 0.95)); }
  .ln.inner { stroke: #b39dfc; filter: drop-shadow(0 0 4px rgba(167, 139, 250, 0.95)); }
  :global(:root[data-theme='light']) .ln.standby { stroke: rgba(2, 132, 199, 0.4); }
  :global(:root[data-theme='light']) .ln.live { stroke: var(--accent); filter: none; }
  :global(:root[data-theme='light']) .ln.inner { stroke: var(--violet); filter: none; }
  :global(:root[data-theme='light']) .ln.live, :global(:root[data-theme='light']) .ln.inner { stroke-width: 3.2; }
  :global(:root[data-theme='light']) .fl { stroke-width: 1.8; }
  .fl { fill: none; stroke: #ffffff; stroke-width: 2.4; stroke-linecap: round; stroke-dasharray: 2 12; vector-effect: non-scaling-stroke; animation: flow 1.2s linear infinite; }
  @keyframes flow { to { stroke-dashoffset: -28; } }

  /* Nodes */
  .group { display: contents; }
  .node {
    position: absolute; transform: translate(-50%, -50%); z-index: 2; box-sizing: border-box;
    display: flex; align-items: center; gap: 9px; padding: 8px 11px; border-radius: 12px; min-width: 0;
    background: var(--card); border: 1px solid var(--border-2); box-shadow: var(--shadow); color: var(--text);
    transition: border-color .15s, box-shadow .15s;
  }
  .node:hover { color: var(--text); border-color: var(--accent-line); }
  .txt { display: flex; flex-direction: column; min-width: 0; line-height: 1.3; }
  .txt b { font-size: 12.5px; font-weight: 650; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .hd { display: flex; align-items: center; gap: 6px; min-width: 0; }
  .sub { font-size: 11.5px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .mono { font-size: 11.5px; color: var(--muted); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tag { flex: none; font-size: 9.5px; font-weight: 700; letter-spacing: .05em; text-transform: uppercase; padding: 1px 5px; border-radius: 5px; background: var(--card-2); color: var(--muted); }
  .tag.pri { background: var(--accent-soft); color: var(--accent-text); }
  .tag.role { background: var(--violet-soft); color: var(--violet-text); }
  .ic, .orb { --icon-detail: currentColor; }
  .ic { width: 28px; height: 28px; border-radius: 8px; display: grid; place-items: center; flex: none; background: var(--accent-soft); color: var(--accent-text); }

  .inet { border-radius: 999px; padding: 5px 14px 5px 6px; }
  .orb { width: 31px; height: 31px; border-radius: 50%; display: grid; place-items: center; flex: none; background: var(--card-2); color: var(--dim); }
  .inet.live .orb { background: var(--cyan-soft); color: var(--cyan-text); }
  .rates { display: flex; gap: 9px; font-size: 11.5px; font-weight: 600; }
  .rates .dn { color: var(--chart-rx); }
  .rates .up { color: var(--chart-tx); }

  .wan.idle { opacity: .85; }
  .side .sub { font-size: 11px; }
  .vpn .ic { background: var(--violet-soft); color: var(--violet-text); }
  .lan .ic { background: var(--violet-soft); color: var(--violet-text); }

  .core { padding: 10px 14px; gap: 11px; border-radius: 14px; justify-content: center; }
  .core .logo { display: grid; place-items: center; flex: none; filter: drop-shadow(0 0 10px rgba(34, 211, 238, 0.55)); }
  .core .txt b { font-size: 14.5px; font-weight: 750; letter-spacing: -0.01em; }
  .core small { font-size: 11px; color: var(--dim); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  /* The heartbeat: two rings leave the router in turn while it carries
     traffic. They grow by the same distance on every side (an outline
     drawn further out, not a stretched copy), so they stay rings and stop
     short of the nodes around. */
  .beat {
    --reach: 14px;
    position: absolute; inset: -1px; border-radius: inherit; pointer-events: none;
    outline: 1.5px solid rgba(103, 232, 249, 0.75); outline-offset: 0; opacity: 0;
    animation: beat 2.6s cubic-bezier(.2, .6, .3, 1) infinite;
  }
  .beat.b2 { animation-delay: .45s; }
  @keyframes beat { 0% { outline-offset: 0; opacity: .85; } 70% { opacity: .12; } 100% { outline-offset: var(--reach); opacity: 0; } }
  :global(:root[data-theme='light']) .beat { outline-color: rgba(2, 132, 199, 0.5); }
  @media (prefers-reduced-motion: reduce) {
    .fl { animation: none; }
    .beat { animation: none; opacity: .3; outline-offset: calc(var(--reach) / 2); }
    .beat.b2 { display: none; }
  }

  /* Dark theme: lit nodes */
  :global(:root[data-theme='dark']) .node { background: rgba(26, 51, 99, 0.96); border-color: rgba(125, 185, 255, 0.3); }
  :global(:root[data-theme='dark']) .inet.live,
  :global(:root[data-theme='dark']) .wan.live {
    background: linear-gradient(180deg, rgba(27, 72, 128, 0.97), rgba(17, 48, 96, 0.97));
    border-color: rgba(103, 232, 249, 0.82);
    box-shadow: 0 0 0 1px rgba(34, 211, 238, 0.16), 0 0 30px -6px rgba(34, 211, 238, 0.75);
  }
  :global(:root[data-theme='dark']) .vpn,
  :global(:root[data-theme='dark']) .lan {
    background: linear-gradient(180deg, rgba(46, 53, 128, 0.97), rgba(29, 39, 96, 0.97));
    border-color: rgba(196, 181, 253, 0.6);
    box-shadow: 0 0 26px -10px rgba(167, 139, 250, 0.8);
  }
  :global(:root[data-theme='dark']) .core {
    /* Solid behind the glow: the links and the horizon end at its edge, not under its name. */
    background: radial-gradient(ellipse at 36% 0, #4a8ec8, #103865 44%, #091b3a 80%);
    border-color: rgba(125, 238, 252, 0.85);
    box-shadow: inset 0 1px 0 #d6f6ffb3, inset 0 -1px 0 #4fa8d699, 0 0 44px -6px rgba(34, 211, 238, 0.7);
  }
  :global(:root[data-theme='light']) .core { background: linear-gradient(180deg, #ffffff, #eef6fd); border-color: rgba(2, 132, 199, 0.55); box-shadow: 0 8px 22px -10px rgba(2, 132, 199, 0.45); }

  /* Phones: one column joined by a single lit spine. */
  .compact .stage { display: flex; flex-direction: column; gap: 10px; padding: 4px 2px; }
  .compact .stage::before {
    content: ''; position: absolute; left: 50%; top: 18px; bottom: 18px; width: 2px; margin-left: -1px;
    background: linear-gradient(180deg, #3fe0f5, #b39dfc); box-shadow: 0 0 8px rgba(34, 211, 238, 0.8);
  }
  .compact .group.wans { display: flex; flex-direction: column; gap: 8px; }
  .compact .group.lans { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
  .compact .node { position: relative; transform: none; width: 100%; }
  .compact .inet { align-self: center; width: auto; }
  /* The router is the hub of the list: a little more room above and below
     it, and a shorter heartbeat. */
  .compact .core { align-self: center; width: auto; min-width: 60%; margin: 10px 0; }
  .compact .beat { --reach: 9px; }
  .compact .lan { align-items: flex-start; padding: 8px 9px; gap: 7px; }
  .compact .lan .sub { white-space: normal; }
  .compact .lan .mono { font-size: 10.5px; letter-spacing: -0.02em; }
</style>
